"""Authorized SQL plan lifecycle, immutable approval and conservative resume handling.

External state providers run only between committed transactions. Authentication and
permission checks are repeated in the final mutation callback. Environment advisory
serialization precedes workflow locks, shared with secret activation. A stale approval
is invalidated and committed before its rejection is raised to the transport.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from uuid import uuid4

from sqlalchemy import func, select

from authsvc.auth.permissions import AccessScope
from authsvc.core.errors import AuthSvcError, ConfigError, QuarantinedEnv
from authsvc.planner.approval import build_snapshot, verify_snapshot
from authsvc.planner.dryrun import dry_run
from authsvc.planner.fingerprint import canonical_json, snapshot_sha256
from authsvc.planner.planner import compute_plan
from authsvc.planner.steps import complete_resume_tail, validate_steps
from authsvc.secrets.redact import require_nonsecret_payload
from authsvc.secrets.versioning import VersioningService
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import AuditEvent, Plan, Run
from authsvc.storage.models import SecretRef as SecretRefModel
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_secrets import SecretRefRepo

_LIVE_RUNS = frozenset({"queued", "running", "reconciling"})


@dataclass(frozen=True, slots=True)
class _Refusal:
    message: str


def _finish(result):
    if isinstance(result, _Refusal):
        raise AuthSvcError(result.message)
    return result


class PlannerService:
    def __init__(
        self, tx, auth, clock, readback=None, *, resume_readback=None, forbid_author_approval=False
    ) -> None:
        self.tx = tx
        self.auth = auth
        self.clock = clock
        self.readback = readback
        self.resume_readback = resume_readback
        self.forbid_author_approval = forbid_author_approval

    @staticmethod
    def _environment(uow, environment_id):
        env = EnvironmentRepo(uow).get(environment_id)
        if env is None:
            raise AuthSvcError("Environment does not exist.")
        return env

    def _env_scope(self, environment_id):
        def resolve(uow, _principal):
            env = self._environment(uow, environment_id)
            return AccessScope(env.project_id, env.id)

        return resolve

    def _plan_scope(self, plan_id):
        def resolve(uow, _principal):
            plan = PlanRepo(uow).get(plan_id)
            if plan is None:
                raise AuthSvcError("Plan does not exist.")
            env = self._environment(uow, plan.environment_id)
            return AccessScope(env.project_id, env.id)

        return resolve

    def _read_plan(self, token, plan_id, action):
        def operation(uow, _principal):
            plan = PlanRepo(uow).get(plan_id)
            if plan is None:
                raise AuthSvcError("Plan does not exist.")
            return plan, self._environment(uow, plan.environment_id)

        return self.auth.execute(token, action, self._plan_scope(plan_id), operation)

    def _state(self, env, provided=None):
        if provided is not None:
            state = deepcopy(provided)
        elif self.readback is not None:
            provider = self.readback if callable(self.readback) else self.readback.probe_state
            state = provider(env)
        else:
            # This fallback describes SQL metadata only; a live executor still must
            # perform actual daemon readback before the first external effect.
            state = {
                "state": env.state,
                "quarantined": env.quarantined,
                "daemon_id": env.daemon_id,
                "daemon_root_dir": env.daemon_root_dir,
                "docker_context": env.docker_context,
                "daemon_rootless": env.daemon_rootless,
            }
        if not isinstance(state, dict):
            raise ConfigError("State readback did not return a safe object.")
        require_nonsecret_payload(state)
        canonical_json(state)
        return state

    @staticmethod
    def _ready(env) -> None:
        if env.quarantined:
            raise QuarantinedEnv("Environment is quarantined and requires reconciliation.")
        if env.state != "ready" or env.removed_at is not None:
            raise AuthSvcError("Environment is not ready or has been removed.")

    @staticmethod
    def _refs(uow, environment_id):
        table = SecretRefModel.__table__
        rows = (
            uow.session.execute(
                select(*SecretRefRepo._columns())
                .where(table.c.environment_id == environment_id, table.c.state == "active")
                .order_by(table.c.name, table.c.version)
            )
            .mappings()
            .all()
        )
        env = EnvironmentRepo(uow).get(environment_id)
        if env is None:
            raise AuthSvcError("Environment does not exist.")
        latest = {}
        for mapping in rows:
            row = SecretRefRepo._to_row(mapping)
            latest[row.name] = {
                "name": row.name,
                "ref": VersioningService.ref_for(env, row.name).value,
                "version": row.active_version,
                "class": row.secret_class,
            }
        return [latest[name] for name in sorted(latest)]

    @staticmethod
    def _iam_settings(uow, environment_id):
        table = AuditEvent.__table__
        value = uow.session.execute(
            select(table.c.detail)
            .where(
                table.c.environment_id == environment_id, table.c.action_code == "iam.config.saved"
            )
            .order_by(table.c.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        return value.get("config", {}) if value else {}

    def _same_iam_settings(self, uow, plan):
        expected = self._iam_settings(uow, plan.environment_id)
        names = {"realm", "client_id", "username", "redirect_uri"}
        return all(
            {key: value for key, value in step["args"].items() if key in names} == expected
            for step in plan.steps
            if step["adapter_action"].startswith("iam.")
        )

    @staticmethod
    def _runs(uow, plan_id):
        rows = (
            uow.session.execute(
                select(*RunRepo._columns())
                .where(Run.__table__.c.plan_id == plan_id)
                .order_by(Run.__table__.c.id)
            )
            .mappings()
            .all()
        )
        return [RunRepo._to_row(row) for row in rows]

    @staticmethod
    def _approved_for_environment(uow, environment_id):
        rows = (
            uow.session.execute(
                select(*PlanRepo._columns())
                .where(
                    Plan.__table__.c.environment_id == environment_id,
                    Plan.__table__.c.state == "approved",
                )
                .order_by(Plan.__table__.c.id)
            )
            .mappings()
            .all()
        )
        return [PlanRepo._to_row(row) for row in rows]

    @staticmethod
    def _reconciled_after_latest_run(uow, environment_id, runs):
        if not runs:
            return True
        if any(run.state != "finished" or run.finished_at is None for run in runs):
            return False
        table = AuditEvent.__table__
        finish_id = uow.session.execute(
            select(func.max(table.c.id)).where(
                table.c.environment_id == environment_id,
                table.c.target_type == "run",
                table.c.target_id.in_([str(run.id) for run in runs]),
                table.c.action_code.in_(("run.finished", "run.fenced_interrupted")),
            )
        ).scalar_one()
        if finish_id is None:
            return False
        rows = (
            uow.session.execute(
                select(table.c.detail)
                .where(
                    table.c.environment_id == environment_id,
                    table.c.id > finish_id,
                    table.c.action_code.in_(
                        ("environment.reconciled", "environment.quarantine_cleared")
                    ),
                    table.c.outcome == "succeeded",
                )
                .order_by(table.c.id.desc())
            )
            .scalars()
            .all()
        )
        return any(row.get("readback_consistent") is True for row in rows)

    def _lock_plan(self, uow, plan_id):
        identified = PlanRepo(uow).get(plan_id)
        if identified is None:
            raise AuthSvcError("Plan does not exist.")
        lock_environment_workflow(uow, identified.environment_id)
        locked = PlanRepo(uow).lock_plan(plan_id)
        if locked is None:
            raise AuthSvcError("Plan does not exist.")
        return locked, self._environment(uow, locked.environment_id)

    def _audit(self, uow, principal, plan, action, *, outcome="succeeded", detail=None):
        roles = {assignment.role_code for assignment in principal.assignments}
        role = next(
            (value for value in ("administrator", "operator", "observer") if value in roles),
            "system",
        )
        env = self._environment(uow, plan.environment_id)
        AuditRepo(uow).append(
            occurred_at=self.clock.now(),
            actor_user_id=principal.user_id,
            actor_role=role,
            action_code=action,
            target_type="plan",
            target_id=str(plan.id),
            project_id=env.project_id,
            environment_id=env.id,
            outcome=outcome,
            detail=detail or {},
        )

    @staticmethod
    def _require_step_refs(plan) -> None:
        for step in validate_steps(plan.steps):
            refs = {ref["name"] for ref in step["args"].get("secret_refs", [])}
            required = set()
            if step["adapter_action"] == "stand.create":
                required = {"pg_password", "iam_admin_bootstrap"}
            if step["adapter_action"] == "stand.start":
                required = {"pg_password"}
            if step["adapter_action"] in ("iam.configure", "iam.verify"):
                required = {"iam_service_client_secret", "iam_probe_password"}
                if step["adapter_action"] == "iam.configure" and step["args"].get("bootstrap"):
                    required.add("iam_admin_bootstrap")
            if not required <= refs:
                raise ConfigError(
                    "Plan requires active OS credential references before validation."
                )

    @staticmethod
    def _same_refs(plan, refs) -> bool:
        encoded = canonical_json(refs)
        return all(
            canonical_json(step["args"].get("secret_refs", [])) == encoded for step in plan.steps
        )

    def create_plan(self, token, environment_id, operation, config=None, state_snapshot=None):
        env = self.auth.execute(
            token,
            "RA-02",
            self._env_scope(environment_id),
            lambda uow, _principal: self._environment(uow, environment_id),
        )
        state = self._state(env, state_snapshot)
        candidate = compute_plan(env, config=config, state_snapshot=state, operation=operation)
        plan_id = uuid4()

        def operation_db(uow, principal):
            lock_environment_workflow(uow, environment_id)
            current_env = self._environment(uow, environment_id)
            # Revalidate identity/config on the current SQL row; no external I/O.
            checked = compute_plan(
                current_env, config=config, state_snapshot=state, operation=operation
            )
            if canonical_json(checked.steps) != canonical_json(candidate.steps):
                raise AuthSvcError(
                    "Environment changed while computing the plan; retry from readback."
                )
            refs = self._refs(uow, environment_id)
            iam_settings = self._iam_settings(uow, environment_id)
            steps = deepcopy(candidate.steps)
            for step in steps:
                step["args"]["secret_refs"] = deepcopy(refs)
                if step["adapter_action"].startswith("iam."):
                    step["args"].update(deepcopy(iam_settings))
            row = PlanRepo(uow).create_draft(
                plan_id=plan_id,
                environment_id=environment_id,
                author_id=principal.user_id,
                template_version=candidate.template_version,
                steps=steps,
                created_at=self.clock.now(),
            )
            self._audit(uow, principal, row, "plan.created")
            return row

        return self.auth.execute(token, "RA-02", self._env_scope(environment_id), operation_db)

    def validate_plan(self, token, plan_id):
        def operation(uow, principal):
            plan, env = self._lock_plan(uow, plan_id)
            if plan.state != "draft" or plan.resume_only:
                raise AuthSvcError("Only a new draft plan can be validated.")
            self._ready(env)
            self._require_step_refs(plan)
            if not self._same_iam_settings(uow, plan):
                raise AuthSvcError("IAM settings changed; compute a new plan.")
            if not self._same_refs(plan, self._refs(uow, env.id)):
                raise AuthSvcError("Credential references changed; compute a new plan.")
            PlanRepo(uow).transition_state(plan_id, from_state="draft", to_state="validated")
            self._audit(uow, principal, plan, "plan.validated")
            return PlanRepo(uow).get(plan_id)

        return self.auth.execute(token, "RA-02", self._plan_scope(plan_id), operation)

    def approve_plan(self, token, plan_id):
        _identified, env = self._read_plan(token, plan_id, "RA-03")
        state = self._state(env)
        approval_id = uuid4()

        def operation(uow, principal):
            plan, current_env = self._lock_plan(uow, plan_id)
            if plan.state != "validated" or plan.resume_only or self._runs(uow, plan_id):
                raise AuthSvcError("Only an unexecuted validated plan can be approved.")
            self._ready(current_env)
            if self.forbid_author_approval and plan.author_id == principal.user_id:
                raise AuthSvcError("The selected domain policy forbids author self approval.")
            if any(other.id != plan.id for other in self._approved_for_environment(uow, env.id)):
                raise AuthSvcError("Another approved plan already occupies this environment.")
            refs = self._refs(uow, env.id)
            if not self._same_refs(plan, refs):
                raise AuthSvcError("Credential references changed; compute a new plan.")
            self._require_step_refs(plan)
            if not self._same_iam_settings(uow, plan):
                raise AuthSvcError("IAM settings changed; compute a new plan.")
            snapshot = build_snapshot(plan, current_env, author_id=plan.author_id, secret_refs=refs)
            if snapshot["state_fingerprint"] != snapshot_sha256(state):
                raise AuthSvcError("State readback changed; compute a new plan before approval.")
            row = ApprovalRepo(uow).approve_plan(
                approval_id=approval_id,
                plan_id=plan.id,
                approver_id=principal.user_id,
                snapshot=snapshot,
                snapshot_sha256=snapshot_sha256(snapshot),
                state_fingerprint=snapshot["state_fingerprint"],
                decided_at=self.clock.now(),
            )
            self._audit(
                uow,
                principal,
                plan,
                "plan.approved",
                detail={"approval_id": str(row.id), "snapshot_sha256": row.snapshot_sha256},
            )
            return row

        return self.auth.execute(token, "RA-03", self._plan_scope(plan_id), operation)

    def _invalidate(self, uow, principal, plan, message):
        if any(run.state in _LIVE_RUNS for run in self._runs(uow, plan.id)):
            raise AuthSvcError("A live run blocks plan invalidation; reconcile it first.")
        if self._runs(uow, plan.id) or plan.resume_only:
            PlanRepo(uow).mark_superseded(plan.id, invalidated_at=self.clock.now())
        else:
            ApprovalRepo(uow).spend_approvals_for_plan(plan.id, invalidated_at=self.clock.now())
            PlanRepo(uow).transition_state(plan.id, from_state="approved", to_state="validated")
        self._audit(uow, principal, plan, "plan.invalidated", outcome="refused")
        return _Refusal(message)

    def _fresh_approval(self, uow, plan, env):
        if not self._same_iam_settings(uow, plan):
            return None
        approval = ApprovalRepo(uow).get_unspent_for_plan(plan.id)
        if approval is None or not verify_snapshot(
            approval.snapshot, approval.snapshot_sha256, steps=plan.steps
        ):
            return None
        rebuilt = build_snapshot(
            plan, env, author_id=plan.author_id, secret_refs=self._refs(uow, env.id)
        )
        return approval if snapshot_sha256(rebuilt) == approval.snapshot_sha256 else None

    def submit_plan(self, token, plan_id, *, explicit=False):
        _identified, env = self._read_plan(token, plan_id, "RA-04")
        state = self._state(env)
        run_id = uuid4()

        def operation(uow, principal):
            plan, current_env = self._lock_plan(uow, plan_id)
            if plan.state != "approved" or plan.resume_only:
                raise AuthSvcError("Only a fresh approved plan accepts an initial run.")
            if self._runs(uow, plan.id):
                raise AuthSvcError("An approval authorizes exactly one initial run.")
            self._ready(current_env)
            if any(step["adapter_action"] == "stand.destroy" for step in plan.steps):
                self.auth.permissions.require(
                    principal,
                    "RA-05",
                    AccessScope(current_env.project_id, current_env.id, explicit=explicit),
                )
            approval = self._fresh_approval(uow, plan, current_env)
            if approval is None or approval.state_fingerprint != snapshot_sha256(state):
                return self._invalidate(
                    uow,
                    principal,
                    plan,
                    "Approved preconditions changed; approval was invalidated before submission.",
                )
            row = RunRepo(uow).submit_initial(
                run_id=run_id,
                plan_id=plan.id,
                approval_id=approval.id,
                snapshot_sha256=approval.snapshot_sha256,
                submitted_by_user_id=principal.user_id,
                environment_id=plan.environment_id,
            )
            self._audit(uow, principal, plan, "plan.submitted", detail={"run_id": str(row.id)})
            return row

        return _finish(self.auth.execute(token, "RA-04", self._plan_scope(plan_id), operation))

    def supersede_plan(self, token, plan_id):
        def operation(uow, principal):
            plan, _env = self._lock_plan(uow, plan_id)
            if plan.state in ("completed", "rejected", "superseded"):
                raise AuthSvcError("A terminal plan cannot be superseded or revived.")
            runs = self._runs(uow, plan.id)
            if any(run.state in _LIVE_RUNS for run in runs):
                raise AuthSvcError("A live run blocks supersede; cancel and reconcile it first.")
            if not self._reconciled_after_latest_run(uow, plan.environment_id, runs):
                raise AuthSvcError(
                    "Persisted reconciliation is required before superseding an executed plan."
                )
            PlanRepo(uow).mark_superseded(plan.id, invalidated_at=self.clock.now())
            self._audit(uow, principal, plan, "plan.superseded")
            return PlanRepo(uow).get(plan.id)

        return self.auth.execute(token, "RA-03", self._plan_scope(plan_id), operation)

    def reject_plan(self, token, plan_id):
        def operation(uow, principal):
            plan, _env = self._lock_plan(uow, plan_id)
            if plan.state not in ("draft", "validated") or self._runs(uow, plan.id):
                raise AuthSvcError("Only an unexecuted draft or validated plan can be rejected.")
            PlanRepo(uow).transition_state(plan.id, from_state=plan.state, to_state="rejected")
            self._audit(uow, principal, plan, "plan.rejected")
            return PlanRepo(uow).get(plan.id)

        return self.auth.execute(token, "RA-03", self._plan_scope(plan_id), operation)

    def dry_run(self, token, plan_id):
        plan, _env = self._read_plan(token, plan_id, "RA-02")
        return dry_run(plan)

    def _removal_permission(self, principal, plan, env, explicit):
        # A resumed tail is submitted under the same action permission as the
        # initial run: removing a stand stays an explicit administrator action.
        if any(step["adapter_action"] == "stand.destroy" for step in plan.steps):
            self.auth.permissions.require(
                principal,
                "RA-05",
                AccessScope(env.project_id, env.id, explicit=explicit),
            )

    @staticmethod
    def _initial_run(runs, resume_of_run_id):
        initial = next((run for run in runs if run.id == resume_of_run_id), None)
        if initial is None or initial.is_resume or initial.state != "finished":
            raise AuthSvcError("Resume must name the finished initial run of this plan.")
        return initial

    def resume_plan(
        self, token, plan_id, resume_of_run_id, readback=None, *, step_subset=None, explicit=False
    ):
        def precheck(uow, principal):
            plan = PlanRepo(uow).get(plan_id)
            if plan is None:
                raise AuthSvcError("Plan does not exist.")
            env = self._environment(uow, plan.environment_id)
            self._removal_permission(principal, plan, env, explicit)
            self._initial_run(self._runs(uow, plan.id), resume_of_run_id)

        # The readback reads the stand and the IAM of the named run, so the right to
        # this plan, the removal permission and the run's link to the plan come first.
        self.auth.execute(token, "RA-04", self._plan_scope(plan_id), precheck)
        provider = readback if readback is not None else self.resume_readback
        if not callable(provider):
            raise AuthSvcError("Resume requires a trusted service readback provider.")
        report = provider(resume_of_run_id)
        if not isinstance(report, dict):
            raise AuthSvcError("Resume readback provider did not return a report.")
        run_id = uuid4()

        def operation(uow, principal):
            plan, env = self._lock_plan(uow, plan_id)
            if plan.state != "approved" or not plan.resume_only:
                raise AuthSvcError("Resume requires the original approved resume-only plan.")
            self._ready(env)
            self._removal_permission(principal, plan, env, explicit)
            runs = self._runs(uow, plan.id)
            if any(run.state in _LIVE_RUNS for run in runs):
                raise AuthSvcError("A live run blocks resume.")
            if not self._reconciled_after_latest_run(uow, plan.environment_id, runs):
                raise AuthSvcError("Persisted reconciliation is required before resume.")
            initial = self._initial_run(runs, resume_of_run_id)
            approval = self._fresh_approval(uow, plan, env)
            if approval is None or initial.approval_id != approval.id:
                return self._invalidate(
                    uow,
                    principal,
                    plan,
                    "Resume preconditions changed; the old plan was superseded.",
                )
            try:
                if report.get("consistent") is not True:
                    raise ConfigError("Resume readback is inconsistent.")
                tail = complete_resume_tail(approval.snapshot["steps"], report.get("states"))
                if initial.outcome == "partially_applied" and len(tail) == len(plan.steps):
                    raise ConfigError(
                        "Partial execution cannot resume the entire original snapshot."
                    )
            except ConfigError:
                return self._invalidate(
                    uow,
                    principal,
                    plan,
                    "Resume state is indeterminate; the old plan was superseded.",
                )
            if step_subset is not None and step_subset != tail:
                raise AuthSvcError("Requested resume steps are not the complete ordered tail.")
            row = RunRepo(uow).submit_resume(
                run_id=run_id,
                plan_id=plan.id,
                approval_id=approval.id,
                resume_of_run_id=initial.id,
                resume_step_subset=tail,
                snapshot_sha256=approval.snapshot_sha256,
                submitted_by_user_id=principal.user_id,
                environment_id=plan.environment_id,
            )
            self._audit(
                uow,
                principal,
                plan,
                "plan.resume_submitted",
                detail={"run_id": str(row.id), "resume_step_subset": tail},
            )
            return row

        return _finish(self.auth.execute(token, "RA-04", self._plan_scope(plan_id), operation))
