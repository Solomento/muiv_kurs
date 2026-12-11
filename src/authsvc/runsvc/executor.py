"""Serial executor over accepted SQL repositories and real external adapters.

The retried transaction callbacks below contain database operations only. Docker,
HTTP, keyring and process-identity reads happen outside them. An external failure
never claims that database rollback reversed a container or IAM mutation.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

from sqlalchemy import select

from authsvc.adapters.deployment.compose_adapter import ExternalEffectUncertain
from authsvc.adapters.deployment.ownership import verify_resources
from authsvc.core.errors import AuthSvcError, ConfigError, LeaseLost, OwnershipError, QuarantinedEnv
from authsvc.model.entities import stand_policy_issues
from authsvc.planner.fingerprint import canonical_json, snapshot_sha256
from authsvc.runsvc.cancel import ExecutionGuard, RunCancelledError
from authsvc.runsvc.fencing import require_fence
from authsvc.runsvc.heartbeat import Heartbeat
from authsvc.runsvc.lease import OwnerIdentity, owner_status
from authsvc.runsvc.reconcile import validate_resume_tail
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import Run
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_ownership import OwnershipManifestRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_secrets import SecretRefRepo
from authsvc.storage.repo_steps import StepRepo, StepUpdatePatch
from authsvc.storage.repo_tombstones import TombstoneRepo

_ACTIONS = frozenset(
    {"stand.create", "stand.start", "stand.stop", "stand.destroy", "iam.configure", "iam.verify"}
)


def verify_execution_bundle(run, plan, approval, environment, active_refs):
    """Pure integrity check; caller obtains all rows in the same database unit of work."""
    if (
        plan is None
        or approval is None
        or environment is None
        or plan.state != "approved"
        or approval.readback_invalidated_at is not None
        or run.approval_id != approval.id
        or run.plan_id != plan.id
        or approval.plan_id != plan.id
        or run.snapshot_sha256 != approval.snapshot_sha256
        or snapshot_sha256(approval.snapshot) != run.snapshot_sha256
        or canonical_json(plan.steps) != canonical_json(approval.snapshot.get("steps"))
    ):
        raise ConfigError("Run approval or frozen snapshot no longer matches the stored plan.")
    snapshot = approval.snapshot
    if (
        snapshot.get("environment_id") != str(environment.id)
        or snapshot.get("installation_id") != str(environment.installation_id)
        or snapshot.get("image_digests")
        != {"iam": environment.iam_digest, "postgres": environment.pg_digest}
    ):
        raise ConfigError("Pinned environment identity differs from the approved snapshot.")
    baseline = snapshot.get("environment_config")
    if baseline is not None:
        current = {name: getattr(environment, name) for name in baseline}
        if canonical_json(current) != canonical_json(baseline):
            raise ConfigError("Environment configuration changed after approval.")
    refs = snapshot.get("secret_refs", [])
    actual = {r.name: r for r in active_refs}
    for ref in refs:
        row = actual.get(ref["name"])
        if (
            row is None
            or row.state != "active"
            or row.version != ref["version"]
            or row.active_version != ref["version"]
            or row.secret_class != ref["class"]
        ):
            raise ConfigError("Active secret metadata differs from the approved snapshot.")
    seqs = []
    for step in plan.steps:
        if (
            type(step.get("seq")) is not int
            or step["seq"] < 0
            or step.get("adapter_action") not in _ACTIONS
            or not isinstance(step.get("args"), dict)
        ):
            raise ConfigError("Approved execution step is outside the fixed action registry.")
        seqs.append(step["seq"])
    if not seqs or seqs != sorted(set(seqs)):
        raise ConfigError("Approved steps are empty, duplicate or out of order.")
    saved = _settings(environment)
    for step in plan.steps:
        config = step["args"].get("config")
        settings = _settings(config) if isinstance(config, dict) else saved
        if canonical_json(settings) != canonical_json(saved):
            # The executor applies the step configuration to the stand, so it must
            # be the saved one: a changed setting reaches the stand only through
            # the guarded settings workflow before the stand is created.
            raise ConfigError("Plan settings differ from the saved environment settings.")
        if step["adapter_action"] in ("stand.create", "stand.start") and stand_policy_issues(
            settings["ports"], settings["container_env"]
        ):
            # A plan approved under an earlier policy (for example with a
            # keycloak_https port) passes the comparison above; it still must not
            # create or start a stand the template would render differently.
            # Stopping and removing such a stand stay available.
            raise ConfigError("The stand policy refuses the settings this plan would apply.")
    return True


def _settings(source):
    """Ports as plain integers and container variables of a plan config or environment."""
    if isinstance(source, dict):
        ports, variables = source.get("ports", {}), source.get("container_env", {})
    else:
        ports, variables = getattr(source, "ports", {}), getattr(source, "container_env", {})
    return {
        "ports": {
            name: binding["port"] if isinstance(binding, dict) else binding
            for name, binding in (ports or {}).items()
        },
        "container_env": dict(variables or {}),
    }


def verify_sql_ownership(stored, actual):
    """An old SQL restore cannot grant rights over newer local resource origins."""
    if not actual.get("consistent") or actual.get("state") == "unknown":
        raise OwnershipError("Actual resource ownership is not consistent.")
    if stored is None:
        if actual.get("state") != "absent":
            raise OwnershipError("Existing resources have no accepted SQL ownership checkpoint.")
        return True
    checkpoint = stored.resources
    if checkpoint.get("origin") != actual.get("origin"):
        raise OwnershipError(
            "SQL and local resource origins differ; separate re-verification is required."
        )
    verify_resources(checkpoint, actual["resources"])
    return True


def verify_removal(removal, environment_id, actual):
    """A recorded removal must describe what is left of the stand.

    Either nothing is left (``absent``), or the removed stand has the origin and
    daemon of the tombstone and keeps exactly the recorded volumes: a tombstone
    from an older SQL copy cannot be paired with another removed stand.
    """
    if str(removal.environment_id) != str(environment_id):
        raise OwnershipError("The recorded removal belongs to another environment.")
    if actual.get("state") == "absent":
        return True
    if actual.get("state") != "removed":
        raise OwnershipError("The recorded removal differs from the resource readback.")
    same_origin = removal.origin.get("origin") == actual.get("origin")
    same_daemon = removal.origin.get("daemon") == actual.get("daemon")
    if not (same_origin and same_daemon):
        raise OwnershipError("The removed stand differs from the recorded removal origin.")
    expected = {kind: [] for kind in removal.resources}
    expected["volume"] = removal.volumes_kept.get("volume", [])
    verify_resources({"resources": expected}, actual["resources"])
    return True


class Executor:
    def __init__(
        self,
        tx,
        deployment,
        iam,
        secret_backend,
        clock,
        *,
        lease_ttl_s=1920,
        heartbeat_interval_s=480,
        identity=None,
    ):
        if lease_ttl_s <= 600 or not 0 < heartbeat_interval_s < lease_ttl_s / 2:
            raise ConfigError("Lease must cover the maximum step and independent heartbeat.")
        self.tx = tx
        self.deployment = deployment
        self.iam = iam
        self.secret_backend = secret_backend
        self.clock = clock
        self.lease_ttl_s = lease_ttl_s
        self.heartbeat_interval_s = heartbeat_interval_s
        self.identity = identity or OwnerIdentity.current()

    def _tx(self, fn):
        return self.tx.run_db_tx(fn)

    def _bundle(self, uow, run_id, *, locked=False):
        runs = RunRepo(uow)
        run = runs.lock_run(run_id) if locked else runs.get(run_id)
        if run is None:
            raise ConfigError("Run does not exist.")
        plan = PlanRepo(uow).get(run.plan_id)
        approval = ApprovalRepo(uow).get(run.approval_id)
        env = EnvironmentRepo(uow).get(run.environment_id)
        refs = []
        if approval is not None:
            for ref in approval.snapshot.get("secret_refs", []):
                row = SecretRefRepo(uow).get_active(run.environment_id, ref["name"])
                if row is not None:
                    refs.append(row)
        return run, plan, approval, env, refs

    def _checked(self, uow, run_id, generation, now):
        run = RunRepo(uow).get(run_id)
        if run is None:
            raise LeaseLost("Run was removed.")
        lock_environment_workflow(uow, run.environment_id)
        run, plan, approval, env, refs = self._bundle(uow, run_id, locked=True)
        verify_execution_bundle(run, plan, approval, env, refs)
        # The caller's timestamp may predate a lock wait or a suspended process,
        # so the lease is checked against the time after the locks are held.
        require_fence(run, env, generation, max(now, self.clock.now()))
        return run, plan, approval, env

    def _authority(self, run_id, generation):
        # While an external command runs, its own resource IDs and existence may
        # legitimately change. Poll only committed lease/cancellation authority.
        now = self.clock.now()
        return self._tx(
            lambda uow: self._checked(uow, run_id, generation, now)[0].cancellation_requested
        )

    def _verify_resource_checkpoint(self, run_id, generation):
        # SQL restore/origin checks are made at the stable step boundary. The
        # deployment adapter checks daemon and its evolving local manifest before
        # every individual effect within that step.
        now = self.clock.now()

        def callback(uow):
            run, _, _, env = self._checked(uow, run_id, generation, now)
            return run.cancellation_requested, env, OwnershipManifestRepo(uow).get_latest(env.id)

        cancelled, env, checkpoint = self._tx(callback)
        actual = self.deployment.probe_state(env)
        verify_sql_ownership(checkpoint, actual)
        return cancelled

    def _record_external_checkpoint(self, run_id, generation, action, manifest, prior=None):
        """Record the SQL checkpoint of a completed stand step; return its time.

        A removal is recorded as its tombstone only. The run still holds the
        environment slot here, and the removal guard (G26) admits ``removed_at``
        only on an unoccupied environment, so the environment is marked removed
        when the run releases the slot (``_finish``) or, after an interruption,
        when the administrator releases the quarantine.
        """
        captured_at = self.clock.now()
        tombstone_id = uuid4()

        def callback(uow):
            _run, _, _, env = self._checked(uow, run_id, generation, captured_at)
            if action == "stand.destroy":
                if TombstoneRepo(uow).get_by_installation(env.installation_id) is None:
                    TombstoneRepo(uow).record(
                        tombstone_id=tombstone_id,
                        environment_id=env.id,
                        installation_id=env.installation_id,
                        resources=prior["resources"],
                        volumes_kept={"volume": prior["resources"]["volume"]},
                        origin={"origin": prior["origin"], "daemon": prior["daemon"]},
                        created_at=captured_at,
                    )
            else:
                OwnershipManifestRepo(uow).record(
                    env_id=env.id,
                    captured_at=captured_at,
                    compose_project=env.compose_project_name,
                    daemon_id=env.daemon_id,
                    daemon_root_dir=env.daemon_root_dir,
                    docker_context=env.docker_context,
                    daemon_rootless=env.daemon_rootless,
                    resources={"origin": manifest["origin"], "resources": manifest["resources"]},
                )

        self._tx(callback)
        return captured_at

    def _beat(self, run_id, generation):
        def callback(uow):
            # _checked compares the lease with the time after its locks; the
            # repository reads the clock again once it holds the run and
            # environment rows, so a renewal that waited past the deadline fails.
            run, _, _, _ = self._checked(uow, run_id, generation, self.clock.now())
            return RunRepo(uow).heartbeat(
                run.id,
                fencing_generation=generation,
                clock=self.clock.now,
                lease_ttl=timedelta(seconds=self.lease_ttl_s),
            )

        return self._tx(callback)

    def _audit(self, uow, env, run, action, outcome, detail, now):
        AuditRepo(uow).append(
            occurred_at=now,
            actor_user_id=None,
            actor_role="runner",
            action_code=action,
            target_type="run",
            target_id=str(run.id),
            project_id=env.project_id,
            environment_id=env.id,
            outcome=outcome,
            detail=detail,
        )

    def _invalidate_queued(self, run_id, reason):
        now = self.clock.now()

        def callback(uow):
            run = RunRepo(uow).get(run_id)
            if run is None or run.state != "queued":
                return
            lock_environment_workflow(uow, run.environment_id)
            RunRepo(uow).request_cancellation(run_id)
            RunRepo(uow).finish(
                run_id,
                expected_fencing_generation=run.fencing_generation,
                outcome="cancelled",
                at=now,
                detail={"reason": reason, "external_effects": False},
            )
            PlanRepo(uow).mark_superseded(run.plan_id, invalidated_at=now)

        self._tx(callback)

    def _claim(self, run_id):
        now = self.clock.now()
        identity = self.identity

        def callback(uow):
            candidate = RunRepo(uow).get(run_id)
            if candidate is None or candidate.state != "queued":
                return None
            lock_environment_workflow(uow, candidate.environment_id)
            run, plan, approval, env, refs = self._bundle(uow, run_id)
            verify_execution_bundle(run, plan, approval, env, refs)
            if run.cancellation_requested:
                RunRepo(uow).finish(
                    run_id,
                    expected_fencing_generation=run.fencing_generation,
                    outcome="cancelled",
                    at=now,
                    detail={"external_effects": False},
                )
                return None
            expected = plan.steps
            if run.is_resume:
                expected = [s for s in expected if s["seq"] in run.resume_step_subset]
            existing = StepRepo(uow).list_for_run(run.id)
            if not existing:
                StepRepo(uow).create_steps(
                    run.id, tuple((s["seq"], s["adapter_action"], s["args"]) for s in expected)
                )
            elif any(s.state != "PENDING" for s in existing) or canonical_json(
                [
                    {"seq": s.seq, "adapter_action": s.adapter_action, "args": s.args_frozen}
                    for s in existing
                ]
            ) != canonical_json(expected):
                raise ConfigError("Queued run contains changed or already applied steps.")
            generation = RunRepo(uow).start(
                run.id,
                owner_host=identity.host,
                owner_pid=identity.pid,
                owner_pid_start_ticks=identity.pid_start_ticks,
                owner_boot_id=identity.boot_id,
                lease_expires_at=now + timedelta(seconds=self.lease_ttl_s),
                started_at=now,
            )
            self._audit(uow, env, run, "run.started", "success", {"generation": generation}, now)
            return generation

        return self._tx(callback)

    def _step_write(self, run_id, generation, step_id, patch):
        now = self.clock.now()

        def callback(uow):
            run, _, _, env = self._checked(uow, run_id, generation, now)
            if not StepRepo(uow).update_step(
                step_id, expected_fencing_generation=generation, patch=patch
            ):
                raise LeaseLost("Step transition refused stale generation or prior terminal state.")
            self._audit(
                uow,
                env,
                run,
                "step." + patch.target_state.lower(),
                "success",
                {"step_id": str(step_id)},
                now,
            )

        self._tx(callback)

    def _quarantine(self, run_id, reason, authorize=None, *, expired_only=False):
        """Quarantine the run's environment; return whether it was done here.

        With ``expired_only`` the expiry seen in an earlier transaction is checked
        again under the workflow lock: a heartbeat may have renewed the lease since.
        """
        now = self.clock.now()

        def callback(uow):
            if authorize is not None:
                authorize(uow)
            run = RunRepo(uow).get(run_id)
            if run is None:
                return False
            lock_environment_workflow(uow, run.environment_id)
            if expired_only:
                run = RunRepo(uow).lock_run(run_id)
                if (
                    run is None
                    or run.lease_expires_at is None
                    or run.lease_expires_at > self.clock.now()
                ):
                    return False
            envs = EnvironmentRepo(uow)
            current = envs.get(run.environment_id)
            if (
                current.active_run_id != run.id
                or current.fencing_generation != run.fencing_generation
            ):
                return False
            envs.update_state(run.environment_id, state="unknown")
            envs.quarantine(
                run.environment_id,
                actor_user_id=None,
                actor_role="runner",
                occurred_at=now,
                detail={"reason": reason, "run_id": str(run.id)},
            )
            return True

        return self._tx(callback)

    def _finish(self, run_id, generation, outcome, detail, *, removed_at=None):
        """Finish the run; ``removed_at`` marks the environment removed afterwards.

        The mark is written in the same transaction after ``finish`` released the
        slot, so the removal guard sees an unoccupied environment.
        """
        now = self.clock.now()

        def callback(uow):
            run, _, _, _ = self._checked(uow, run_id, generation, now)
            RunRepo(uow).finish(
                run.id,
                expected_fencing_generation=generation,
                outcome=outcome,
                at=now,
                detail=detail,
            )
            if removed_at is not None:
                EnvironmentRepo(uow).mark_removed(run.environment_id, removed_at=removed_at)

        self._tx(callback)

    def _cancel_rest(self, run_id, generation, steps, applied):
        for remaining in steps:
            if remaining.seq not in applied:
                self._step_write(
                    run_id,
                    generation,
                    remaining.id,
                    StepUpdatePatch(
                        target_state="CANCELLED",
                        finished_at=self.clock.now(),
                        consequences={"applied_prefix": applied, "rollback_performed": False},
                    ),
                )
        self._finish(
            run_id,
            generation,
            "cancelled",
            {
                "applied_steps": applied,
                "consequences": "External changes from completed steps remain.",
            },
        )

    def _effective(self, env, args):
        config = args.get("config", {})
        values = {key: config[key] for key in ("ports", "container_env") if key in config}
        try:
            return replace(env, **values)
        except TypeError:
            return SimpleNamespace(**vars(env), **values)

    def process_next(self):
        self.recover_interrupted()
        queued = self._tx(lambda uow: RunRepo(uow).list_queued(limit=1))
        if not queued:
            return None
        run_id = queued[0].id
        try:
            run, plan, approval, env, refs = self._tx(lambda uow: self._bundle(uow, run_id))
            verify_execution_bundle(run, plan, approval, env, refs)
            if run.is_resume:
                report = self.resume_readback(run.resume_of_run_id)
                if not report["consistent"]:
                    raise ConfigError("Resume readback is not consistent.")
                validate_resume_tail(
                    approval.snapshot["steps"], report["states"], run.resume_step_subset
                )
            generation = self._claim(run_id)
        except ConfigError:
            self._invalidate_queued(run_id, "APPROVAL_OR_RESUME_INVALID")
            return run_id
        if generation is None:
            return run_id
        heartbeat = Heartbeat(
            lambda: self._beat(run_id, generation), interval_s=self.heartbeat_interval_s
        )
        heartbeat.start()
        guard = ExecutionGuard(lambda: self._authority(run_id, generation), heartbeat)
        applied = []
        active_step = None
        removed_at = None
        try:
            run, plan, approval, env, _ = self._tx(lambda uow: self._bundle(uow, run_id))
            readback = self.deployment.probe_state(env)
            if readback.get("state") == "unknown" or not readback.get("consistent"):
                raise OwnershipError("Environment identity or ownership readback is inconsistent.")
            if not run.is_resume and snapshot_sha256(readback) != approval.state_fingerprint:
                raise ConfigError(
                    "Environment state changed after approval; no effect was applied."
                )
            steps = self._tx(lambda uow: StepRepo(uow).list_for_run(run_id))
            for step in steps:
                active_step = step
                if guard.is_set():
                    self._cancel_rest(run_id, generation, steps, applied)
                    return run_id
                started = guard.started
                try:
                    guard.before_effect()
                    self._verify_resource_checkpoint(run_id, generation)
                    self._step_write(
                        run_id,
                        generation,
                        step.id,
                        StepUpdatePatch(target_state="RUNNING", started_at=self.clock.now()),
                    )
                    effective = self._effective(env, step.args_frozen)
                    prior = (
                        self.deployment.capture_ownership(effective)
                        if step.adapter_action == "stand.destroy"
                        else None
                    )
                    if step.adapter_action.startswith("stand."):
                        result = self.deployment.apply_step(
                            step.adapter_action, effective, step.args_frozen, cancel=guard
                        )
                    elif step.adapter_action == "iam.configure":
                        result = self.iam.configure(effective, step.args_frozen, cancel=guard)
                    else:
                        result = self.iam.verify(effective, step.args_frozen, cancel=guard)
                except RunCancelledError:
                    if guard.started != started:
                        raise
                    # Cancellation was seen before this step changed anything, so
                    # nothing needs readback and the run simply ends as cancelled.
                    self._cancel_rest(run_id, generation, steps, applied)
                    return run_id
                if step.adapter_action.startswith("stand."):
                    manifest = (
                        self.deployment.capture_ownership(effective)
                        if step.adapter_action != "stand.destroy"
                        else None
                    )
                    checkpoint_at = self._record_external_checkpoint(
                        run_id, generation, step.adapter_action, manifest, prior
                    )
                    if step.adapter_action == "stand.destroy":
                        removed_at = checkpoint_at
                # Never persist raw exceptions, subprocess output, auth tokens or secret values.
                from authsvc.secrets.redact import require_nonsecret_payload

                require_nonsecret_payload(result)
                self._step_write(
                    run_id,
                    generation,
                    step.id,
                    StepUpdatePatch(
                        target_state="SUCCEEDED",
                        result=result,
                        consequences={
                            "external_state_changed": step.adapter_action != "iam.verify"
                        },
                        finished_at=self.clock.now(),
                    ),
                )
                applied.append(step.seq)
                active_step = None
            self._finish(
                run_id, generation, "succeeded", {"applied_steps": applied}, removed_at=removed_at
            )
        except LeaseLost, QuarantinedEnv, OwnershipError, ExternalEffectUncertain:
            self._quarantine(run_id, "EXTERNAL_STATE_REQUIRES_OWNER_READBACK")
        except ConfigError:
            if active_step is None:
                self._finish(
                    run_id,
                    generation,
                    "failed",
                    {"diagnostic": "STALE_APPROVAL", "external_effects": bool(applied)},
                    removed_at=removed_at,
                )
                invalidated_at = self.clock.now()
                self._tx(
                    lambda uow: PlanRepo(uow).mark_superseded(
                        run.plan_id, invalidated_at=invalidated_at
                    )
                )
            else:
                self._quarantine(run_id, "CONFIGURATION_FAILURE_AFTER_STEP_STARTED")
        except Exception as error:
            diagnostics = getattr(error, "diagnostics", ())
            allowed = {
                "PROCESS_NOT_READY",
                "DB_NOT_READY",
                "IAM_HEALTH_NOT_READY",
                "FUNCTIONAL_LOGIN_NOT_READY",
                "IAM_MANAGED_STATE_DIFF",
            }
            safe_result = {"diagnostic": "STEP_FAILED"}
            if (
                isinstance(diagnostics, (tuple, list))
                and all(isinstance(item, str) for item in diagnostics)
                and set(diagnostics) <= allowed
            ):
                safe_result["diagnostics"] = list(diagnostics)
            # A submitted mutation may have succeeded even if its response failed.
            if active_step is not None:
                try:
                    self._step_write(
                        run_id,
                        generation,
                        active_step.id,
                        StepUpdatePatch(
                            target_state="FAILED",
                            result=safe_result,
                            consequences={
                                "indeterminate": True,
                                "applied_prefix": applied,
                                "rollback_performed": False,
                            },
                            finished_at=self.clock.now(),
                        ),
                    )
                except AuthSvcError:
                    self._quarantine(run_id, "STEP_RESULT_WRITE_UNCERTAIN")
                    return run_id
                self._quarantine(run_id, "EXTERNAL_EFFECT_INDETERMINATE")
            else:
                self._finish(
                    run_id,
                    generation,
                    "partially_applied" if applied else "failed",
                    {"applied_steps": applied, "rollback_performed": False},
                    removed_at=removed_at,
                )
        finally:
            heartbeat.stop()
        return run_id

    def recover_interrupted(self):
        from authsvc.runsvc.reconcile import recover_interrupted

        return recover_interrupted(self)

    def resume_readback(self, run_id):
        _run, _plan, approval, env, _ = self._tx(lambda uow: self._bundle(uow, run_id))
        steps = self._tx(lambda uow: StepRepo(uow).list_for_run(run_id))
        actual = self.deployment.probe_state(env)
        states = {}
        consistent = bool(actual.get("consistent")) and actual.get("state") != "unknown"
        stored = {s.seq: s for s in steps}
        for step in approval.snapshot["steps"]:
            old = stored.get(step["seq"])
            action = step["adapter_action"]
            if old is not None and old.state in ("RUNNING", "FAILED"):
                states[step["seq"]] = "indeterminate"
                continue
            if action == "stand.create":
                observed = actual.get("state") in ("running", "stopped")
            elif action == "stand.start":
                observed = actual.get("state") == "running"
            elif action == "stand.stop":
                observed = actual.get("state") == "stopped"
            elif action == "stand.destroy":
                observed = actual.get("state") == "removed"
            elif action == "iam.configure":
                try:
                    observed = not any(self.iam.read_actual(env, step["args"])["diff"].values())
                except AuthSvcError:
                    observed = False
            else:
                observed = self.iam.probe_state(env, step["args"]).get("ready", False)
            if old is not None and old.state == "SUCCEEDED":
                states[step["seq"]] = "applied" if observed else "indeterminate"
            elif old is None or old.state in ("PENDING", "CANCELLED", "SKIPPED"):
                states[step["seq"]] = "indeterminate" if observed else "not_applied"
            else:
                states[step["seq"]] = "indeterminate"
        if any(v == "indeterminate" for v in states.values()):
            consistent = False
        return {
            "states": states,
            "state_fingerprint": snapshot_sha256(actual),
            "consistent": consistent,
        }

    def reconcile(self, environment_id, *, authorize=None):
        env = self._tx(lambda uow: EnvironmentRepo(uow).get(environment_id))
        if env is None:
            raise ConfigError("Environment does not exist.")
        run = (
            self._tx(lambda uow: RunRepo(uow).get(env.active_run_id)) if env.active_run_id else None
        )
        now = self.clock.now()
        if run is not None and run.lease_expires_at is not None and run.lease_expires_at <= now:
            if self._quarantine(
                run.id, "EXPIRED_LEASE_DOES_NOT_AUTHORIZE_TAKEOVER", authorize, expired_only=True
            ):
                return {
                    "state": "unknown",
                    "quarantined": True,
                    "owner_status": owner_status(run, self.identity),
                }
            # The lease was renewed or the run left the slot after the first read,
            # so the environment is read again and reconciled as usual.
            env = self._tx(lambda uow: EnvironmentRepo(uow).get(environment_id))
        report = self.deployment.probe_state(env)

        def callback(uow):
            principal = authorize(uow) if authorize is not None else None
            lock_environment_workflow(uow, environment_id)
            current = EnvironmentRepo(uow).lock_environment(environment_id)
            if (
                current.fencing_generation != env.fencing_generation
                or current.active_run_id != env.active_run_id
            ):
                raise LeaseLost("Environment changed during external readback.")
            state = "ready" if report.get("consistent") and not current.quarantined else "unknown"
            EnvironmentRepo(uow).update_state(environment_id, state=state)
            role = (
                "administrator"
                if principal is not None
                and any(item.role_code == "administrator" for item in principal.assignments)
                else "operator"
                if principal is not None
                else "system"
            )
            AuditRepo(uow).append(
                occurred_at=now,
                actor_user_id=principal.user_id if principal is not None else None,
                actor_role=role,
                action_code="environment.reconciled",
                target_type="environment",
                target_id=str(environment_id),
                project_id=current.project_id,
                environment_id=environment_id,
                outcome="succeeded",
                detail={"readback_consistent": bool(report.get("consistent")), "state": state},
            )
            return {"state": state, "quarantined": current.quarantined, "readback": report}

        return self._tx(callback)

    def release_quarantine(
        self, environment_id, *, actor_user_id=None, actor_role="administrator", authorize=None
    ):
        if actor_role != "administrator":
            from authsvc.core.errors import PermissionDenied

            raise PermissionDenied("Only the administrator may release quarantine.")
        env = self._tx(lambda uow: EnvironmentRepo(uow).get(environment_id))
        if env is None or not env.quarantined:
            raise ConfigError("Environment is not quarantined.")
        if env.active_run_id is not None:
            raise QuarantinedEnv(
                "Worker must commit fenced terminalization before quarantine release."
            )

        def last_interrupted(uow):
            statement = (
                select(Run.id)
                .where(
                    Run.environment_id == environment_id,
                    Run.state == "finished",
                    Run.outcome == "interrupted",
                )
                .order_by(Run.finished_at.desc())
                .limit(1)
            )
            rid = uow.session.execute(statement).scalar_one_or_none()
            return RunRepo(uow).get(rid) if rid else None

        run = self._tx(last_interrupted)
        status = owner_status(run, self.identity) if run else "dead"
        if status != "dead":
            raise QuarantinedEnv("Previous executor is alive or its death cannot be established.")
        report = self.deployment.probe_state(env)
        if not report.get("consistent") or report.get("state") == "unknown":
            raise OwnershipError("Quarantine release requires consistent bound resource readback.")
        now = self.clock.now()

        def callback(uow):
            if authorize is not None:
                authorize(uow)
            lock_environment_workflow(uow, environment_id)
            envs = EnvironmentRepo(uow)
            current = envs.lock_environment(environment_id)
            if (
                current.fencing_generation != env.fencing_generation
                or current.active_run_id != env.active_run_id
            ):
                raise LeaseLost("Environment ownership changed during quarantine readback.")
            if current.active_run_id is not None:
                raise QuarantinedEnv(
                    "A live environment slot cannot be released by an HTTP action."
                )
            removal = TombstoneRepo(uow).get_by_installation(current.installation_id)
            if removal is not None:
                # stand.destroy completed and recorded its tombstone, but the run
                # ended before the environment was marked removed.
                verify_removal(removal, environment_id, report)
            else:
                # Release reopens the environment for runs and, while no stand
                # resources are recorded, for settings changes. Resources that the
                # SQL ownership checkpoint does not describe keep the quarantine.
                verify_sql_ownership(OwnershipManifestRepo(uow).get_latest(environment_id), report)
            envs.clear_quarantine(
                environment_id,
                actor_user_id=actor_user_id,
                actor_role=actor_role,
                occurred_at=now,
                detail={"owner_status": "dead", "readback_consistent": True},
            )
            envs.update_state(environment_id, state="ready")
            if removal is not None and current.removed_at is None:
                envs.mark_removed(environment_id, removed_at=removal.created_at)
            return {
                "state": "ready",
                "quarantined": False,
                "removed": removal is not None,
                "owner_status": "dead",
                "readback": report,
            }

        return self._tx(callback)
