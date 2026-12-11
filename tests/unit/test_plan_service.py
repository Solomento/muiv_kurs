from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import AuthSvcError
from authsvc.storage.repo_approvals import ApprovalRow
from authsvc.storage.repo_plans import PlanRow

pytestmark = pytest.mark.unit
NOW = datetime(2026, 11, 5, tzinfo=UTC)


class Tx:
    def __init__(self):
        self.active = False
        self.plans = {}
        self.approvals = {}
        self.runs = []
        self.events = []
        self.user_id = uuid4()
        self.environment = SimpleNamespace(
            id=uuid4(),
            project_id=uuid4(),
            installation_id=uuid4(),
            iam_version="26.8.0",
            pg_major=18,
            iam_digest="sha256:" + "a" * 64,
            pg_digest="sha256:" + "b" * 64,
            ports={"keycloak_http": {"host": "127.0.0.1", "port": 8080}},
            container_env={},
            stand_dir="/home/test/stand",
            compose_project_name="authsvc-test",
            daemon_id="daemon",
            daemon_root_dir="/home/test/docker",
            docker_context="authsvc",
            daemon_rootless=True,
            state="ready",
            quarantined=False,
            removed_at=None,
        )

    def run_db_tx(self, callback):
        assert not self.active
        self.active = True
        try:
            return callback(self)
        finally:
            self.active = False


class Auth:
    def __init__(self, db):
        self.db = db
        self.permissions = SimpleNamespace(require=lambda *a, **kw: None)

    def execute(self, token, action, scope, callback):
        assert token == "token"
        principal = SimpleNamespace(
            user_id=self.db.user_id, assignments=(SimpleNamespace(role_code="administrator"),)
        )

        def run(uow):
            self.db.events.append("auth")
            if callable(scope):
                scope(uow, principal)
            return callback(uow, principal)

        return self.db.run_db_tx(run)


class Plans:
    def __init__(self, uow):
        self.db = uow

    def create_draft(self, **values):
        row = PlanRow(
            values["plan_id"],
            values["environment_id"],
            values["author_id"],
            values["template_version"],
            deepcopy(values["steps"]),
            "draft",
            False,
            values["created_at"],
        )
        self.db.plans[row.id] = row
        return row

    def get(self, plan_id):
        return self.db.plans.get(plan_id)

    def lock_plan(self, plan_id):
        self.db.events.append("plan_lock")
        return self.get(plan_id)

    def transition_state(self, plan_id, *, from_state, to_state):
        row = self.get(plan_id)
        if row.state != from_state:
            return False
        self.db.plans[plan_id] = replace(row, state=to_state)
        return True

    def mark_superseded(self, plan_id, *, invalidated_at):
        self.db.plans[plan_id] = replace(self.get(plan_id), state="superseded")
        Approvals(self.db).spend_approvals_for_plan(plan_id, invalidated_at=invalidated_at)
        return True


class Approvals:
    def __init__(self, uow):
        self.db = uow

    def approve_plan(self, **values):
        row = ApprovalRow(
            values["approval_id"],
            values["plan_id"],
            values["approver_id"],
            deepcopy(values["snapshot"]),
            values["snapshot_sha256"],
            values["state_fingerprint"],
            values["decided_at"],
            None,
        )
        self.db.approvals[row.id] = row
        Plans(self.db).transition_state(row.plan_id, from_state="validated", to_state="approved")
        return row

    def get_unspent_for_plan(self, plan_id):
        return next(
            (
                a
                for a in self.db.approvals.values()
                if a.plan_id == plan_id and a.readback_invalidated_at is None
            ),
            None,
        )

    def spend_approvals_for_plan(self, plan_id, *, invalidated_at):
        for aid, row in self.db.approvals.items():
            if row.plan_id == plan_id:
                self.db.approvals[aid] = replace(row, readback_invalidated_at=invalidated_at)
        return 1


class Runs:
    def __init__(self, uow):
        self.db = uow

    def submit_initial(self, **values):
        row = SimpleNamespace(
            id=values["run_id"],
            plan_id=values["plan_id"],
            approval_id=values["approval_id"],
            snapshot_sha256=values["snapshot_sha256"],
            state="queued",
            is_resume=False,
            outcome=None,
        )
        self.db.runs.append(row)
        return row

    def submit_resume(self, **values):
        row = SimpleNamespace(
            id=values["run_id"], **{k: v for k, v in values.items() if k != "run_id"}
        )
        self.db.runs.append(row)
        return row

    def get(self, run_id):
        return next((r for r in self.db.runs if r.id == run_id), None)


@pytest.fixture
def planner(monkeypatch):
    import authsvc.planner.service as mod

    db = Tx()
    for name, value in [("PlanRepo", Plans), ("ApprovalRepo", Approvals), ("RunRepo", Runs)]:
        monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(
        mod, "EnvironmentRepo", lambda uow: SimpleNamespace(get=lambda env: db.environment)
    )
    monkeypatch.setattr(
        mod, "lock_environment_workflow", lambda uow, env: db.events.append("serialize")
    )
    state = {"exists": True, "running": True, "state": "running"}

    def readback(env):
        assert not db.active, "external readback must be outside retry callback"
        return deepcopy(state)

    service = mod.PlannerService(db, Auth(db), SimpleNamespace(now=lambda: NOW), readback)
    monkeypatch.setattr(service, "_refs", lambda uow, env: [])
    monkeypatch.setattr(service, "_iam_settings", lambda uow, env: {})
    monkeypatch.setattr(service, "_reconciled_after_latest_run", lambda uow, env, runs: True)
    monkeypatch.setattr(
        service, "_runs", lambda uow, plan_id: [r for r in db.runs if r.plan_id == plan_id]
    )
    monkeypatch.setattr(
        service,
        "_approved_for_environment",
        lambda uow, env: [
            p for p in db.plans.values() if p.environment_id == env and p.state == "approved"
        ],
    )
    monkeypatch.setattr(service, "_audit", lambda *args, **kwargs: db.events.append("audit"))
    return mod, db, state, service


def approved(planner):
    _mod, db, _state, service = planner
    plan = service.create_plan("token", db.environment.id, "stop")
    service.validate_plan("token", plan.id)
    approval = service.approve_plan("token", plan.id)
    return plan, approval


def test_create_validate_approve_submit_and_no_second_initial(planner):
    _mod, db, _state, service = planner
    plan, approval = approved(planner)
    assert approval.snapshot["steps"] == db.plans[plan.id].steps
    assert approval.snapshot["secret_refs"] == []
    assert db.plans[plan.id].state == "approved"
    first_plan_lock = db.events.index("plan_lock")
    assert "serialize" in db.events[:first_plan_lock]
    run = service.submit_plan("token", plan.id)
    assert run.snapshot_sha256 == approval.snapshot_sha256
    with pytest.raises(AuthSvcError):
        service.submit_plan("token", plan.id)
    assert len(db.runs) == 1


def test_readback_change_demotes_and_spends_approval_before_error(planner):
    _mod, db, state, service = planner
    plan, approval = approved(planner)
    state["running"] = False
    with pytest.raises(AuthSvcError):
        service.submit_plan("token", plan.id)
    assert db.plans[plan.id].state == "validated"
    assert db.approvals[approval.id].readback_invalidated_at == NOW
    assert db.runs == []


def test_second_approval_live_supersede_and_terminal_supersede(planner):
    _mod, db, _state, service = planner
    plan, _approval = approved(planner)
    other = service.create_plan("token", db.environment.id, "stop")
    service.validate_plan("token", other.id)
    with pytest.raises(AuthSvcError):
        service.approve_plan("token", other.id)
    run = service.submit_plan("token", plan.id)
    with pytest.raises(AuthSvcError):
        service.supersede_plan("token", plan.id)
    run.state = "finished"
    run.outcome = "failed"
    db.plans[plan.id] = replace(db.plans[plan.id], resume_only=True)
    assert service.supersede_plan("token", plan.id).state == "superseded"
    with pytest.raises(AuthSvcError):
        service.approve_plan("token", plan.id)
    assert service.approve_plan("token", other.id).plan_id == other.id


def test_untrusted_resume_report_refused_and_indeterminate_supersedes(planner):
    _mod, db, _state, service = planner
    service._refs = lambda uow, env: [
        {
            "name": "iam_service_client_secret",
            "ref": "authsvc/test/service",
            "version": 1,
            "class": "runtime",
        },
        {
            "name": "iam_probe_password",
            "ref": "authsvc/test/probe",
            "version": 1,
            "class": "runtime",
        },
    ]
    plan = service.create_plan("token", db.environment.id, "configure")
    service.validate_plan("token", plan.id)
    service.approve_plan("token", plan.id)
    run = service.submit_plan("token", plan.id)
    run.state = "finished"
    run.outcome = "partially_applied"
    db.plans[plan.id] = replace(db.plans[plan.id], resume_only=True)
    with pytest.raises(AuthSvcError):
        service.resume_plan(
            "token",
            plan.id,
            run.id,
            readback={"consistent": True, "states": {1: "applied", 2: "not_applied"}},
        )
    assert db.plans[plan.id].state == "approved"

    def report(rid):
        return {"consistent": True, "states": {1: "applied", 2: "indeterminate"}}

    with pytest.raises(AuthSvcError):
        service.resume_plan("token", plan.id, run.id, readback=report)
    assert db.plans[plan.id].state == "superseded"


def test_executed_supersede_requires_persisted_reconciliation(planner):
    _mod, db, _state, service = planner
    plan, _approval = approved(planner)
    run = service.submit_plan("token", plan.id)
    run.state = "finished"
    run.outcome = "failed"
    db.plans[plan.id] = replace(db.plans[plan.id], resume_only=True)
    service._reconciled_after_latest_run = lambda uow, env, runs: False
    with pytest.raises(AuthSvcError, match="reconciliation"):
        service.supersede_plan("token", plan.id)
    assert db.plans[plan.id].state == "approved"


def test_persisted_iam_change_before_approval_requires_new_plan(planner):
    _mod, db, _state, service = planner
    service._refs = lambda uow, env: [
        {
            "name": "iam_service_client_secret",
            "ref": "authsvc/test/service",
            "version": 1,
            "class": "runtime",
        },
        {
            "name": "iam_probe_password",
            "ref": "authsvc/test/probe",
            "version": 1,
            "class": "runtime",
        },
    ]
    desired = {"realm": "first"}
    service._iam_settings = lambda uow, env: deepcopy(desired)
    plan = service.create_plan("token", db.environment.id, "configure")
    assert plan.steps[0]["args"]["realm"] == "first"
    service.validate_plan("token", plan.id)
    desired["realm"] = "second"
    with pytest.raises(AuthSvcError, match="IAM settings changed"):
        service.approve_plan("token", plan.id)
    assert db.plans[plan.id].state == "validated"


def test_resume_of_a_destroy_plan_needs_the_removal_permission(planner):
    from authsvc.core.errors import PermissionDenied

    _mod, db, _state, service = planner
    checked = []

    def require(principal, action, scope):
        checked.append((action, scope.explicit))
        if action == "RA-05" and not scope.explicit:
            raise PermissionDenied("Operation is not permitted for this account and scope.")

    service.auth.permissions = SimpleNamespace(require=require)
    plan = service.create_plan("token", db.environment.id, "destroy")
    service.validate_plan("token", plan.id)
    service.approve_plan("token", plan.id)
    run = service.submit_plan("token", plan.id, explicit=True)
    run.state = "finished"
    run.outcome = "cancelled"
    db.plans[plan.id] = replace(db.plans[plan.id], resume_only=True)
    seqs = [step["seq"] for step in db.plans[plan.id].steps]
    states = dict.fromkeys(seqs, "not_applied")
    reads = []

    def report(run_id):
        reads.append(run_id)
        return {"consistent": True, "states": states}

    with pytest.raises(PermissionDenied):
        service.resume_plan("token", plan.id, run.id, readback=report)
    # The permission is checked before the stand is read back.
    assert reads == []
    assert len(db.runs) == 1
    assert db.plans[plan.id].state == "approved"

    resumed = service.resume_plan("token", plan.id, run.id, readback=report, explicit=True)
    assert resumed.resume_step_subset == seqs
    # Initial submission, the check before readback and the final transaction.
    assert checked.count(("RA-05", True)) == 3
    assert reads == [run.id]


def test_resume_checks_the_named_run_before_any_readback(planner):
    _mod, db, _state, service = planner
    plan, _approval = approved(planner)
    run = service.submit_plan("token", plan.id)
    db.plans[plan.id] = replace(db.plans[plan.id], resume_only=True)
    reads = []

    def report(run_id):
        reads.append(run_id)
        return {"consistent": True, "states": {}}

    # A run outside this plan (here an unknown id) and a run that has not finished
    # are refused before the stand and the IAM of that run are read.
    for named in (uuid4(), run.id):
        with pytest.raises(AuthSvcError, match="finished initial run"):
            service.resume_plan("token", plan.id, named, readback=report)
    assert reads == []
    assert len(db.runs) == 1
