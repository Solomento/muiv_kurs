from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from tests.integration.conftest import DatabaseUnderTest

from authsvc.core.enums import StepState
from authsvc.core.errors import AuthSvcError
from authsvc.storage.models import Step
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_projects import ProjectRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_steps import UNCHANGED, StepRepo, StepUpdatePatch
from authsvc.storage.repo_users import UserRepo
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

pytestmark = pytest.mark.integration_db

_DUMMY_DIGEST = "sha256:" + "ab" * 32
_SNAPSHOT_SHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture
def runtime_tx_runner(database: DatabaseUnderTest) -> Iterator[DatabaseTransactions]:
    url = make_url(database.runtime_dsn)
    host = url.host or "localhost"
    port = int(url.port) if url.port is not None else database.port
    database_name = url.database or database.database
    user = url.username or database.runtime_role
    password = url.password or ""

    engine: Engine = runtime_engine(
        host=host,
        port=port,
        database=database_name,
        user=user,
        password_provider=lambda: password,
    )
    runner = DatabaseTransactions(session_factory=lambda: Session(bind=engine))
    try:
        yield runner
    finally:
        engine.dispose()


@pytest.fixture
def approved_test_fixture(runtime_tx_runner: DatabaseTransactions) -> dict[str, Any]:
    ts = _now()
    user_id = uuid.uuid4()
    proj_id = uuid.uuid4()
    env_id = uuid.uuid4()
    plan_id = uuid.uuid4()
    appr_id = uuid.uuid4()

    def _setup(uow: UnitOfWork) -> dict[str, Any]:
        UserRepo(uow).create(
            username=f"user_{user_id.hex[:8]}",
            password_scrypt="scrypt$dummy",
            created_at=ts,
            user_id=user_id,
        )
        ProjectRepo(uow).create(
            name=f"proj_{proj_id.hex[:8]}",
            description="test project",
            created_at=ts,
            project_id=proj_id,
        )
        env_repo = EnvironmentRepo(uow)
        env_repo.create(
            env_id=env_id,
            installation_id=uuid.uuid4(),
            project_id=proj_id,
            iam_version="26.3.0",
            pg_major=18,
            iam_digest=_DUMMY_DIGEST,
            pg_digest=_DUMMY_DIGEST,
            amd64_manifest_digests={"linux/amd64": _DUMMY_DIGEST},
            stand_dir="/tmp/stand",
            compose_project_name=f"comp_{env_id.hex[:8]}",
            ports={"keycloak_http": 8080, "postgres": 5432},
            container_env={"KC_HEALTH_ENABLED": True},
            daemon_id="daemon-1",
            daemon_root_dir="/tmp/daemon",
            docker_context="default",
            daemon_rootless=True,
            created_at=ts,
        )
        env_repo.update_state(env_id, state="ready")
        plan_repo = PlanRepo(uow)
        plan_repo.create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="1.0",
            steps=[
                {"seq": 1, "action": "init"},
                {"seq": 2, "action": "deploy"},
                {"seq": 3, "action": "verify"},
            ],
            created_at=ts,
        )
        plan_repo.transition_state(plan_id, from_state="draft", to_state="validated")
        ApprovalRepo(uow).approve_plan(
            approval_id=appr_id,
            plan_id=plan_id,
            approver_id=user_id,
            snapshot={
                "steps": [
                    {"seq": 1, "action": "init"},
                    {"seq": 2, "action": "deploy"},
                    {"seq": 3, "action": "verify"},
                ]
            },
            snapshot_sha256=_SNAPSHOT_SHA,
            state_fingerprint="fp-test",
            decided_at=ts,
        )
        return {
            "user_id": user_id,
            "project_id": proj_id,
            "environment_id": env_id,
            "plan_id": plan_id,
            "approval_id": appr_id,
        }

    return runtime_tx_runner.run_db_tx(_setup)


def _create_queued_run(
    runner: DatabaseTransactions, fixture: dict[str, Any], *, run_id: uuid.UUID | None = None
) -> uuid.UUID:
    actual_run_id = run_id or uuid.uuid4()

    def _op(uow: UnitOfWork) -> uuid.UUID:
        RunRepo(uow).submit_initial(
            run_id=actual_run_id,
            plan_id=fixture["plan_id"],
            approval_id=fixture["approval_id"],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=fixture["user_id"],
            environment_id=fixture["environment_id"],
        )
        return actual_run_id

    return runner.run_db_tx(_op)


def _start_run(runner: DatabaseTransactions, run_id: uuid.UUID) -> int:
    t0 = _now()

    def _op(uow: UnitOfWork) -> int:
        return RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1001,
            owner_pid_start_ticks=12345,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t0 + timedelta(seconds=60),
            started_at=t0,
        )

    return runner.run_db_tx(_op)


def test_create_steps_crud_ordering_and_missing(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)

    # Empty steps
    empty_res = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).create_steps(run_id, ()))
    assert empty_res == ()

    # 2+ steps out of order
    steps_input = (
        (2, "deploy", {"target": "vm2"}),
        (1, "init", {"clean": True}),
    )
    created = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, steps_input)
    )
    assert len(created) == 2
    assert created[0].seq == 1
    assert created[0].adapter_action == "init"
    assert created[0].args_frozen == {"clean": True}
    assert created[0].state == StepState.PENDING.value
    assert created[0].result is None
    assert created[0].consequences is None
    assert created[0].started_at is None
    assert created[0].finished_at is None

    assert created[1].seq == 2
    assert created[1].adapter_action == "deploy"

    # list_for_run ordered readback
    listed = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).list_for_run(run_id))
    assert len(listed) == 2
    assert listed[0].id == created[0].id
    assert listed[0].seq == 1
    assert listed[1].id == created[1].id
    assert listed[1].seq == 2

    # get single step
    fetched = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(created[0].id))
    assert fetched is not None
    assert fetched.id == created[0].id
    assert fetched.seq == 1

    # missing get
    missing = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(uuid.uuid4()))
    assert missing is None


def test_create_steps_duplicate_seq_atomic_rollback(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    steps_input = (
        (1, "init", {"k": 1}),
        (1, "dup_init", {"k": 2}),
    )
    with pytest.raises(AuthSvcError, match="Duplicate step sequence"):
        runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).create_steps(run_id, steps_input))

    listed = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).list_for_run(run_id))
    assert len(listed) == 0


def test_create_steps_allowed_parent_states_and_refusals(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    gen = _start_run(runtime_tx_runner, run_id)

    # Step create on running parent
    s_running = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "act1", {}),))
    )
    assert len(s_running) == 1

    # Mark parent reconciling
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).mark_reconciling(run_id, expected_fencing_generation=gen)
    )

    # Step create on reconciling parent
    s_reconciling = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((2, "act2", {}),))
    )
    assert len(s_reconciling) == 1

    # Quarantine environment while parent is reconciling -> refuse create_steps
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            approved_test_fixture["environment_id"],
            actor_user_id=approved_test_fixture["user_id"],
            actor_role="admin",
            occurred_at=_now(),
            detail={},
        )
    )
    with pytest.raises(AuthSvcError, match="quarantined"):
        runtime_tx_runner.run_db_tx(
            lambda uow: StepRepo(uow).create_steps(run_id, ((3, "act3", {}),))
        )

    # Legal workflow: parent is live reconciling under quarantined environment.
    # Must call finish_fenced_interrupted to release active slot BEFORE clear_quarantine.
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish_fenced_interrupted(
            run_id,
            expected_fencing_generation=gen,
            at=_now(),
        )
    )

    # Clear quarantine legally now that slot is released
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).clear_quarantine(
            approved_test_fixture["environment_id"],
            actor_user_id=approved_test_fixture["user_id"],
            actor_role="admin",
            occurred_at=_now(),
            detail={},
        )
    )

    # Parent run is finished (interrupted) -> refuse create_steps
    with pytest.raises(AuthSvcError, match="finished"):
        runtime_tx_runner.run_db_tx(
            lambda uow: StepRepo(uow).create_steps(run_id, ((4, "act4", {}),))
        )


def test_normal_lifecycle_running_self_update_and_terminal(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    gen = _start_run(runtime_tx_runner, run_id)

    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "exec", {"v": 1}),))
    )
    step_id = steps[0].id
    t_start = _now()

    # PENDING -> RUNNING
    p1 = StepUpdatePatch(target_state=StepState.RUNNING.value, started_at=t_start)
    ok1 = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p1)
    )
    assert ok1 is True

    s_read = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert s_read is not None
    assert s_read.state == StepState.RUNNING.value
    assert s_read.started_at is not None

    # RUNNING -> RUNNING self-update (heartbeat/in-flight inspection)
    p2 = StepUpdatePatch(target_state=StepState.RUNNING.value, result={"in_flight": True})
    ok2 = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p2)
    )
    assert ok2 is True

    s_read2 = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert s_read2 is not None
    assert s_read2.state == StepState.RUNNING.value
    assert s_read2.result == {"in_flight": True}

    # RUNNING -> SUCCEEDED terminal
    t_end = _now() + timedelta(seconds=1)
    p3 = StepUpdatePatch(
        target_state=StepState.SUCCEEDED.value,
        result={"ok": True},
        consequences={"mutated": 5},
        finished_at=t_end,
    )
    ok3 = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p3)
    )
    assert ok3 is True

    s_read3 = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert s_read3 is not None
    assert s_read3.state == StepState.SUCCEEDED.value
    assert s_read3.result == {"ok": True}
    assert s_read3.consequences == {"mutated": 5}
    assert s_read3.finished_at is not None

    # Terminal step cannot transition
    p_term = StepUpdatePatch(target_state=StepState.FAILED.value)
    ok_term = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen, patch=p_term
        )
    )
    assert ok_term is False


def test_invalid_transitions_and_illegal_edges(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    gen = _start_run(runtime_tx_runner, run_id)

    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "exec", {}),))
    )
    step_id = steps[0].id

    # PENDING -> PENDING (not allowed)
    p_pend = StepUpdatePatch(target_state=StepState.PENDING.value)
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen, patch=p_pend
        )
    )

    # PENDING -> SUCCEEDED direct (not allowed)
    p_succ = StepUpdatePatch(target_state=StepState.SUCCEEDED.value)
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen, patch=p_succ
        )
    )

    # Unknown state string
    p_bogus = StepUpdatePatch(target_state="UNKNOWN_STATE")
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen, patch=p_bogus
        )
    )


def test_unchanged_vs_explicit_none_sql_null_and_time_constraint(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    gen = _start_run(runtime_tx_runner, run_id)
    t0 = _now()

    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "exec", {}),))
    )
    step_id = steps[0].id

    # Move to RUNNING with result and consequences set
    p1 = StepUpdatePatch(
        target_state=StepState.RUNNING.value,
        started_at=t0,
        result={"r": 1},
        consequences={"c": 2},
    )
    assert runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p1)
    )

    # UNCHANGED preserves stored fields
    p2 = StepUpdatePatch(
        target_state=StepState.RUNNING.value,
        result=UNCHANGED,
        consequences=UNCHANGED,
        started_at=UNCHANGED,
    )
    assert runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p2)
    )
    r2 = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert r2 is not None
    assert r2.result == {"r": 1}
    assert r2.consequences == {"c": 2}
    assert r2.started_at == t0

    # Explicit None writes SQL NULL (verify with raw SQL 'IS NULL' vs JSON 'null')
    p3 = StepUpdatePatch(
        target_state=StepState.RUNNING.value,
        result=None,
        consequences=None,
    )
    assert runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p3)
    )

    def _check_sql_null(uow: UnitOfWork) -> tuple[bool, bool]:
        stmt = select(
            Step.__table__.c.result.is_(None),
            Step.__table__.c.consequences.is_(None),
        ).where(Step.__table__.c.id == step_id)
        res = uow.session.execute(stmt).one()
        return res[0], res[1]

    is_res_null, is_cons_null = runtime_tx_runner.run_db_tx(_check_sql_null)
    assert is_res_null is True
    assert is_cons_null is True

    # Time constraint rollback: finished_at < started_at violates ck_step_times
    bad_time = t0 - timedelta(hours=1)
    p_bad_time = StepUpdatePatch(
        target_state=StepState.SUCCEEDED.value,
        finished_at=bad_time,
    )
    with pytest.raises(AuthSvcError, match=r"ck_step_times|Database operation failed"):
        runtime_tx_runner.run_db_tx(
            lambda uow: StepRepo(uow).update_step(
                step_id, expected_fencing_generation=gen, patch=p_bad_time
            )
        )

    # Check state was not updated to SUCCEEDED
    r_fresh = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert r_fresh is not None
    assert r_fresh.state == StepState.RUNNING.value


def test_branch_b_reconciling_and_precheck_refusals(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "exec", {}),))
    )
    step_id = steps[0].id

    # (1) Parent queued -> update_step refused
    p = StepUpdatePatch(target_state=StepState.RUNNING.value)
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=0, patch=p)
    )

    gen = _start_run(runtime_tx_runner, run_id)

    # (2) Expected counter mismatch -> precheck returns False
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen + 99, patch=p
        )
    )

    # (3) Normal reconciling parent update succeeds
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).mark_reconciling(run_id, expected_fencing_generation=gen)
    )
    assert runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p)
    )
    cur = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert cur is not None
    assert cur.state == StepState.RUNNING.value

    # (4) Quarantined environment -> returns False
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            approved_test_fixture["environment_id"],
            actor_user_id=approved_test_fixture["user_id"],
            actor_role="admin",
            occurred_at=_now(),
            detail={},
        )
    )
    p_succ = StepUpdatePatch(target_state=StepState.SUCCEEDED.value)
    assert not runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id, expected_fencing_generation=gen, patch=p_succ
        )
    )
    cur_after_q = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert cur_after_q is not None
    assert cur_after_q.state == StepState.RUNNING.value


def test_branch_a_finished_never_started_cancellation(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(
            run_id,
            (
                (1, "exec1", {}),
                (2, "exec2", {}),
            ),
        )
    )
    step_id1 = steps[0].id
    step_id2 = steps[1].id

    # Request cancellation on queued run
    runtime_tx_runner.run_db_tx(lambda uow: RunRepo(uow).request_cancellation(run_id))

    # Finish parent run with cancelled outcome
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish(
            run_id,
            expected_fencing_generation=0,
            outcome="cancelled",
            at=_now(),
        )
    )

    # Advance environment counter and quarantine environment
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            approved_test_fixture["environment_id"],
            actor_user_id=approved_test_fixture["user_id"],
            actor_role="admin",
            occurred_at=_now(),
            detail={},
        )
    )

    # Negative: target_state other than CANCELLED refused on an active PENDING step
    p_other = StepUpdatePatch(target_state=StepState.FAILED.value)
    ok_other = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id2, expected_fencing_generation=999, patch=p_other
        )
    )
    assert ok_other is False
    s_pending2 = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id2))
    assert s_pending2 is not None
    assert s_pending2.state == StepState.PENDING.value

    # Branch A cancellation update should succeed despite quarantined env and stale gen
    p_cancel = StepUpdatePatch(target_state=StepState.CANCELLED.value)
    ok_cancel = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id1, expected_fencing_generation=999, patch=p_cancel
        )
    )
    assert ok_cancel is True

    s_cancel = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id1))
    assert s_cancel is not None
    assert s_cancel.state == StepState.CANCELLED.value


def test_branch_a_historical_cancel_after_supersede_and_slot_held_by_new_run(
    runtime_tx_runner: DatabaseTransactions, approved_test_fixture: dict[str, Any]
) -> None:
    run_id1 = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    steps1 = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id1, ((1, "act", {}),))
    )
    step_id1 = steps1[0].id

    # Cancel and finish run 1
    runtime_tx_runner.run_db_tx(lambda uow: RunRepo(uow).request_cancellation(run_id1))
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish(
            run_id1,
            expected_fencing_generation=0,
            outcome="cancelled",
            at=_now(),
        )
    )

    # Supersede plan 1 so environment has no 2 approved plans
    ts = _now()
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).mark_superseded(
            approved_test_fixture["plan_id"], invalidated_at=ts
        )
    )

    # Setup new draft plan 2 and approve
    plan2_id = uuid.uuid4()
    appr2_id = uuid.uuid4()

    def _setup_plan2(uow: UnitOfWork) -> None:
        p_repo = PlanRepo(uow)
        p_repo.create_draft(
            plan_id=plan2_id,
            environment_id=approved_test_fixture["environment_id"],
            author_id=approved_test_fixture["user_id"],
            template_version="1.0",
            steps=[{"seq": 1, "action": "init"}],
            created_at=ts,
        )
        p_repo.transition_state(plan2_id, from_state="draft", to_state="validated")
        ApprovalRepo(uow).approve_plan(
            approval_id=appr2_id,
            plan_id=plan2_id,
            approver_id=approved_test_fixture["user_id"],
            snapshot={"steps": [{"seq": 1, "action": "init"}]},
            snapshot_sha256=_SNAPSHOT_SHA,
            state_fingerprint="fp-2",
            decided_at=ts,
        )

    runtime_tx_runner.run_db_tx(_setup_plan2)

    # Create and start run 2 so it occupies active_run_id
    run2_id = uuid.uuid4()

    def _submit_run2(uow: UnitOfWork) -> None:
        RunRepo(uow).submit_initial(
            run_id=run2_id,
            plan_id=plan2_id,
            approval_id=appr2_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=approved_test_fixture["user_id"],
            environment_id=approved_test_fixture["environment_id"],
        )

    runtime_tx_runner.run_db_tx(_submit_run2)
    _start_run(runtime_tx_runner, run2_id)

    # Historical cancel on step1 should succeed even though env active_run_id is now run2_id
    p_cancel = StepUpdatePatch(target_state=StepState.CANCELLED.value)
    ok = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).update_step(
            step_id1, expected_fencing_generation=0, patch=p_cancel
        )
    )
    assert ok is True

    s1 = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id1))
    assert s1 is not None
    assert s1.state == StepState.CANCELLED.value


def test_lock_mode_probe_key_share_compatible_and_share_conflict(
    database: DatabaseUnderTest,
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture: dict[str, Any],
) -> None:
    run_id = _create_queued_run(runtime_tx_runner, approved_test_fixture)
    gen = _start_run(runtime_tx_runner, run_id)
    steps = runtime_tx_runner.run_db_tx(
        lambda uow: StepRepo(uow).create_steps(run_id, ((1, "exec", {}),))
    )
    step_id = steps[0].id
    env_id = approved_test_fixture["environment_id"]

    # Inside one active UoW, call actual StepRepo.update_step FIRST.
    # Then probe locks acquired by StepRepo using independent PG connection.
    probe_run_key_share_succeeded = False
    probe_env_key_share_succeeded = False
    probe_run_share_conflicted = False
    probe_env_share_conflicted = False

    def _tx_callback(uow: UnitOfWork) -> bool:
        nonlocal probe_run_key_share_succeeded, probe_env_key_share_succeeded
        nonlocal probe_run_share_conflicted, probe_env_share_conflicted

        p = StepUpdatePatch(target_state=StepState.RUNNING.value)
        updated = StepRepo(uow).update_step(step_id, expected_fencing_generation=gen, patch=p)
        assert updated is True

        # Independent connection probe 1: FOR KEY SHARE on run and env should succeed immediately
        with database.connect_runtime() as conn1, conn1.cursor() as cur1:
            cur1.execute("SET statement_timeout = 2000;")
            cur1.execute("SELECT id FROM run WHERE id = %s FOR KEY SHARE;", (run_id,))
            if cur1.fetchone() is not None:
                probe_run_key_share_succeeded = True
            cur1.execute("SELECT id FROM environment WHERE id = %s FOR KEY SHARE;", (env_id,))
            if cur1.fetchone() is not None:
                probe_env_key_share_succeeded = True

        # Independent connection probe 2: FOR SHARE on run and env conflicts with FOR NO KEY UPDATE
        with database.connect_runtime() as conn2, conn2.cursor() as cur2:
            cur2.execute("SET lock_timeout = 200;")
            try:
                cur2.execute("SELECT id FROM run WHERE id = %s FOR SHARE;", (run_id,))
            except psycopg.errors.LockNotAvailable:
                probe_run_share_conflicted = True
            try:
                cur2.execute("SELECT id FROM environment WHERE id = %s FOR SHARE;", (env_id,))
            except psycopg.errors.LockNotAvailable:
                probe_env_share_conflicted = True

        return updated

    ok = runtime_tx_runner.run_db_tx(_tx_callback)
    assert ok is True
    assert probe_run_key_share_succeeded is True
    assert probe_env_key_share_succeeded is True
    assert probe_run_share_conflicted is True
    assert probe_env_share_conflicted is True

    # Fresh readback after commit
    fresh_step = runtime_tx_runner.run_db_tx(lambda uow: StepRepo(uow).get(step_id))
    assert fresh_step is not None
    assert fresh_step.state == StepState.RUNNING.value
