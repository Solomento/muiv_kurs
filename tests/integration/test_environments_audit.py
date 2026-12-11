from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from tests.integration.conftest import DatabaseUnderTest
from tests.integration.seed import (
    approve_plan,
    create_environment,
    create_plan,
    create_project,
    create_run,
    create_user,
    now,
    start_run,
)

from authsvc.core.errors import AuthSvcError
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import (
    EnvironmentRepo,
    SlotReleaseResult,
    SlotReleaseState,
)
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

pytestmark = pytest.mark.integration_db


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


def test_environment_create_get_and_defaults(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    project_id_str = create_project(owner_connection, "env-test-proj")
    project_id = uuid.UUID(project_id_str)
    env_id = uuid.uuid4()
    installation_id = uuid.uuid4()
    digest = "sha256:" + "ab" * 32
    created_at = now()

    def _create(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        return repo.create(
            env_id=env_id,
            installation_id=installation_id,
            project_id=project_id,
            iam_version="26.3.0",
            pg_major=18,
            iam_digest=digest,
            pg_digest=digest,
            amd64_manifest_digests={"linux/amd64": digest},
            stand_dir="/tmp/stand-1",
            compose_project_name="compose_1",
            ports={"keycloak_http": 8080, "postgres": 5432},
            container_env={"KC_HEALTH_ENABLED": True},
            daemon_id="daemon-1",
            daemon_root_dir="/tmp/daemon-1",
            docker_context="default",
            daemon_rootless=True,
            created_at=created_at,
        )

    created_row = runtime_tx_runner.run_db_tx(_create)
    assert created_row.id == env_id
    assert created_row.state == "unknown"
    assert created_row.quarantined is False
    assert created_row.fencing_generation == 0
    assert created_row.active_run_id is None
    assert created_row.removed_at is None

    def _get(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        return repo.get(env_id)

    fetched = runtime_tx_runner.run_db_tx(_get)
    assert fetched is not None
    assert fetched.id == env_id
    assert fetched.project_id == project_id
    assert fetched.ports == {"keycloak_http": 8080, "postgres": 5432}
    assert fetched.container_env == {"KC_HEALTH_ENABLED": True}

    missing = runtime_tx_runner.run_db_tx(lambda uow: EnvironmentRepo(uow).get(uuid.uuid4()))
    assert missing is None


def test_environment_check_constraints_rejected(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    project_id = uuid.UUID(create_project(owner_connection, "env-ck-proj"))
    valid_digest = "sha256:" + "ab" * 32

    def _bad_ports(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        repo.create(
            env_id=uuid.uuid4(),
            installation_id=uuid.uuid4(),
            project_id=project_id,
            iam_version="26.3.0",
            pg_major=18,
            iam_digest=valid_digest,
            pg_digest=valid_digest,
            amd64_manifest_digests={"linux/amd64": valid_digest},
            stand_dir="/tmp/stand-bad-ports",
            compose_project_name="compose_bad_ports",
            ports={"keycloak_http": 999999, "postgres": 5432},
            container_env={},
            daemon_id="daemon-1",
            daemon_root_dir="/tmp/daemon-1",
            docker_context="default",
            daemon_rootless=True,
            created_at=now(),
        )

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 23514"):
        runtime_tx_runner.run_db_tx(_bad_ports)


def test_environment_lock_and_update_state(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    proj_id_str = create_project(owner_connection, "lock-state-proj")
    env_id_str = create_environment(owner_connection, proj_id_str, state="unknown")
    env_id = uuid.UUID(env_id_str)

    def _lock_and_update(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        locked = repo.lock_environment(env_id)
        assert locked is not None
        assert locked.state == "unknown"
        updated = repo.update_state(env_id, state="ready")
        assert updated is True
        return repo.get(env_id)

    row = runtime_tx_runner.run_db_tx(_lock_and_update)
    assert row is not None
    assert row.state == "ready"
    assert row.fencing_generation == 0

    missing_id = uuid.uuid4()
    res = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).update_state(missing_id, state="ready")
    )
    assert res is False

    def _invalid_state(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        repo.update_state(env_id, state="invalid_status")

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 23514"):
        runtime_tx_runner.run_db_tx(_invalid_state)


def test_quarantine_audit_and_rollback_on_failure(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id = uuid.UUID(create_user(owner_connection, "quarantine_actor"))
    proj_id_str = create_project(owner_connection, "quarantine-proj")
    env_id = uuid.UUID(create_environment(owner_connection, proj_id_str, state="ready"))

    def _quarantine(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        return repo.quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            occurred_at=now(),
            detail={"reason": "lease_expired"},
        )

    new_gen = runtime_tx_runner.run_db_tx(_quarantine)
    assert new_gen == 1

    def _verify_quarantine(uow: UnitOfWork):
        env_repo = EnvironmentRepo(uow)
        audit_repo = AuditRepo(uow)
        env_row = env_repo.get(env_id)
        assert env_row is not None
        assert env_row.quarantined is True
        assert env_row.fencing_generation == 1
        events = audit_repo.query(environment_id=env_id)
        assert len(events) == 1
        assert events[0].action_code == "environment.quarantined"
        assert events[0].detail == {"reason": "lease_expired"}
        assert events[0].actor_user_id == user_id

    runtime_tx_runner.run_db_tx(_verify_quarantine)

    noop_gen = runtime_tx_runner.run_db_tx(_quarantine)
    assert noop_gen == 0

    env_id_fail = uuid.UUID(create_environment(owner_connection, proj_id_str, state="ready"))

    def _failing_quarantine(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        repo.quarantine(
            env_id_fail,
            actor_user_id=user_id,
            actor_role="administrator",
            occurred_at=now(),
            detail={"reason": "should_rollback"},
        )
        raise RuntimeError("Simulated unexpected crash before commit")

    with pytest.raises(RuntimeError, match="Simulated unexpected crash before commit"):
        runtime_tx_runner.run_db_tx(_failing_quarantine)

    def _verify_rollback(uow: UnitOfWork):
        env_repo = EnvironmentRepo(uow)
        audit_repo = AuditRepo(uow)
        env_row = env_repo.get(env_id_fail)
        assert env_row is not None
        assert env_row.quarantined is False
        assert env_row.fencing_generation == 0
        events = audit_repo.query(environment_id=env_id_fail)
        assert len(events) == 0

    runtime_tx_runner.run_db_tx(_verify_rollback)


def test_clear_quarantine_preconditions_and_success(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id = uuid.UUID(create_user(owner_connection, "clearance_actor"))
    proj_id_str = create_project(owner_connection, "clearance-proj")
    env_id = uuid.UUID(create_environment(owner_connection, proj_id_str, state="ready"))

    t_quar = now()
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            occurred_at=t_quar,
            detail={"step": "enter_quarantine"},
        )
    )

    t_clear = t_quar + timedelta(seconds=1)
    cleared_gen = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            detail={"cleared": True},
            occurred_at=t_clear,
        )
    )
    assert cleared_gen == 2

    def _verify_clearance(uow: UnitOfWork):
        env_repo = EnvironmentRepo(uow)
        audit_repo = AuditRepo(uow)
        env_row = env_repo.get(env_id)
        assert env_row is not None
        assert env_row.quarantined is False
        assert env_row.state == "unknown"
        assert env_row.fencing_generation == 2

        events = audit_repo.query(environment_id=env_id)
        assert len(events) == 2
        codes = [e.action_code for e in events]
        assert codes == ["environment.quarantined", "environment.quarantine_cleared"]

    runtime_tx_runner.run_db_tx(_verify_clearance)

    noop_clear = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            detail={"cleared": True},
            occurred_at=now(),
        )
    )
    assert noop_clear == 0


def test_clear_quarantine_rollback_on_failure(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id = uuid.UUID(create_user(owner_connection, "clearance_rb_actor"))
    proj_id_str = create_project(owner_connection, "clearance-rb-proj")
    env_id = uuid.UUID(create_environment(owner_connection, proj_id_str, state="ready"))

    t_quar = now()
    gen_after_quarantine = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            occurred_at=t_quar,
            detail={"step": "enter_quarantine"},
        )
    )
    assert gen_after_quarantine == 1

    def _failing_clearance(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        repo.clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            detail={"clear_attempt": "will_abort"},
            occurred_at=now(),
        )
        raise RuntimeError("Simulated abort during clearance before commit")

    with pytest.raises(RuntimeError, match="Simulated abort during clearance before commit"):
        runtime_tx_runner.run_db_tx(_failing_clearance)

    def _verify_clearance_rolled_back(uow: UnitOfWork):
        env_repo = EnvironmentRepo(uow)
        audit_repo = AuditRepo(uow)
        env_row = env_repo.get(env_id)
        assert env_row is not None
        assert env_row.quarantined is True
        assert env_row.state == "ready"
        assert env_row.fencing_generation == 1
        events = audit_repo.query(environment_id=env_id)
        assert len(events) == 1
        assert events[0].action_code == "environment.quarantined"

    runtime_tx_runner.run_db_tx(_verify_clearance_rolled_back)

    t_clear_ok = now()
    gen_after_clear = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            detail={"clear_attempt": "success"},
            occurred_at=t_clear_ok,
        )
    )
    assert gen_after_clear == 2

    def _verify_subsequent_clear_succeeded(uow: UnitOfWork):
        env_repo = EnvironmentRepo(uow)
        audit_repo = AuditRepo(uow)
        env_row = env_repo.get(env_id)
        assert env_row is not None
        assert env_row.quarantined is False
        assert env_row.state == "unknown"
        assert env_row.fencing_generation == 2
        events = audit_repo.query(environment_id=env_id)
        assert len(events) == 2
        codes = [e.action_code for e in events]
        assert codes == ["environment.quarantined", "environment.quarantine_cleared"]

    runtime_tx_runner.run_db_tx(_verify_subsequent_clear_succeeded)


def test_clear_quarantine_rejected_if_run_is_live(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id_str = create_user(owner_connection, "live_runner_user")
    user_id = uuid.UUID(user_id_str)
    proj_id_str = create_project(owner_connection, "live-run-clear-proj")
    env_id_str = create_environment(owner_connection, proj_id_str, state="ready")
    env_id = uuid.UUID(env_id_str)

    plan_id_str = create_plan(owner_connection, environment_id=env_id_str, author_id=user_id_str)
    appr_id_str = approve_plan(owner_connection, plan_id=plan_id_str, approver_id=user_id_str)
    run_id_str = create_run(
        owner_connection,
        plan_id=plan_id_str,
        approval_id=appr_id_str,
        environment_id=env_id_str,
        submitter_id=user_id_str,
    )
    start_run(owner_connection, run_id=run_id_str, environment_id=env_id_str)

    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            occurred_at=now(),
            detail={"cause": "fenced_lease"},
        )
    )

    def _attempt_clearance_with_slot(uow: UnitOfWork):
        repo = EnvironmentRepo(uow)
        repo.clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="administrator",
            detail={"action": "force_clear"},
            occurred_at=now(),
        )

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 23514"):
        runtime_tx_runner.run_db_tx(_attempt_clearance_with_slot)


def test_release_active_run_variants(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id_str = create_user(owner_connection, "slot_user")
    proj_id_str = create_project(owner_connection, "slot-proj")
    env_id_str = create_environment(owner_connection, proj_id_str, state="ready")
    env_id = uuid.UUID(env_id_str)

    plan_id_str = create_plan(owner_connection, environment_id=env_id_str, author_id=user_id_str)
    appr_id_str = approve_plan(owner_connection, plan_id=plan_id_str, approver_id=user_id_str)
    run_id_str = create_run(
        owner_connection,
        plan_id=plan_id_str,
        approval_id=appr_id_str,
        environment_id=env_id_str,
        submitter_id=user_id_str,
    )
    run_id = uuid.UUID(run_id_str)
    other_run_id = uuid.uuid4()

    res_empty = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).release_active_run(env_id, run_id)
    )
    assert res_empty == SlotReleaseResult(SlotReleaseState.NOT_HELD, None)

    gen = start_run(owner_connection, run_id=run_id_str, environment_id=env_id_str)
    assert gen == 1

    res_other = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).release_active_run(env_id, other_run_id)
    )
    assert res_other == SlotReleaseResult(SlotReleaseState.HELD_BY_OTHER, run_id)

    def _finish_and_release(uow: UnitOfWork):
        uow.session.execute(
            text(
                "UPDATE run SET state = 'finished', outcome = 'succeeded', finished_at = :now "
                "WHERE id = :run_id"
            ),
            {"now": now(), "run_id": run_id},
        )
        repo = EnvironmentRepo(uow)
        return repo.release_active_run(env_id, run_id)

    res_cleared = runtime_tx_runner.run_db_tx(_finish_and_release)
    assert res_cleared == SlotReleaseResult(SlotReleaseState.CLEARED, run_id)

    row_after = runtime_tx_runner.run_db_tx(lambda uow: EnvironmentRepo(uow).get(env_id))
    assert row_after is not None
    assert row_after.active_run_id is None
    assert row_after.fencing_generation == 1


def test_mark_removed_g26_preconditions_and_write_once(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    proj_id_str = create_project(owner_connection, "remove-proj")
    env_id_unknown_str = create_environment(owner_connection, proj_id_str, state="unknown")
    env_id_unknown = uuid.UUID(env_id_unknown_str)

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 23514"):
        runtime_tx_runner.run_db_tx(
            lambda uow: EnvironmentRepo(uow).mark_removed(env_id_unknown, removed_at=now())
        )

    env_id_ready_str = create_environment(owner_connection, proj_id_str, state="ready")
    env_id_ready = uuid.UUID(env_id_ready_str)
    t_removed = now()

    res = runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).mark_removed(env_id_ready, removed_at=t_removed)
    )
    assert res is True

    env_after = runtime_tx_runner.run_db_tx(lambda uow: EnvironmentRepo(uow).get(env_id_ready))
    assert env_after is not None
    assert env_after.removed_at is not None

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 23514"):
        runtime_tx_runner.run_db_tx(
            lambda uow: EnvironmentRepo(uow).mark_removed(
                env_id_ready,
                removed_at=t_removed + timedelta(seconds=1),
            )
        )


def test_audit_append_readback_and_pagination(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    user_id = uuid.UUID(create_user(owner_connection, "audit_actor_1"))
    other_user_id = uuid.UUID(create_user(owner_connection, "audit_actor_2"))
    proj_id = uuid.UUID(create_project(owner_connection, "audit_proj"))
    env_id = uuid.UUID(create_environment(owner_connection, str(proj_id), state="ready"))

    base_time = now()
    t0 = base_time
    t1 = base_time + timedelta(seconds=10)
    t2 = base_time + timedelta(seconds=20)

    def _append_events(uow: UnitOfWork):
        repo = AuditRepo(uow)
        r1 = repo.append(
            occurred_at=t1,
            actor_user_id=user_id,
            actor_role="admin",
            action_code="test.event1",
            target_type="environment",
            target_id=str(env_id),
            project_id=proj_id,
            environment_id=env_id,
            outcome="success",
            detail={"seq": 1},
        )
        r2 = repo.append(
            occurred_at=t0,
            actor_user_id=user_id,
            actor_role="admin",
            action_code="test.event2",
            target_type="environment",
            target_id=str(env_id),
            project_id=proj_id,
            environment_id=env_id,
            outcome="success",
            detail={"seq": 2},
        )
        r3 = repo.append(
            occurred_at=t2,
            actor_user_id=user_id,
            actor_role="admin",
            action_code="test.event3",
            target_type="environment",
            target_id=str(env_id),
            project_id=proj_id,
            environment_id=env_id,
            outcome="success",
            detail={"seq": 3},
        )
        r4 = repo.append(
            occurred_at=t2,
            actor_user_id=user_id,
            actor_role="admin",
            action_code="test.event4",
            target_type="environment",
            target_id=str(env_id),
            project_id=proj_id,
            environment_id=env_id,
            outcome="success",
            detail={"seq": 4},
        )
        r_other = repo.append(
            occurred_at=t0,
            actor_user_id=other_user_id,
            actor_role="operator",
            action_code="test.other",
            target_type="project",
            target_id=str(proj_id),
            project_id=proj_id,
            environment_id=None,
            outcome="success",
            detail={"seq": 5},
        )
        return r1, r2, r3, r4, r_other

    e1, e2, e3, e4, e_other = runtime_tx_runner.run_db_tx(_append_events)
    assert e1.id is not None
    assert e2.id > e1.id
    assert e3.id > e2.id
    assert e4.id > e3.id

    all_env_events = runtime_tx_runner.run_db_tx(
        lambda uow: AuditRepo(uow).query(environment_id=env_id, limit=10)
    )
    assert len(all_env_events) == 4
    expected_id_order = [e2.id, e1.id, e3.id, e4.id]
    assert [e.id for e in all_env_events] == expected_id_order

    page1 = runtime_tx_runner.run_db_tx(
        lambda uow: AuditRepo(uow).query(environment_id=env_id, limit=2)
    )
    assert len(page1) == 2
    assert [e.id for e in page1] == [e2.id, e1.id]

    page2 = runtime_tx_runner.run_db_tx(
        lambda uow: AuditRepo(uow).query(environment_id=env_id, limit=2, after_id=page1[-1].id)
    )
    assert len(page2) == 2
    assert [e.id for e in page2] == [e3.id, e4.id]

    page3 = runtime_tx_runner.run_db_tx(
        lambda uow: AuditRepo(uow).query(environment_id=env_id, limit=2, after_id=page2[-1].id)
    )
    assert len(page3) == 0

    actor_events = runtime_tx_runner.run_db_tx(
        lambda uow: AuditRepo(uow).query(actor_user_id=other_user_id)
    )
    assert len(actor_events) == 1
    assert actor_events[0].id == e_other.id

    with pytest.raises(AuthSvcError, match=r"Audit query limit must be a positive integer"):
        runtime_tx_runner.run_db_tx(
            lambda uow: AuditRepo(uow).query(limit=0)
        )

    with pytest.raises(AuthSvcError, match=r"Audit query limit must be a positive integer"):
        runtime_tx_runner.run_db_tx(
            lambda uow: AuditRepo(uow).query(limit=True)  # type: ignore[arg-type]
        )

    with pytest.raises(AuthSvcError, match=r"Audit cursor after_id=9999999 was not found"):
        runtime_tx_runner.run_db_tx(
            lambda uow: AuditRepo(uow).query(after_id=9999999)
        )


def test_audit_immutability_and_runtime_refusal(
    runtime_tx_runner: DatabaseTransactions,
    owner_connection: psycopg.Connection,
) -> None:
    proj_id = uuid.UUID(create_project(owner_connection, "immut-proj"))

    def _append(uow: UnitOfWork):
        return AuditRepo(uow).append(
            occurred_at=now(),
            actor_user_id=None,
            actor_role="system",
            action_code="immut.check",
            target_type="project",
            target_id=str(proj_id),
            project_id=proj_id,
            environment_id=None,
            outcome="success",
            detail={},
        )

    row = runtime_tx_runner.run_db_tx(_append)

    def _attempt_update(uow: UnitOfWork):
        uow.session.execute(
            text("UPDATE audit_event SET outcome = 'tampered' WHERE id = :id"),
            {"id": row.id},
        )

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 42501"):
        runtime_tx_runner.run_db_tx(_attempt_update)

    def _attempt_delete(uow: UnitOfWork):
        uow.session.execute(
            text("DELETE FROM audit_event WHERE id = :id"),
            {"id": row.id},
        )

    with pytest.raises(AuthSvcError, match=r"SQLSTATE 42501"):
        runtime_tx_runner.run_db_tx(_attempt_delete)

    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        owner_connection.cursor() as cursor,
    ):
        cursor.execute(
            "UPDATE audit_event SET outcome = 'owner_tampered' WHERE id = %s",
            (row.id,),
        )
