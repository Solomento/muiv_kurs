from __future__ import annotations

import concurrent.futures
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from tests.integration.conftest import DatabaseUnderTest

from authsvc.core.errors import AuthSvcError, LeaseLost, QuarantinedEnv
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import (
    EnvironmentRepo,
    SlotReleaseState,
)
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_projects import ProjectRepo
from authsvc.storage.repo_runs import RunRepo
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
def runtime_session_factory(
    database: DatabaseUnderTest,
) -> Iterator[Callable[[], Session]]:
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

    def _factory() -> Session:
        return Session(bind=engine)

    try:
        yield _factory
    finally:
        engine.dispose()


@pytest.fixture
def approved_test_fixture(runtime_tx_runner: DatabaseTransactions):
    ts = _now()
    user_id = uuid.uuid4()
    proj_id = uuid.uuid4()
    env_id = uuid.uuid4()
    plan_id = uuid.uuid4()
    appr_id = uuid.uuid4()

    def _setup(uow: UnitOfWork):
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


def test_role_oracle_and_method_lock_mode_oracle(
    database: DatabaseUnderTest,
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    def _check_role(uow: UnitOfWork):
        role_name = uow.session.execute(text("SELECT current_user")).scalar_one()
        assert role_name == "authsvc_runtime"

    runtime_tx_runner.run_db_tx(_check_role)

    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    user_id = approved_test_fixture["user_id"]
    run_id = uuid.uuid4()

    probe_results: dict[str, Any] = {}

    def _run_submit_and_probe(uow: UnitOfWork):
        repo = RunRepo(uow)
        repo.submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
        # While the UoW is open and locks are held, probe from an independent runtime connection
        with database.connect_runtime() as conn, conn.cursor() as cur:
            cur.execute("SET lock_timeout = '100ms'")

            # Plan probes (FOR NO KEY UPDATE held by submit_initial):
            # 1. KEY SHARE must succeed (compatible)
            cur.execute(f"SELECT id FROM plan WHERE id = '{plan_id}' FOR KEY SHARE")
            probe_results["plan_keyshare"] = cur.fetchone()[0] == plan_id

            # 2. FOR SHARE must conflict and raise 55P03 (distinguishes NO KEY UPDATE from SHARE)
            with pytest.raises(psycopg.errors.LockNotAvailable):
                cur.execute(f"SELECT id FROM plan WHERE id = '{plan_id}' FOR SHARE")
            probe_results["plan_forshare_refused"] = True

            # 3. Non-key update must conflict and raise 55P03
            # (distinguishes NO KEY UPDATE from KEY SHARE)
            with pytest.raises(psycopg.errors.LockNotAvailable):
                cur.execute(f"UPDATE plan SET state = state WHERE id = '{plan_id}'")
            probe_results["plan_update_refused"] = True

            # Approval probe (FOR UPDATE held by submit_initial):
            # KEY SHARE must conflict and raise 55P03
            with pytest.raises(psycopg.errors.LockNotAvailable):
                cur.execute(f"SELECT id FROM approval WHERE id = '{appr_id}' FOR KEY SHARE")
            probe_results["approval_keyshare_refused"] = True

            # Environment probes (FOR NO KEY UPDATE held by submit_initial):
            cur.execute(f"SELECT id FROM environment WHERE id = '{env_id}' FOR KEY SHARE")
            probe_results["env_keyshare"] = cur.fetchone()[0] == env_id
            with pytest.raises(psycopg.errors.LockNotAvailable):
                cur.execute(f"SELECT id FROM environment WHERE id = '{env_id}' FOR SHARE")
            probe_results["env_forshare_refused"] = True

    runtime_tx_runner.run_db_tx(_run_submit_and_probe)

    assert probe_results.get("plan_keyshare") is True
    assert probe_results.get("plan_forshare_refused") is True
    assert probe_results.get("plan_update_refused") is True
    assert probe_results.get("approval_keyshare_refused") is True
    assert probe_results.get("env_keyshare") is True
    assert probe_results.get("env_forshare_refused") is True

    # Fresh readback of committed run
    readback = runtime_tx_runner.run_db_tx(lambda uow: RunRepo(uow).get(run_id))
    assert readback is not None
    assert readback.id == run_id
    assert readback.state == "queued"


def test_submit_initial_get_and_queued_list(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()

    created = runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    assert created.id == run_id
    assert created.state == "queued"
    assert created.is_resume is False
    assert created.fencing_generation == 0
    assert created.started_at is None
    assert created.outcome is None

    def _read_initial(uow: UnitOfWork):
        repo = RunRepo(uow)
        row = repo.get(run_id)
        missing = repo.get(uuid.uuid4())
        queue = repo.list_queued(limit=100)
        return row, missing, queue

    row, missing, queue_initial = runtime_tx_runner.run_db_tx(_read_initial)
    assert row is not None
    assert row.id == run_id
    assert missing is None
    assert any(q.id == run_id for q in queue_initial)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish(
            run_id,
            expected_fencing_generation=1,
            outcome="failed",
            at=t_start + timedelta(seconds=5),
        )
    )

    res_run_1 = uuid.uuid4()
    res_run_2 = uuid.uuid4()
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=res_run_1,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=run_id,
            resume_step_subset=[1],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=res_run_2,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=run_id,
            resume_step_subset=[2],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )

    def _check_queue_ordering(uow: UnitOfWork):
        repo = RunRepo(uow)
        full_queue = repo.list_queued(limit=100)
        queued_ids = {r.id for r in full_queue}
        assert run_id not in queued_ids
        assert res_run_1 in queued_ids
        assert res_run_2 in queued_ids

        keys = [(r.plan_id, r.approval_id, r.id) for r in full_queue]
        assert keys == sorted(keys)

        if len(full_queue) >= 2:
            prefix_queue = repo.list_queued(limit=len(full_queue) - 1)
            assert tuple(prefix_queue) == full_queue[: len(prefix_queue)]

    runtime_tx_runner.run_db_tx(_check_queue_ordering)

    def _invalid_limits(uow: UnitOfWork):
        repo = RunRepo(uow)
        with pytest.raises(AuthSvcError, match="Limit must be a positive integer"):
            repo.list_queued(limit=0)
        with pytest.raises(AuthSvcError, match="Limit must be a positive integer"):
            repo.list_queued(limit=-1)
        with pytest.raises(AuthSvcError, match="Limit must be a positive integer"):
            repo.list_queued(limit=True)  # type: ignore

    runtime_tx_runner.run_db_tx(_invalid_limits)


def test_submit_initial_duplicate_and_guard_rejections(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id1 = uuid.uuid4()
    run_id2 = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]

    def _submit1(uow: UnitOfWork):
        RunRepo(uow).submit_initial(
            run_id=run_id1,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    runtime_tx_runner.run_db_tx(_submit1)

    def _bad_sha(uow: UnitOfWork):
        RunRepo(uow).submit_initial(
            run_id=run_id2,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256="f" * 64,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="Snapshot SHA-256 does not match approved snapshot"):
        runtime_tx_runner.run_db_tx(_bad_sha)

    def _duplicate_initial(uow: UnitOfWork):
        RunRepo(uow).submit_initial(
            run_id=run_id2,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    # Duplicate initial on same plan+approval violates ux_run_initial_per_plan (SQLSTATE 23505)
    with pytest.raises(AuthSvcError, match=r"23505"):
        runtime_tx_runner.run_db_tx(_duplicate_initial)


def test_start_run_and_slot_acquisition(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    boot_id = uuid.uuid4()
    t_start = _now()
    t_lease = t_start + timedelta(seconds=30)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )

    def _start(uow: UnitOfWork) -> int:
        return RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=boot_id,
            lease_expires_at=t_lease,
            started_at=t_start,
        )

    gen = runtime_tx_runner.run_db_tx(_start)
    assert gen == 1

    def _verify(uow: UnitOfWork):
        run = RunRepo(uow).get(run_id)
        env = EnvironmentRepo(uow).get(env_id)
        assert run is not None
        assert env is not None
        assert run.state == "running"
        assert run.fencing_generation == 1
        assert run.owner_host == "host-1"
        assert run.owner_pid == 1234
        assert run.owner_pid_start_ticks == 9999
        assert run.owner_boot_id == boot_id
        assert run.started_at == t_start
        assert run.lease_expires_at == t_lease
        assert env.active_run_id == run_id
        assert env.fencing_generation == 1

    runtime_tx_runner.run_db_tx(_verify)


def test_heartbeat_and_cancellation_guards(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()
    t_lease1 = t_start + timedelta(seconds=30)
    t_hb1 = t_start + timedelta(seconds=5)
    t_lease2 = t_start + timedelta(seconds=60)
    t_hb2 = t_start + timedelta(seconds=10)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_lease1,
            started_at=t_start,
        )
    )

    def _hb_ok(uow: UnitOfWork):
        ok = RunRepo(uow).heartbeat(
            run_id,
            fencing_generation=1,
            lease_expires_at=t_lease2,
            heartbeat_at=t_hb1,
        )
        assert ok is True

    runtime_tx_runner.run_db_tx(_hb_ok)

    def _hb_wrong_gen(uow: UnitOfWork):
        ok = RunRepo(uow).heartbeat(
            run_id,
            fencing_generation=999,
            lease_expires_at=t_lease2 + timedelta(seconds=10),
            heartbeat_at=t_hb2,
        )
        assert ok is False

    runtime_tx_runner.run_db_tx(_hb_wrong_gen)

    def _cancel(uow: UnitOfWork):
        repo = RunRepo(uow)
        ok1 = repo.request_cancellation(run_id)
        ok2 = repo.request_cancellation(run_id)
        assert ok1 is True
        assert ok2 is True
        row = repo.get(run_id)
        assert row is not None
        assert row.cancellation_requested is True

    runtime_tx_runner.run_db_tx(_cancel)


def _wait_until_a_session_waits_for_a_lock(session_factory: Callable[[], Session]) -> None:
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        session = session_factory()
        try:
            waiting = session.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE wait_event_type = 'Lock' AND datname = current_database()"
                )
            ).scalar_one()
        finally:
            session.close()
        if waiting:
            return
        time.sleep(0.05)
    raise AssertionError("The heartbeat did not wait for the environment row lock.")


def test_heartbeat_that_waited_on_a_row_lock_past_expiry_does_not_renew(
    runtime_tx_runner: DatabaseTransactions,
    runtime_session_factory: Callable[[], Session],
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()
    ttl = timedelta(seconds=60)
    clock = [t_start + timedelta(seconds=10)]

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=approved_test_fixture["plan_id"],
            approval_id=approved_test_fixture["approval_id"],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=approved_test_fixture["user_id"],
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    def _renew(uow: UnitOfWork) -> bool:
        return RunRepo(uow).heartbeat(
            run_id, fencing_generation=1, clock=lambda: clock[0], lease_ttl=ttl
        )

    # Before the deadline the new one counts from the time read under the locks.
    assert runtime_tx_runner.run_db_tx(_renew) is True
    renewed = runtime_tx_runner.run_db_tx(lambda uow: RunRepo(uow).get(run_id))
    assert renewed is not None
    assert renewed.heartbeat_at == t_start + timedelta(seconds=10)
    assert renewed.lease_expires_at == t_start + timedelta(seconds=70)

    # Another transaction holds the environment row; the renewal waits past the
    # deadline and must then refuse to revive the lease.
    locked = threading.Event()
    release = threading.Event()

    def _hold_environment_row() -> None:
        def _hold(uow: UnitOfWork) -> None:
            EnvironmentRepo(uow).lock_environment(env_id)
            locked.set()
            assert release.wait(timeout=4)

        DatabaseTransactions(session_factory=runtime_session_factory).run_db_tx(_hold)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        holder = pool.submit(_hold_environment_row)
        assert locked.wait(timeout=4)
        renewal = pool.submit(
            DatabaseTransactions(session_factory=runtime_session_factory).run_db_tx, _renew
        )
        try:
            _wait_until_a_session_waits_for_a_lock(runtime_session_factory)
            clock[0] = t_start + timedelta(seconds=80)
        finally:
            release.set()
        holder.result(timeout=5)
        assert renewal.result(timeout=5) is False

    after = runtime_tx_runner.run_db_tx(lambda uow: RunRepo(uow).get(run_id))
    assert after is not None
    assert after.lease_expires_at == t_start + timedelta(seconds=70)
    assert after.heartbeat_at == t_start + timedelta(seconds=10)


def test_mark_reconciling_transition(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    def _reconcile(uow: UnitOfWork):
        repo = RunRepo(uow)
        wrong_gen = repo.mark_reconciling(run_id, expected_fencing_generation=0)
        assert wrong_gen is False
        ok = repo.mark_reconciling(run_id, expected_fencing_generation=1)
        assert ok is True
        row = repo.get(run_id)
        assert row is not None
        assert row.state == "reconciling"

    runtime_tx_runner.run_db_tx(_reconcile)


def test_queued_cancellation_preserves_generation_and_no_slot(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_cancel = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )

    def _cancel_queued(uow: UnitOfWork):
        repo = RunRepo(uow)
        repo.request_cancellation(run_id)
        res = repo.finish(
            run_id,
            expected_fencing_generation=0,
            outcome="cancelled",
            at=t_cancel,
        )
        assert res.state == SlotReleaseState.NOT_HELD
        run = repo.get(run_id)
        plan = PlanRepo(uow).get(plan_id)
        env = EnvironmentRepo(uow).get(env_id)
        assert run is not None
        assert plan is not None
        assert env is not None
        assert run.state == "finished"
        assert run.outcome == "cancelled"
        assert run.fencing_generation == 0
        assert plan.state == "approved"
        assert plan.resume_only is True
        assert env.active_run_id is None
        assert env.fencing_generation == 0

    runtime_tx_runner.run_db_tx(_cancel_queued)


def test_finish_succeeded_completes_plan_and_releases_slot(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()
    t_end = t_start + timedelta(seconds=10)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    def _finish_success(uow: UnitOfWork):
        res = RunRepo(uow).finish(
            run_id,
            expected_fencing_generation=1,
            outcome="succeeded",
            at=t_end,
        )
        assert res.state == SlotReleaseState.CLEARED
        run = RunRepo(uow).get(run_id)
        plan = PlanRepo(uow).get(plan_id)
        env = EnvironmentRepo(uow).get(env_id)
        assert run is not None
        assert plan is not None
        assert env is not None
        assert run.state == "finished"
        assert run.outcome == "succeeded"
        assert plan.state == "completed"
        assert env.active_run_id is None
        audits = AuditRepo(uow).query(environment_id=env_id)
        assert any(a.action_code == "run.finished" and a.outcome == "succeeded" for a in audits)

    runtime_tx_runner.run_db_tx(_finish_success)


def test_finish_rollback_on_callback_failure(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()
    t_end = t_start + timedelta(seconds=10)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    def _failing_tx(uow: UnitOfWork):
        RunRepo(uow).finish(
            run_id,
            expected_fencing_generation=1,
            outcome="succeeded",
            at=t_end,
        )
        raise RuntimeError("Deliberate transaction failure")

    with pytest.raises(RuntimeError, match="Deliberate transaction failure"):
        runtime_tx_runner.run_db_tx(_failing_tx)

    def _check_rolled_back(uow: UnitOfWork):
        run = RunRepo(uow).get(run_id)
        plan = PlanRepo(uow).get(plan_id)
        env = EnvironmentRepo(uow).get(env_id)
        assert run is not None
        assert plan is not None
        assert env is not None
        assert run.state == "running"
        assert plan.state == "approved"
        assert env.active_run_id == run_id
        audits = AuditRepo(uow).query(environment_id=env_id)
        assert not any(a.action_code == "run.finished" for a in audits)

    runtime_tx_runner.run_db_tx(_check_rolled_back)


def test_fenced_terminal_finish_and_subsequent_clearance(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    run_id = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()
    t_quar = t_start + timedelta(seconds=10)
    t_fence = t_start + timedelta(seconds=15)
    t_clear = t_start + timedelta(seconds=20)

    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    # Quarantine environment: counter increments 1 -> 2, active_run remains run_id
    def _quarantine(uow: UnitOfWork):
        new_gen = EnvironmentRepo(uow).quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="admin",
            occurred_at=t_quar,
            detail={"reason": "lease_expired"},
        )
        assert new_gen == 2

    runtime_tx_runner.run_db_tx(_quarantine)

    # Normal finish is refused under quarantine
    def _normal_finish_refused(uow: UnitOfWork):
        RunRepo(uow).finish(
            run_id,
            expected_fencing_generation=1,
            outcome="failed",
            at=t_fence,
        )

    with pytest.raises(QuarantinedEnv):
        runtime_tx_runner.run_db_tx(_normal_finish_refused)

    # finish_fenced_interrupted succeeds: run gen stays 1, env gen stays 2, slot cleared
    def _fenced_finish(uow: UnitOfWork):
        res = RunRepo(uow).finish_fenced_interrupted(
            run_id,
            expected_fencing_generation=1,
            at=t_fence,
        )
        assert res.state == SlotReleaseState.CLEARED
        run = RunRepo(uow).get(run_id)
        plan = PlanRepo(uow).get(plan_id)
        env = EnvironmentRepo(uow).get(env_id)
        assert run is not None
        assert plan is not None
        assert env is not None
        assert run.state == "finished"
        assert run.outcome == "interrupted"
        assert run.fencing_generation == 1
        assert env.quarantined is True
        assert env.fencing_generation == 2
        assert env.active_run_id is None
        assert plan.state == "approved"
        assert plan.resume_only is True

    runtime_tx_runner.run_db_tx(_fenced_finish)

    # Now clearance is permitted because slot is cleared and run is not live
    def _clear_quarantine(uow: UnitOfWork):
        cleared_gen = EnvironmentRepo(uow).clear_quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="admin",
            detail={"reason": "manual_clearance"},
            occurred_at=t_clear,
        )
        assert cleared_gen == 3
        env = EnvironmentRepo(uow).get(env_id)
        assert env is not None
        assert env.quarantined is False

    runtime_tx_runner.run_db_tx(_clear_quarantine)


def test_resume_subset_validation_and_already_true_regression(
    runtime_tx_runner: DatabaseTransactions,
    approved_test_fixture,
) -> None:
    initial_run_id = uuid.uuid4()
    resume_run_id1 = uuid.uuid4()
    resume_run_id2 = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()

    # 1. Initial run started and failed -> marks plan approved + resume_only=True
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=initial_run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            initial_run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish(
            initial_run_id,
            expected_fencing_generation=1,
            outcome="failed",
            at=t_start + timedelta(seconds=5),
        )
    )

    # 2. Subset validation: empty, unsorted, duplicates, non-int, seq not in snapshot
    def _sub_empty(uow: UnitOfWork):
        RunRepo(uow).submit_resume(
            run_id=uuid.uuid4(),
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="resume_step_subset must be a non-empty list"):
        runtime_tx_runner.run_db_tx(_sub_empty)

    def _sub_unsorted(uow: UnitOfWork):
        RunRepo(uow).submit_resume(
            run_id=uuid.uuid4(),
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[2, 1],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="strictly increasing without duplicates"):
        runtime_tx_runner.run_db_tx(_sub_unsorted)

    def _sub_dup(uow: UnitOfWork):
        RunRepo(uow).submit_resume(
            run_id=uuid.uuid4(),
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[2, 2],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="strictly increasing without duplicates"):
        runtime_tx_runner.run_db_tx(_sub_dup)

    def _sub_non_int(uow: UnitOfWork):
        RunRepo(uow).submit_resume(
            run_id=uuid.uuid4(),
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[True],  # type: ignore
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="elements must be integers"):
        runtime_tx_runner.run_db_tx(_sub_non_int)

    def _sub_outside_seq(uow: UnitOfWork):
        RunRepo(uow).submit_resume(
            run_id=uuid.uuid4(),
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[999],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )

    with pytest.raises(AuthSvcError, match="not present in approved snapshot"):
        runtime_tx_runner.run_db_tx(_sub_outside_seq)

    # 3. Valid resume run 1: start and finish FAILED with plan.resume_only ALREADY True
    # (no G01 same-state approved->approved violation)
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=resume_run_id1,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[2, 3],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            resume_run_id1,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )

    def _finish_resume1(uow: UnitOfWork):
        res = RunRepo(uow).finish(
            resume_run_id1,
            expected_fencing_generation=2,
            outcome="failed",
            at=t_start + timedelta(seconds=15),
        )
        assert res.state == SlotReleaseState.CLEARED
        plan = PlanRepo(uow).get(plan_id)
        assert plan is not None
        assert plan.state == "approved"
        assert plan.resume_only is True

    runtime_tx_runner.run_db_tx(_finish_resume1)

    # 4. Valid resume run 2: start, quarantine environment, finish_fenced_interrupted ALREADY True
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=resume_run_id2,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[3],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            resume_run_id2,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: EnvironmentRepo(uow).quarantine(
            env_id,
            actor_user_id=user_id,
            actor_role="admin",
            occurred_at=t_start + timedelta(seconds=20),
            detail={"reason": "test"},
        )
    )

    def _finish_fenced_resume2(uow: UnitOfWork):
        res = RunRepo(uow).finish_fenced_interrupted(
            resume_run_id2,
            expected_fencing_generation=3,
            at=t_start + timedelta(seconds=25),
        )
        assert res.state == SlotReleaseState.CLEARED
        plan = PlanRepo(uow).get(plan_id)
        assert plan is not None
        assert plan.state == "approved"
        assert plan.resume_only is True

    runtime_tx_runner.run_db_tx(_finish_fenced_resume2)


def test_two_run_concurrency_slot_contention(
    runtime_tx_runner: DatabaseTransactions,
    runtime_session_factory: Callable[[], Session],
    approved_test_fixture,
) -> None:
    initial_run_id = uuid.uuid4()
    resume_run_a = uuid.uuid4()
    resume_run_b = uuid.uuid4()
    user_id = approved_test_fixture["user_id"]
    plan_id = approved_test_fixture["plan_id"]
    appr_id = approved_test_fixture["approval_id"]
    env_id = approved_test_fixture["environment_id"]
    t_start = _now()

    # 1. Setup initial failed run so plan is resume_only=True
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_initial(
            run_id=initial_run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).start(
            initial_run_id,
            owner_host="host-1",
            owner_pid=1234,
            owner_pid_start_ticks=9999,
            owner_boot_id=uuid.uuid4(),
            lease_expires_at=t_start + timedelta(seconds=30),
            started_at=t_start,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).finish(
            initial_run_id,
            expected_fencing_generation=1,
            outcome="failed",
            at=t_start + timedelta(seconds=5),
        )
    )

    # 2. Submit TWO queued resume candidates under the same approved plan
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=resume_run_a,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[2],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: RunRepo(uow).submit_resume(
            run_id=resume_run_b,
            plan_id=plan_id,
            approval_id=appr_id,
            resume_of_run_id=initial_run_id,
            resume_step_subset=[3],
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
    )

    barrier = threading.Barrier(2)
    results: dict[str, Any] = {}

    def _worker(thread_label: str, target_run_id: uuid.UUID):
        tx_runner = DatabaseTransactions(session_factory=runtime_session_factory)
        barrier.wait(timeout=5)

        def _run_start(tx_uow: UnitOfWork):
            repo = RunRepo(tx_uow)
            return repo.start(
                target_run_id,
                owner_host=f"host-{thread_label}",
                owner_pid=1000,
                owner_pid_start_ticks=12345,
                owner_boot_id=uuid.uuid4(),
                lease_expires_at=t_start + timedelta(seconds=30),
                started_at=t_start,
            )

        try:
            gen = tx_runner.run_db_tx(_run_start)
            results[thread_label] = ("SUCCESS", gen)
        except LeaseLost as exc:
            results[thread_label] = ("LEASE_LOST", str(exc))

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        f_a = executor.submit(_worker, "worker_a", resume_run_a)
        f_b = executor.submit(_worker, "worker_b", resume_run_b)
        concurrent.futures.wait([f_a, f_b], timeout=10)
        # Surface any unexpected worker exception
        f_a.result()
        f_b.result()

    assert len(results) == 2
    outcomes = {results["worker_a"][0], results["worker_b"][0]}
    assert outcomes == {"SUCCESS", "LEASE_LOST"}

    # Verification in fresh UoW: exactly one won slot (counter = 2), other remains queued
    def _verify_concurrency(uow: UnitOfWork):
        run_a = RunRepo(uow).get(resume_run_a)
        run_b = RunRepo(uow).get(resume_run_b)
        env = EnvironmentRepo(uow).get(env_id)
        assert run_a is not None
        assert run_b is not None
        assert env is not None
        assert env.fencing_generation == 2

        states = {run_a.state, run_b.state}
        assert states == {"running", "queued"}
        if run_a.state == "running":
            assert run_a.fencing_generation == 2
            assert run_b.fencing_generation == 0
            assert env.active_run_id == resume_run_a
        else:
            assert run_b.fencing_generation == 2
            assert run_a.fencing_generation == 0
            assert env.active_run_id == resume_run_b

    runtime_tx_runner.run_db_tx(_verify_concurrency)
