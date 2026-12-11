from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
from sqlalchemy import Engine, make_url
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.models import Approval, Plan, SecretRef
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_ownership import OwnershipManifestRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_projects import ProjectRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_secrets import SecretRefRepo
from authsvc.storage.repo_tombstones import TombstoneRepo
from authsvc.storage.repo_users import UserRepo
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

_DUMMY_DIGEST = "sha256:" + "a" * 64
_SNAPSHOT_SHA = "b" * 64


def _now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture
def runtime_tx_runner(database: Any) -> Iterator[DatabaseTransactions]:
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


def _create_base_env(runner: DatabaseTransactions) -> dict[str, Any]:
    ts = _now()
    user_id = uuid.uuid4()
    proj_id = uuid.uuid4()
    env_id = uuid.uuid4()
    inst_id = uuid.uuid4()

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
            installation_id=inst_id,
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
        return {
            "user_id": user_id,
            "project_id": proj_id,
            "environment_id": env_id,
            "installation_id": inst_id,
            "created_at": ts,
        }

    return runner.run_db_tx(_setup)


def _create_approved_plan(
    runner: DatabaseTransactions,
    fixture: dict[str, Any],
    *,
    plan_id: uuid.UUID | None = None,
    approval_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    ts = _now()
    p_id = plan_id or uuid.uuid4()
    a_id = approval_id or uuid.uuid4()

    def _op(uow: UnitOfWork) -> dict[str, Any]:
        plan_repo = PlanRepo(uow)
        plan_repo.create_draft(
            plan_id=p_id,
            environment_id=fixture["environment_id"],
            author_id=fixture["user_id"],
            template_version="1.0",
            steps=[{"seq": 1, "action": "init"}],
            created_at=ts,
        )
        plan_repo.transition_state(p_id, from_state="draft", to_state="validated")
        ApprovalRepo(uow).approve_plan(
            approval_id=a_id,
            plan_id=p_id,
            approver_id=fixture["user_id"],
            snapshot={"steps": [{"seq": 1, "action": "init"}]},
            snapshot_sha256=_SNAPSHOT_SHA,
            state_fingerprint="fp-test",
            decided_at=ts,
        )
        return {"plan_id": p_id, "approval_id": a_id, "decided_at": ts}

    return runner.run_db_tx(_op)


@pytest.mark.integration_db
def test_secrets_stage_and_active_lookup(runtime_tx_runner: DatabaseTransactions) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    ref_id = uuid.uuid4()

    def _stage(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        row = repo.stage_secret(
            ref_id=ref_id,
            environment_id=env_id,
            name="db_password",
            secret_class="runtime",
            version=1,
        )
        assert row.id == ref_id
        assert row.environment_id == env_id
        assert row.name == "db_password"
        assert row.secret_class == "runtime"
        assert row.version == 1
        assert row.active_version is None
        assert row.state == "staged"

    runtime_tx_runner.run_db_tx(_stage)

    def _verify_no_active(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        active = repo.get_active(env_id, "db_password")
        assert active is None

    runtime_tx_runner.run_db_tx(_verify_no_active)


@pytest.mark.integration_db
def test_secrets_duplicate_stage_rejected(runtime_tx_runner: DatabaseTransactions) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]

    def _stage_first(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="api_key",
            secret_class="init_only",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_stage_first)

    def _stage_duplicate(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="api_key",
            secret_class="init_only",
            version=1,
        )

    with pytest.raises(AuthSvcError, match="23505"):
        runtime_tx_runner.run_db_tx(_stage_duplicate)


@pytest.mark.integration_db
def test_secrets_invalid_class_version_fk_rollback(runtime_tx_runner: DatabaseTransactions) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    missing_env_id = uuid.uuid4()

    def _bad_fk(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=missing_env_id,
            name="secret",
            secret_class="runtime",
            version=1,
        )

    with pytest.raises(AuthSvcError, match="Referenced environment does not exist"):
        runtime_tx_runner.run_db_tx(_bad_fk)

    def _bad_class(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="secret",
            secret_class="invalid_class",
            version=1,
        )

    with pytest.raises(AuthSvcError, match="23514"):
        runtime_tx_runner.run_db_tx(_bad_class)

    def _bad_version(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="secret",
            secret_class="runtime",
            version=0,
        )

    with pytest.raises(AuthSvcError, match="23514"):
        runtime_tx_runner.run_db_tx(_bad_version)


@pytest.mark.integration_db
def test_secrets_activate_v1_then_v2_retaining_v1_active(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    ref_id1 = uuid.uuid4()
    ref_id2 = uuid.uuid4()
    t0 = _now()

    def _stage_both(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        repo.stage_secret(
            ref_id=ref_id1,
            environment_id=env_id,
            name="signing_key",
            secret_class="runtime",
            version=1,
        )
        repo.stage_secret(
            ref_id=ref_id2,
            environment_id=env_id,
            name="signing_key",
            secret_class="runtime",
            version=2,
        )

    runtime_tx_runner.run_db_tx(_stage_both)

    def _activate_v1(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        row = repo.activate_secret(
            environment_id=env_id,
            name="signing_key",
            version=1,
            invalidated_at=t0,
        )
        assert row.version == 1
        assert row.active_version == 1
        assert row.state == "active"

    runtime_tx_runner.run_db_tx(_activate_v1)

    def _check_v1_active(uow: UnitOfWork) -> None:
        active = SecretRefRepo(uow).get_active(env_id, "signing_key")
        assert active is not None
        assert active.version == 1
        assert active.active_version == 1

    runtime_tx_runner.run_db_tx(_check_v1_active)

    def _activate_v2(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        row = repo.activate_secret(
            environment_id=env_id,
            name="signing_key",
            version=2,
            invalidated_at=t0,
        )
        assert row.version == 2
        assert row.active_version == 2
        assert row.state == "active"

    runtime_tx_runner.run_db_tx(_activate_v2)

    def _check_both_active_and_v1_retained(uow: UnitOfWork) -> None:
        session = uow.session
        v1 = session.query(SecretRef).filter_by(id=ref_id1).one()
        assert v1.state == "active"
        assert v1.active_version == 1

        v2 = session.query(SecretRef).filter_by(id=ref_id2).one()
        assert v2.state == "active"
        assert v2.active_version == 2

        active = SecretRefRepo(uow).get_active(env_id, "signing_key")
        assert active is not None
        assert active.version == 2
        assert active.active_version == 2

    runtime_tx_runner.run_db_tx(_check_both_active_and_v1_retained)


@pytest.mark.integration_db
def test_secrets_reject_regression_missing_and_already_active(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    t0 = _now()

    def _setup(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        repo.stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="token",
            secret_class="runtime",
            version=2,
        )
        repo.activate_secret(
            environment_id=env_id,
            name="token",
            version=2,
            invalidated_at=t0,
        )
        repo.stage_secret(
            ref_id=uuid.uuid4(),
            environment_id=env_id,
            name="token",
            secret_class="runtime",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_setup)

    def _try_regress(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="token",
            version=1,
            invalidated_at=t0,
        )

    with pytest.raises(AuthSvcError, match="Refusing active version regression"):
        runtime_tx_runner.run_db_tx(_try_regress)

    def _try_missing(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="token",
            version=999,
            invalidated_at=t0,
        )

    with pytest.raises(AuthSvcError, match="not found"):
        runtime_tx_runner.run_db_tx(_try_missing)

    def _try_already_active(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="token",
            version=2,
            invalidated_at=t0,
        )

    with pytest.raises(AuthSvcError, match="expected 'staged'"):
        runtime_tx_runner.run_db_tx(_try_already_active)


@pytest.mark.integration_db
def test_secrets_reject_regression_against_higher_row_version(
    database: Any, runtime_tx_runner: DatabaseTransactions
) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    t0 = _now()
    active_ref_id = uuid.uuid4()
    staged_ref_id = uuid.uuid4()

    with database.connect_runtime() as conn:
        conn.execute(
            """
            INSERT INTO secret_ref (id, environment_id, name, class, version, active_version, state)
            VALUES (%s, %s, 'api_token', 'runtime', 10, 5, 'active')
            """,
            (active_ref_id, env_id),
        )
        conn.execute(
            """
            INSERT INTO secret_ref (id, environment_id, name, class, version, active_version, state)
            VALUES (%s, %s, 'api_token', 'runtime', 7, NULL, 'staged')
            """,
            (staged_ref_id, env_id),
        )

    def _try_activate_staged_7(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="api_token",
            version=7,
            invalidated_at=t0,
        )

    with pytest.raises(AuthSvcError, match="Refusing active version regression"):
        runtime_tx_runner.run_db_tx(_try_activate_staged_7)

    def _verify_rows_unchanged(uow: UnitOfWork) -> None:
        session = uow.session
        r10 = session.query(SecretRef).filter_by(id=active_ref_id).one()
        assert r10.state == "active"
        assert r10.version == 10
        assert r10.active_version == 5

        r7 = session.query(SecretRef).filter_by(id=staged_ref_id).one()
        assert r7.state == "staged"
        assert r7.version == 7
        assert r7.active_version is None

        active = SecretRefRepo(uow).get_active(env_id, "api_token")
        assert active is not None
        assert active.version == 10
        assert active.active_version == 5

    runtime_tx_runner.run_db_tx(_verify_rows_unchanged)


@pytest.mark.integration_db
def test_secrets_activation_demotes_plan_and_spends_approval(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    fixture1 = _create_base_env(runtime_tx_runner)
    fixture2 = _create_base_env(runtime_tx_runner)
    env1 = fixture1["environment_id"]

    plan1_info = _create_approved_plan(runtime_tx_runner, fixture1)
    plan2_info = _create_approved_plan(runtime_tx_runner, fixture2)

    t_invalidated = _now()
    ref_id = uuid.uuid4()

    def _stage(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=ref_id,
            environment_id=env1,
            name="master_key",
            secret_class="runtime",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_stage)

    def _activate(uow: UnitOfWork) -> None:
        repo = SecretRefRepo(uow)
        repo.activate_secret(
            environment_id=env1,
            name="master_key",
            version=1,
            invalidated_at=t_invalidated,
        )

    runtime_tx_runner.run_db_tx(_activate)

    def _verify(uow: UnitOfWork) -> None:
        session = uow.session
        p1 = session.query(Plan).filter_by(id=plan1_info["plan_id"]).one()
        assert p1.state == "validated"
        a1 = session.query(Approval).filter_by(id=plan1_info["approval_id"]).one()
        assert a1.readback_invalidated_at == t_invalidated

        p2 = session.query(Plan).filter_by(id=plan2_info["plan_id"]).one()
        assert p2.state == "approved"
        a2 = session.query(Approval).filter_by(id=plan2_info["approval_id"]).one()
        assert a2.readback_invalidated_at is None

        sec = SecretRefRepo(uow).get_active(env1, "master_key")
        assert sec is not None
        assert sec.version == 1
        assert sec.state == "active"

    runtime_tx_runner.run_db_tx(_verify)


@pytest.mark.integration_db
def test_secrets_activation_blocked_by_run_or_resume_only(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    plan_info = _create_approved_plan(runtime_tx_runner, fixture)
    p_id = plan_info["plan_id"]
    a_id = plan_info["approval_id"]

    run_id = uuid.uuid4()

    def _submit_run(uow: UnitOfWork) -> None:
        RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=p_id,
            approval_id=a_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=fixture["user_id"],
            environment_id=env_id,
        )

    runtime_tx_runner.run_db_tx(_submit_run)

    ref_id = uuid.uuid4()

    def _stage(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=ref_id,
            environment_id=env_id,
            name="blocked_secret",
            secret_class="runtime",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_stage)

    t_inv = _now()

    def _try_activate(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="blocked_secret",
            version=1,
            invalidated_at=t_inv,
        )

    with pytest.raises(AuthSvcError, match="a run already exists"):
        runtime_tx_runner.run_db_tx(_try_activate)

    def _verify_unmodified(uow: UnitOfWork) -> None:
        session = uow.session
        p = session.query(Plan).filter_by(id=p_id).one()
        assert p.state == "approved"
        a = session.query(Approval).filter_by(id=a_id).one()
        assert a.readback_invalidated_at is None
        s = session.query(SecretRef).filter_by(id=ref_id).one()
        assert s.state == "staged"
        assert s.active_version is None

    runtime_tx_runner.run_db_tx(_verify_unmodified)

    # Scenario 2: Lawful lifecycle reaching resume_only=True on an approved plan
    fixture2 = _create_base_env(runtime_tx_runner)
    env2_id = fixture2["environment_id"]
    plan2_info = _create_approved_plan(runtime_tx_runner, fixture2)
    p2_id = plan2_info["plan_id"]
    a2_id = plan2_info["approval_id"]
    run2_id = uuid.uuid4()

    def _lifecycle_resume_only(uow: UnitOfWork) -> None:
        run_repo = RunRepo(uow)
        run_repo.submit_initial(
            run_id=run2_id,
            plan_id=p2_id,
            approval_id=a2_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=fixture2["user_id"],
            environment_id=env2_id,
        )
        run_repo.request_cancellation(run2_id)
        run_repo.finish(
            run2_id,
            expected_fencing_generation=0,
            outcome="cancelled",
            at=_now(),
        )

    runtime_tx_runner.run_db_tx(_lifecycle_resume_only)

    ref2_id = uuid.uuid4()

    def _stage_sec2(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=ref2_id,
            environment_id=env2_id,
            name="resume_blocked_secret",
            secret_class="runtime",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_stage_sec2)

    def _verify_preconditions(uow: UnitOfWork) -> None:
        session = uow.session
        p2 = session.query(Plan).filter_by(id=p2_id).one()
        assert p2.state == "approved"
        assert p2.resume_only is True
        r2 = RunRepo(uow).get(run2_id)
        assert r2 is not None
        assert r2.state == "finished"
        assert r2.outcome == "cancelled"

    runtime_tx_runner.run_db_tx(_verify_preconditions)

    t_inv2 = _now()

    def _try_activate_resume_blocked(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env2_id,
            name="resume_blocked_secret",
            version=1,
            invalidated_at=t_inv2,
        )

    with pytest.raises(AuthSvcError, match="resume_only=True"):
        runtime_tx_runner.run_db_tx(_try_activate_resume_blocked)

    def _verify_resume_unmodified(uow: UnitOfWork) -> None:
        session = uow.session
        p2 = session.query(Plan).filter_by(id=p2_id).one()
        assert p2.state == "approved"
        assert p2.resume_only is True
        a2 = session.query(Approval).filter_by(id=a2_id).one()
        assert a2.readback_invalidated_at is None
        s2 = session.query(SecretRef).filter_by(id=ref2_id).one()
        assert s2.state == "staged"
        assert s2.active_version is None

        active2 = SecretRefRepo(uow).get_active(env2_id, "resume_blocked_secret")
        assert active2 is None

    runtime_tx_runner.run_db_tx(_verify_resume_unmodified)


@pytest.mark.integration_db
def test_secrets_timestamp_constraint_rollback(runtime_tx_runner: DatabaseTransactions) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    plan_info = _create_approved_plan(runtime_tx_runner, fixture)
    p_id = plan_info["plan_id"]
    a_id = plan_info["approval_id"]
    decided_at = plan_info["decided_at"]

    ref_id = uuid.uuid4()

    def _stage(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).stage_secret(
            ref_id=ref_id,
            environment_id=env_id,
            name="ts_secret",
            secret_class="runtime",
            version=1,
        )

    runtime_tx_runner.run_db_tx(_stage)

    bad_invalidated_at = datetime.fromtimestamp(decided_at.timestamp() - 100, tz=UTC)

    def _try_activate(uow: UnitOfWork) -> None:
        SecretRefRepo(uow).activate_secret(
            environment_id=env_id,
            name="ts_secret",
            version=1,
            invalidated_at=bad_invalidated_at,
        )

    with pytest.raises(AuthSvcError, match="23514"):
        runtime_tx_runner.run_db_tx(_try_activate)

    def _verify_rolled_back(uow: UnitOfWork) -> None:
        session = uow.session
        p = session.query(Plan).filter_by(id=p_id).one()
        assert p.state == "approved"
        a = session.query(Approval).filter_by(id=a_id).one()
        assert a.readback_invalidated_at is None
        s = session.query(SecretRef).filter_by(id=ref_id).one()
        assert s.state == "staged"

    runtime_tx_runner.run_db_tx(_verify_rolled_back)


@pytest.mark.integration_db
def test_ownership_manifest_lifecycle_and_constraints(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    fixture1 = _create_base_env(runtime_tx_runner)
    fixture2 = _create_base_env(runtime_tx_runner)
    env1 = fixture1["environment_id"]
    env2 = fixture2["environment_id"]

    t1 = _now()
    t2 = datetime.fromtimestamp(t1.timestamp() + 10, tz=UTC)

    def _record_env1(uow: UnitOfWork) -> None:
        repo = OwnershipManifestRepo(uow)
        repo.record(
            env_id=env1,
            captured_at=t1,
            compose_project="proj1",
            daemon_id="d1",
            daemon_root_dir="/d1",
            docker_context="default",
            daemon_rootless=False,
            resources={"containers": ["c1"]},
        )
        repo.record(
            env_id=env1,
            captured_at=t2,
            compose_project="proj1_v2",
            daemon_id="d1",
            daemon_root_dir="/d1",
            docker_context="default",
            daemon_rootless=False,
            resources={"containers": ["c1", "c2"]},
        )

    runtime_tx_runner.run_db_tx(_record_env1)

    def _record_env2(uow: UnitOfWork) -> None:
        repo = OwnershipManifestRepo(uow)
        repo.record(
            env_id=env2,
            captured_at=t1,
            compose_project="proj2",
            daemon_id="d2",
            daemon_root_dir="/d2",
            docker_context="default",
            daemon_rootless=True,
            resources={"containers": ["c3"]},
        )

    runtime_tx_runner.run_db_tx(_record_env2)

    def _query(uow: UnitOfWork) -> None:
        repo = OwnershipManifestRepo(uow)
        latest1 = repo.get_latest(env1)
        assert latest1 is not None
        assert latest1.captured_at == t2
        assert latest1.compose_project == "proj1_v2"
        assert latest1.resources == {"containers": ["c1", "c2"]}

        latest2 = repo.get_latest(env2)
        assert latest2 is not None
        assert latest2.captured_at == t1
        assert latest2.compose_project == "proj2"

    runtime_tx_runner.run_db_tx(_query)

    def _dup_composite(uow: UnitOfWork) -> None:
        OwnershipManifestRepo(uow).record(
            env_id=env1,
            captured_at=t1,
            compose_project="duplicate",
            daemon_id="d1",
            daemon_root_dir="/d1",
            docker_context="default",
            daemon_rootless=False,
            resources={"containers": []},
        )

    with pytest.raises(AuthSvcError, match="23505"):
        runtime_tx_runner.run_db_tx(_dup_composite)

    def _bad_fk(uow: UnitOfWork) -> None:
        OwnershipManifestRepo(uow).record(
            env_id=uuid.uuid4(),
            captured_at=_now(),
            compose_project="missing_env",
            daemon_id="d1",
            daemon_root_dir="/d1",
            docker_context="default",
            daemon_rootless=False,
            resources={},
        )

    with pytest.raises(AuthSvcError, match="Referenced environment does not exist"):
        runtime_tx_runner.run_db_tx(_bad_fk)


@pytest.mark.integration_db
def test_tombstone_lifecycle_and_constraints(runtime_tx_runner: DatabaseTransactions) -> None:
    fixture1 = _create_base_env(runtime_tx_runner)
    fixture2 = _create_base_env(runtime_tx_runner)
    env1 = fixture1["environment_id"]
    inst1 = fixture1["installation_id"]
    env2 = fixture2["environment_id"]
    inst2 = fixture2["installation_id"]

    t_created = _now()
    tomb1_id = uuid.uuid4()
    tomb2_id = uuid.uuid4()

    def _record(uow: UnitOfWork) -> None:
        repo = TombstoneRepo(uow)
        r1 = repo.record(
            tombstone_id=tomb1_id,
            environment_id=env1,
            installation_id=inst1,
            resources={"stopped": ["c1"]},
            volumes_kept={"kept": ["vol1"]},
            origin={"trigger": "user"},
            created_at=t_created,
        )
        assert r1.id == tomb1_id
        assert r1.installation_id == inst1

        r2 = repo.record(
            tombstone_id=tomb2_id,
            environment_id=env2,
            installation_id=inst2,
            resources={"stopped": ["c2"]},
            volumes_kept={},
            origin={"trigger": "cleanup"},
            created_at=t_created,
        )
        assert r2.id == tomb2_id
        assert r2.installation_id == inst2

    runtime_tx_runner.run_db_tx(_record)

    def _lookup(uow: UnitOfWork) -> None:
        repo = TombstoneRepo(uow)
        found1 = repo.get_by_installation(inst1)
        assert found1 is not None
        assert found1.id == tomb1_id
        assert found1.resources == {"stopped": ["c1"]}

        found2 = repo.get_by_installation(inst2)
        assert found2 is not None
        assert found2.id == tomb2_id

        assert repo.get_by_installation(uuid.uuid4()) is None

    runtime_tx_runner.run_db_tx(_lookup)

    def _dup_installation(uow: UnitOfWork) -> None:
        TombstoneRepo(uow).record(
            tombstone_id=uuid.uuid4(),
            environment_id=env1,
            installation_id=inst1,
            resources={},
            volumes_kept={},
            origin={},
            created_at=_now(),
        )

    with pytest.raises(AuthSvcError, match="23505"):
        runtime_tx_runner.run_db_tx(_dup_installation)


@pytest.mark.integration_db
def test_append_only_guards_and_acl_denials(
    database: Any, runtime_tx_runner: DatabaseTransactions
) -> None:
    fixture = _create_base_env(runtime_tx_runner)
    env_id = fixture["environment_id"]
    inst_id = fixture["installation_id"]
    t0 = _now()
    tomb_id = uuid.uuid4()

    def _setup(uow: UnitOfWork) -> None:
        OwnershipManifestRepo(uow).record(
            env_id=env_id,
            captured_at=t0,
            compose_project="p",
            daemon_id="d",
            daemon_root_dir="/d",
            docker_context="c",
            daemon_rootless=False,
            resources={"test": "manifest"},
        )
        TombstoneRepo(uow).record(
            tombstone_id=tomb_id,
            environment_id=env_id,
            installation_id=inst_id,
            resources={"stopped": ["c1"]},
            volumes_kept={"kept": ["v1"]},
            origin={"trigger": "user"},
            created_at=t0,
        )

    runtime_tx_runner.run_db_tx(_setup)

    with database.connect_runtime() as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("UPDATE ownership_manifest SET compose_project = 'evil'")
        assert exc_info.value.sqlstate == "42501"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("DELETE FROM ownership_manifest")
        assert exc_info.value.sqlstate == "42501"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("TRUNCATE ownership_manifest")
        assert exc_info.value.sqlstate == "42501"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("UPDATE tombstone SET origin = '{}'::jsonb")
        assert exc_info.value.sqlstate == "42501"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("DELETE FROM tombstone")
        assert exc_info.value.sqlstate == "42501"

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("TRUNCATE tombstone")
        assert exc_info.value.sqlstate == "42501"

    with database.connect_owner() as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("UPDATE ownership_manifest SET compose_project = 'evil'")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("DELETE FROM ownership_manifest")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("TRUNCATE ownership_manifest")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("UPDATE tombstone SET origin = '{}'::jsonb")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("DELETE FROM tombstone")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

        with pytest.raises(psycopg.errors.InsufficientPrivilege) as exc_info:
            conn.execute("TRUNCATE tombstone")
        assert exc_info.value.sqlstate == "42501"
        assert "append-only" in str(exc_info.value)

    def _verify_rows_present(uow: UnitOfWork) -> None:
        manifest = OwnershipManifestRepo(uow).get_latest(env_id)
        assert manifest is not None
        assert manifest.compose_project == "p"
        assert manifest.daemon_id == "d"
        assert manifest.resources == {"test": "manifest"}

        tomb = TombstoneRepo(uow).get_by_installation(inst_id)
        assert tomb is not None
        assert tomb.id == tomb_id
        assert tomb.resources == {"stopped": ["c1"]}
        assert tomb.volumes_kept == {"kept": ["v1"]}
        assert tomb.origin == {"trigger": "user"}

    runtime_tx_runner.run_db_tx(_verify_rows_present)
