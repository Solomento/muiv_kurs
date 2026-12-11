"""Integration tests for backup, restore, sanitized export, and catalog verification.

Exercises DatabaseBackupManager using the actual disposable cluster provisioned
by the native integration test harness. Validates positive full pg_dump/restore,
positive sanitized SQL export with role/credential isolation, and explicit negative
failure modes (tampered archive, mismatched manifest, schema/data defect detection).
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from psycopg import sql
from psycopg.types.json import Jsonb
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from tests.integration.conftest import DatabaseUnderTest

from authsvc.core.errors import AuthSvcError
from authsvc.storage.backup_export import (
    DOMAIN_TABLES,
    DatabaseBackupManager,
)
from authsvc.storage.models import (
    SecretRef,
)
from authsvc.storage.session import DatabaseTransactions, runtime_engine

pytestmark = pytest.mark.integration_db

_DUMMY_DIGEST = "sha256:" + "a" * 64
_SNAPSHOT_SHA = "b" * 64


def _now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture
def runtime_engine_fixture(database: DatabaseUnderTest) -> Iterator[Engine]:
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
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def seeded_domain_database(database, runtime_engine_fixture):
    from authsvc.core.clock import SystemClock
    from authsvc.storage.repo_approvals import ApprovalRepo
    from authsvc.storage.repo_assignments import AssignmentRepo
    from authsvc.storage.repo_audit import AuditRepo
    from authsvc.storage.repo_environments import EnvironmentRepo
    from authsvc.storage.repo_ownership import OwnershipManifestRepo
    from authsvc.storage.repo_plans import PlanRepo
    from authsvc.storage.repo_projects import ProjectRepo
    from authsvc.storage.repo_runs import RunRepo
    from authsvc.storage.repo_sessions import SessionTokenRepo
    from authsvc.storage.repo_steps import StepRepo
    from authsvc.storage.repo_tombstones import TombstoneRepo
    from authsvc.storage.repo_users import UserRepo

    runner = DatabaseTransactions(session_factory=lambda: Session(bind=runtime_engine_fixture))
    ts = _now()
    user_id, proj_id, env_id, inst_id = (uuid.uuid4() for _ in range(4))
    plan_id, appr_id, run_id = (uuid.uuid4() for _ in range(3))
    dummy_secret_hash = "scrypt$synthetic-backup-marker-" + secrets.token_hex(8)
    dummy_token_hash = "token-hash-marker-" + secrets.token_hex(16)

    def _seed(uow):
        UserRepo(uow).create(
            username=f"user_{user_id.hex[:8]}",
            password_scrypt=dummy_secret_hash,
            created_at=ts,
            user_id=user_id,
        )
        SessionTokenRepo(uow).issue(
            user_id=user_id,
            token_hash=dummy_token_hash,
            issued_at=ts,
            expires_at=datetime.fromtimestamp(ts.timestamp() + 3600, tz=UTC),
        )
        ProjectRepo(uow).create(
            name=f"p_{proj_id.hex[:8]}",
            description="test project description",
            created_at=ts,
            project_id=proj_id,
        )
        env = EnvironmentRepo(uow)
        env.create(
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
        env.update_state(env_id, state="ready")
        plans = PlanRepo(uow)
        plans.create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="1.0",
            steps=[{"seq": 1, "action": "init"}],
            created_at=ts,
        )
        plans.transition_state(plan_id, from_state="draft", to_state="validated")
        ApprovalRepo(uow).approve_plan(
            approval_id=appr_id,
            plan_id=plan_id,
            approver_id=user_id,
            snapshot={"steps": [{"seq": 1, "action": "init"}]},
            snapshot_sha256=_SNAPSHOT_SHA,
            state_fingerprint="fp-test",
            decided_at=ts,
        )
        RunRepo(uow).submit_initial(
            run_id=run_id,
            plan_id=plan_id,
            approval_id=appr_id,
            snapshot_sha256=_SNAPSHOT_SHA,
            submitted_by_user_id=user_id,
            environment_id=env_id,
        )
        StepRepo(uow).create_steps(run_id, ((1, "init_postgres", {"db": "postgres"}),))
        AuditRepo(uow).append(
            occurred_at=ts,
            actor_user_id=user_id,
            actor_role="administrator",
            action_code="backup.synthetic",
            target_type="run",
            target_id=str(run_id),
            project_id=proj_id,
            environment_id=env_id,
            outcome="success",
            detail={"synthetic": True},
        )
        OwnershipManifestRepo(uow).record(
            env_id=env_id,
            captured_at=ts,
            compose_project=f"comp_{env_id.hex[:8]}",
            daemon_id="daemon-1",
            daemon_root_dir="/tmp/daemon",
            docker_context="default",
            daemon_rootless=True,
            resources={"synthetic": True},
        )
        TombstoneRepo(uow).record(
            tombstone_id=uuid.uuid4(),
            environment_id=env_id,
            installation_id=inst_id,
            resources={},
            volumes_kept={},
            origin={"synthetic": True},
            created_at=ts,
        )
        s = uow.session
        s.add(
            SecretRef(
                id=uuid.uuid4(),
                environment_id=env_id,
                name="pg_admin_password",
                secret_class="runtime",
                version=1,
                active_version=1,
                state="active",
            )
        )
        AssignmentRepo(uow, SystemClock()).grant(user_id=user_id, role_id=1, scope_type="all")
        return {
            "user_id": user_id,
            "dummy_secret_hash": dummy_secret_hash,
            "dummy_token_hash": dummy_token_hash,
        }

    return runner.run_db_tx(_seed)


def test_admin_backup_restore_and_verification_positive(
    database: DatabaseUnderTest,
    seeded_domain_database: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Positive test: real pg_dump backup, hash check, scratch restore and catalog verification."""
    manager = DatabaseBackupManager()
    backup_file = tmp_path / "backup.dump"

    # 1. Create admin backup
    manifest = manager.create_admin_backup(
        output_file=backup_file,
        database_name=database.database,
        owner_dsn=database.owner_dsn,
    )
    assert backup_file.is_file()
    assert manifest.archive_bytes > 0
    assert len(manifest.archive_sha256) == 64
    assert manifest.snapshot_id is not None

    # 2. Restore into newly provisioned scratch database
    scratch_db = f"authsvc_scratch_{secrets.token_hex(6)}"
    try:
        report = manager.restore_admin_backup(
            backup_file=backup_file,
            target_scratch_db=scratch_db,
            admin_dsn=database.admin_dsn,
            owner_role=database.owner_role,
            expected_manifest=manifest,
        )
        assert report.exit_code == 0
        assert "G4 Docker-resource" in report.reconciliation_required

        # 3. Verify scratch restore against baseline database
        scratch_dsn = database.owner_dsn_for(scratch_db)
        baseline_dsn = database.owner_dsn

        s_engine = create_engine(scratch_dsn, poolclass=NullPool)
        b_engine = create_engine(baseline_dsn, poolclass=NullPool)
        try:
            comparison = manager.verify_scratch_restore(
                scratch_engine=s_engine,
                baseline_engine=b_engine,
                sanitized=False,
            )
            assert comparison.equivalent is True
            assert len(comparison.discrepancies) == 0
            for tbl in DOMAIN_TABLES:
                assert tbl in comparison.table_row_counts
        finally:
            s_engine.dispose()
            b_engine.dispose()
    finally:
        with database.connect_admin() as admin, admin.cursor() as cur:
            cur.execute(
                sql.SQL(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()"
                ),
                (scratch_db,),
            )
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch_db)))


def test_sanitized_sql_export_positive(
    database: DatabaseUnderTest,
    seeded_domain_database: dict[str, Any],
    runtime_engine_fixture: Engine,
    tmp_path: Path,
) -> None:
    """Runtime export restores with credential replacement."""
    manager = DatabaseBackupManager()
    export_file = tmp_path / "sanitized.sql"

    # Capture source row counts before export to prove source is unchanged
    with database.connect_runtime() as r_conn, r_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM app_user")
        users_before = cur.fetchone()[0]

    manifest = manager.export_sanitized_sql(
        output_file=export_file,
        runtime_engine=runtime_engine_fixture,
    )
    assert export_file.is_file()
    content = export_file.read_text(encoding="utf-8")

    # Source DB unchanged verification
    with database.connect_runtime() as r_conn, r_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM app_user")
        users_after = cur.fetchone()[0]
    assert users_before == users_after

    # Assert absolute absence of sensitive credentials as raw strings
    secret_marker_present = seeded_domain_database["dummy_secret_hash"] in content
    token_marker_present = seeded_domain_database["dummy_token_hash"] in content
    assert not secret_marker_present
    assert not token_marker_present

    # Assert all domain tables are present in the export
    for tbl in DOMAIN_TABLES:
        assert f"INSERT INTO {tbl}" in content

    scratch_db = f"authsvc_scratch_{secrets.token_hex(6)}"
    try:
        # Restore sanitized SQL via manager restore route
        report = manager.restore_sanitized_sql(
            export_file=export_file,
            target_scratch_db=scratch_db,
            admin_dsn=database.admin_dsn,
            owner_dsn=database.owner_dsn,
            owner_role=database.owner_role,
            expected_manifest=manifest,
        )
        assert report.exit_code == 0

        # Verify sanitized comparison
        scratch_dsn = database.owner_dsn_for(scratch_db)
        s_engine = create_engine(scratch_dsn, poolclass=NullPool)
        b_engine = create_engine(database.owner_dsn, poolclass=NullPool)
        try:
            res = manager.verify_scratch_restore(
                scratch_engine=s_engine,
                baseline_engine=b_engine,
                sanitized=True,
            )
            assert res.equivalent is True
            assert len(res.discrepancies) == 0

            # Every non-credential column must survive the sanitization unchanged.
            with database.connect_owner(scratch_db) as connection:
                connection.execute(
                    "UPDATE app_user SET updated_at = updated_at + interval '1 second' "
                    "WHERE id = %s",
                    (seeded_domain_database["user_id"],),
                )
            changed_time = manager.verify_scratch_restore(
                scratch_engine=s_engine,
                baseline_engine=b_engine,
                sanitized=True,
            )
            assert changed_time.equivalent is False
            assert any("app_user" in d for d in changed_time.discrepancies)
            with database.connect_owner(scratch_db) as connection:
                connection.execute(
                    "UPDATE app_user SET updated_at = updated_at - interval '1 second' "
                    "WHERE id = %s",
                    (seeded_domain_database["user_id"],),
                )
                connection.execute("ALTER TABLE session DISABLE TRIGGER USER")
                connection.execute(
                    "UPDATE session SET expires_at = expires_at + interval '1 second'"
                )
                connection.execute("ALTER TABLE session ENABLE TRIGGER USER")
            changed_session = manager.verify_scratch_restore(
                scratch_engine=s_engine,
                baseline_engine=b_engine,
                sanitized=True,
            )
            assert changed_session.equivalent is False
            assert any("session" in d for d in changed_session.discrepancies)
            # A missing domain table must never silently pass sanitized verification.
            with database.connect_owner(scratch_db) as connection:
                connection.execute("DROP TABLE audit_event")
            missing = manager.verify_scratch_restore(
                scratch_engine=s_engine,
                baseline_engine=b_engine,
                sanitized=True,
            )
            assert missing.equivalent is False
            assert any("Table mismatch" in d for d in missing.discrepancies)
        finally:
            s_engine.dispose()
            b_engine.dispose()
    finally:
        with database.connect_admin() as admin, admin.cursor() as cur:
            cur.execute(
                sql.SQL(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()"
                ),
                (scratch_db,),
            )
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch_db)))


def test_restore_negative_hash_tamper_aborts_before_restore(
    database: DatabaseUnderTest,
    tmp_path: Path,
) -> None:
    """Negative test: single byte archive corruption aborts before restore."""
    manager = DatabaseBackupManager()
    backup_file = tmp_path / "backup_tamper.dump"

    manifest = manager.create_admin_backup(
        output_file=backup_file,
        database_name=database.database,
        owner_dsn=database.owner_dsn,
    )

    # Corrupt one byte
    raw = bytearray(backup_file.read_bytes())
    raw[-1] ^= 0xFF
    backup_file.write_bytes(raw)

    scratch_db = f"authsvc_scratch_{secrets.token_hex(6)}"
    with pytest.raises(AuthSvcError, match="Checksum mismatch"):
        manager.restore_admin_backup(
            backup_file=backup_file,
            target_scratch_db=scratch_db,
            admin_dsn=database.admin_dsn,
            expected_manifest=manifest,
        )

    # Verify scratch database was never created
    with database.connect_admin() as admin, admin.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (scratch_db,))
        assert cur.fetchone() is None


def test_restore_negative_refuse_source_or_existing_target(
    database: DatabaseUnderTest,
    tmp_path: Path,
) -> None:
    """Negative test: refuse restore into original DB or existing target or missing manifest."""
    manager = DatabaseBackupManager()
    backup_file = tmp_path / "backup_refuse.dump"
    manifest = manager.create_admin_backup(
        output_file=backup_file,
        database_name=database.database,
        owner_dsn=database.owner_dsn,
    )

    # 1. Refuse restore if target equals source database name
    with pytest.raises(AuthSvcError, match="Target scratch database cannot equal source"):
        manager.restore_admin_backup(
            backup_file=backup_file,
            target_scratch_db=database.database,
            admin_dsn=database.admin_dsn,
            expected_manifest=manifest,
        )

    # 2. Refuse restore if target scratch database already exists
    scratch_db = f"authsvc_scratch_{secrets.token_hex(6)}"
    with database.connect_admin() as admin, admin.cursor() as cur:
        cur.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(scratch_db), sql.Identifier(database.owner_role)
            )
        )

    try:
        with pytest.raises(AuthSvcError, match="already exists"):
            manager.restore_admin_backup(
                backup_file=backup_file,
                target_scratch_db=scratch_db,
                admin_dsn=database.admin_dsn,
                expected_manifest=manifest,
            )
    finally:
        with database.connect_admin() as admin, admin.cursor() as cur:
            cur.execute(
                sql.SQL(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()"
                ),
                (scratch_db,),
            )
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch_db)))

    # 3. Refuse restore without manifest if sidecar is missing
    bare_dump = tmp_path / "bare.dump"
    bare_dump.write_bytes(backup_file.read_bytes())
    with pytest.raises(AuthSvcError, match="manifest is required"):
        manager.restore_admin_backup(
            backup_file=bare_dump,
            target_scratch_db="some_new_scratch",
            admin_dsn=database.admin_dsn,
            expected_manifest=None,
        )


def test_verifier_detects_schema_and_data_discrepancies(
    database: DatabaseUnderTest,
    seeded_domain_database: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Negative test: verifier detects schema changes, missing child, and altered values."""
    manager = DatabaseBackupManager()
    scratch_db = f"authsvc_scratch_{secrets.token_hex(6)}"

    # Provision scratch and clone via pg_dump/pg_restore
    backup_file = tmp_path / "verifier_test.dump"
    manifest = manager.create_admin_backup(
        output_file=backup_file,
        database_name=database.database,
        owner_dsn=database.owner_dsn,
    )
    manager.restore_admin_backup(
        backup_file=backup_file,
        target_scratch_db=scratch_db,
        admin_dsn=database.admin_dsn,
        expected_manifest=manifest,
    )

    scratch_dsn = database.owner_dsn_for(scratch_db)
    s_engine = create_engine(scratch_dsn, poolclass=NullPool)
    b_engine = create_engine(database.owner_dsn, poolclass=NullPool)

    try:
        # Full backups must also verify the actual migration marker value.
        with database.connect_owner(scratch_db) as connection:
            original_marker = connection.execute(
                "SELECT version_num FROM alembic_version"
            ).fetchone()[0]
            connection.execute("UPDATE alembic_version SET version_num = 'tampered'")
        marker = manager.verify_scratch_restore(
            scratch_engine=s_engine,
            baseline_engine=b_engine,
            sanitized=False,
        )
        assert marker.equivalent is False
        assert any("alembic_version" in d for d in marker.discrepancies)
        with database.connect_owner(scratch_db) as connection:
            connection.execute("UPDATE alembic_version SET version_num = %s", (original_marker,))

        # Sub-case A: Injected schema change (extra column)
        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("ALTER TABLE app_user ADD COLUMN injected_field text")

        res_schema = manager.verify_scratch_restore(
            scratch_engine=s_engine,
            baseline_engine=b_engine,
            sanitized=False,
        )
        assert res_schema.equivalent is False
        assert any("Column mismatch on app_user" in d for d in res_schema.discrepancies)

        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("ALTER TABLE app_user DROP COLUMN injected_field")

        # Sub-case B: Injected weakened CHECK constraint under SAME name
        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("ALTER TABLE app_user DROP CONSTRAINT ck_app_user_times")
            cur.execute(
                "ALTER TABLE app_user ADD CONSTRAINT ck_app_user_times "
                "CHECK (updated_at >= created_at - interval '1 day')"
            )

        res_check = manager.verify_scratch_restore(
            scratch_engine=s_engine,
            baseline_engine=b_engine,
            sanitized=False,
        )
        assert res_check.equivalent is False
        assert any("Constraint mismatch on app_user" in d for d in res_check.discrepancies)

        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("ALTER TABLE app_user DROP CONSTRAINT ck_app_user_times")
            cur.execute(
                "ALTER TABLE app_user ADD CONSTRAINT ck_app_user_times "
                "CHECK (updated_at >= created_at)"
            )

        # Sub-case C: Missing child row
        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM step")

        res_missing = manager.verify_scratch_restore(
            scratch_engine=s_engine,
            baseline_engine=b_engine,
            sanitized=False,
        )
        assert res_missing.equivalent is False
        assert any("Row count mismatch on step" in d for d in res_missing.discrepancies)

        # Restore the step row to return count to baseline
        with database.connect_owner() as b_conn, database.connect_owner(scratch_db) as s_conn:
            step_row = b_conn.execute("SELECT * FROM step").fetchone()
            if step_row:
                cols = [
                    desc[0] for desc in b_conn.execute("SELECT * FROM step WHERE false").description
                ]
                col_names = ", ".join(f'"{c}"' for c in cols)
                placeholders = ", ".join(["%s"] * len(cols))
                s_conn.execute(
                    f"INSERT INTO step ({col_names}) VALUES ({placeholders})",
                    tuple(Jsonb(x) if isinstance(x, (dict, list)) else x for x in step_row),
                )

        # Sub-case D: Same count but altered column value
        with database.connect_owner(scratch_db) as conn, conn.cursor() as cur:
            cur.execute("UPDATE app_user SET username = 'tampered_user_' || id::text")

        res_altered = manager.verify_scratch_restore(
            scratch_engine=s_engine,
            baseline_engine=b_engine,
            sanitized=False,
        )
        assert res_altered.equivalent is False
        assert any("Row data content mismatch on app_user" in d for d in res_altered.discrepancies)

    finally:
        s_engine.dispose()
        b_engine.dispose()
        with database.connect_admin() as admin, admin.cursor() as cur:
            cur.execute(
                sql.SQL(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()"
                ),
                (scratch_db,),
            )
            cur.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch_db)))
