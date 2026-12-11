from __future__ import annotations

import contextlib
import json
import os
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from tests.integration.cluster_teardown import tear_down_cluster
from tests.integration.conftest import _credential_leaked_into_the_log
from tests.integration.pg_harness import TemporaryPostgresCluster
from tests.integration.test_metadata_storage import _create_base_env

from authsvc.storage.migration import MigrationSettings, default_ini_path, upgrade_to_head
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_steps import StepRepo
from authsvc.storage.roles_sql import create_application_database, provision_roles
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

pytestmark = pytest.mark.system_db


def test_native_ext4_committed_rows_and_uncommitted_wal_recovery(tmp_path):
    if os.environ.get("AUTHSVC_INTEGRATION") != "1":
        pytest.skip("Set AUTHSVC_INTEGRATION=1 for the isolated native recovery test")
    parent = Path.home() / ".local/share/authsvc_pg_durability"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    assert parent.stat().st_uid == os.getuid()
    assert not parent.is_symlink()
    filesystem = subprocess.run(
        ["findmnt", "-n", "-o", "FSTYPE", "-T", str(parent)],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout.strip()
    assert filesystem == "ext4"
    cluster = TemporaryPostgresCluster(parent_dir=parent)
    engine = None
    uncommitted = None
    proof = {"filesystem": filesystem, "whole_host_restart_claimed": False}
    try:
        cluster.initialise()
        cluster.start()
        with cluster.connect_admin() as connection:
            provision_roles(
                connection,
                owner_password=cluster.owner_password,
                runtime_password=cluster.runtime_password,
            )
            create_application_database(connection, database=cluster.database)
        code = Path(__file__).resolve().parents[2]
        upgrade_to_head(
            MigrationSettings(
                owner_dsn=cluster.owner_dsn(),
                ini_path=default_ini_path(),
                script_location=code / "migrations",
            )
        )
        with cluster.connect_admin(database=cluster.database) as connection:
            settings = {
                name: connection.execute(f"SHOW {name}").fetchone()[0]
                for name in ("fsync", "full_page_writes", "synchronous_commit")
            }
            assert settings == dict.fromkeys(settings, "on")
            connection.execute("CHECKPOINT")
        url = make_url(cluster.runtime_dsn())
        engine = runtime_engine(
            host=url.host,
            port=url.port,
            database=url.database,
            user=url.username,
            password_provider=lambda: url.password,
        )
        transactions = DatabaseTransactions(lambda: Session(bind=engine))
        base = _create_base_env(transactions)
        plan_id, approval_id, run_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        now = datetime.now(UTC)
        snapshot = {"steps": [{"seq": 1, "action": "first"}, {"seq": 2, "action": "second"}]}

        def committed(uow):
            plans = PlanRepo(uow)
            plans.create_draft(
                plan_id=plan_id,
                environment_id=base["environment_id"],
                author_id=base["user_id"],
                template_version="durability-1",
                steps=snapshot["steps"],
                created_at=now,
            )
            plans.transition_state(plan_id, from_state="draft", to_state="validated")
            ApprovalRepo(uow).approve_plan(
                approval_id=approval_id,
                plan_id=plan_id,
                approver_id=base["user_id"],
                snapshot=snapshot,
                snapshot_sha256="a" * 64,
                state_fingerprint="durability-fingerprint",
                decided_at=now,
            )
            RunRepo(uow).submit_initial(
                run_id=run_id,
                plan_id=plan_id,
                approval_id=approval_id,
                snapshot_sha256="a" * 64,
                submitted_by_user_id=base["user_id"],
                environment_id=base["environment_id"],
            )
            step = StepRepo(uow).create_steps(run_id, ((1, "first", {}),))[0]
            event = AuditRepo(uow).append(
                occurred_at=now,
                actor_user_id=base["user_id"],
                actor_role="administrator",
                action_code="durability.committed",
                target_type="run",
                target_id=str(run_id),
                project_id=base["project_id"],
                environment_id=base["environment_id"],
                outcome="succeeded",
                detail={"synthetic_test": True},
            )
            return step.id, event.id

        step_id, event_id = transactions.run_db_tx(committed)
        uncommitted = Session(bind=engine)
        pending_uow = UnitOfWork(uncommitted)
        pending_step = StepRepo(pending_uow).create_steps(run_id, ((2, "second", {}),))[0]
        pending_audit = AuditRepo(pending_uow).append(
            occurred_at=now,
            actor_user_id=base["user_id"],
            actor_role="administrator",
            action_code="durability.uncommitted",
            target_type="run",
            target_id=str(run_id),
            project_id=base["project_id"],
            environment_id=base["environment_id"],
            outcome="pending",
            detail={"synthetic_test": True},
        )
        log_offset = len(cluster.server_log())
        assert cluster.stop()
        assert not cluster.is_running()
        with contextlib.suppress(DBAPIError):
            uncommitted.close()
        uncommitted = None
        engine.dispose()
        cluster.start()
        recovery_log = cluster.server_log()[log_offset:]
        assert "automatic recovery in progress" in recovery_log
        assert "redo starts at" in recovery_log
        assert "redo done at" in recovery_log
        with cluster.connect(cluster.spec().runtime_role, cluster.runtime_password) as connection:
            checks = [
                ("app_user", "id", base["user_id"]),
                ("project", "id", base["project_id"]),
                ("environment", "id", base["environment_id"]),
                ("plan", "id", plan_id),
                ("approval", "id", approval_id),
                ("run", "id", run_id),
                ("step", "id", step_id),
                ("audit_event", "id", event_id),
            ]
            for table, column, identity in checks:
                assert (
                    connection.execute(
                        f"SELECT count(*) FROM {table} WHERE {column} = %s", (identity,)
                    ).fetchone()[0]
                    == 1
                )
            assert connection.execute(
                "SELECT run_id, seq FROM step WHERE id=%s", (step_id,)
            ).fetchone() == (run_id, 1)
            assert (
                connection.execute(
                    "SELECT count(*) FROM step WHERE id=%s", (pending_step.id,)
                ).fetchone()[0]
                == 0
            )
            assert (
                connection.execute(
                    "SELECT count(*) FROM audit_event WHERE id=%s", (pending_audit.id,)
                ).fetchone()[0]
                == 0
            )
        proof.update(
            settings=settings,
            committed_tables=8,
            uncommitted_rows_absent=2,
            automatic_recovery=True,
            redo_started=True,
            redo_completed=True,
        )
    finally:
        if uncommitted is not None:
            with contextlib.suppress(DBAPIError):
                uncommitted.close()
        if engine is not None:
            engine.dispose()
        tear_down_cluster(cluster, _credential_leaked_into_the_log)
    proof["owned_cluster_stopped_and_removed"] = not cluster.root.exists()
    assert proof["owned_cluster_stopped_and_removed"]
    output = Path(os.environ.get("AUTHSVC_DURABILITY_EVIDENCE", str(tmp_path / "recovery.json")))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(proof, ensure_ascii=False, indent=2) + "\n")
