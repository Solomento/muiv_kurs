"""PostgreSQL integration tests for environment lifecycle semantics.

Covers G13-G16, G26 and the deferred slot and quarantine-clearance guard semantics
across raw SQL boundaries for authsvc_owner and authsvc_runtime roles.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from psycopg.errors import CheckViolation, InsufficientPrivilege
from psycopg.types.json import Jsonb

from . import seed


def _uuid_str(val: Any) -> str | None:
    if val is None:
        return None
    return str(uuid.UUID(str(val)))


def _read_env_snapshot(conn: psycopg.Connection[Any], env_id: str) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, installation_id, project_id, iam_version, pg_major,
                   iam_digest, pg_digest, stand_dir, compose_project_name,
                   daemon_id, daemon_root_dir, docker_context, daemon_rootless,
                   amd64_manifest_digests, ports, container_env, state,
                   quarantined, fencing_generation, active_run_id, removed_at
            FROM environment WHERE id = %s
            """,
            (env_id,),
        )
        row = cur.fetchone()
        assert row is not None
        return {
            "id": _uuid_str(row[0]),
            "installation_id": _uuid_str(row[1]),
            "project_id": _uuid_str(row[2]),
            "iam_version": row[3],
            "pg_major": row[4],
            "iam_digest": row[5],
            "pg_digest": row[6],
            "stand_dir": row[7],
            "compose_project_name": row[8],
            "daemon_id": row[9],
            "daemon_root_dir": row[10],
            "docker_context": row[11],
            "daemon_rootless": row[12],
            "amd64_manifest_digests": row[13],
            "ports": row[14],
            "container_env": row[15],
            "state": row[16],
            "quarantined": row[17],
            "fencing_generation": row[18],
            "active_run_id": _uuid_str(row[19]),
            "removed_at": row[20],
        }


def _read_run_snapshot(conn: psycopg.Connection[Any], run_id: str) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, plan_id, approval_id, is_resume, resume_of_run_id,
                   snapshot_sha256, resume_step_subset, submitted_by_user_id,
                   environment_id, state, outcome, fencing_generation,
                   owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                   started_at, finished_at, cancellation_requested
            FROM run WHERE id = %s
            """,
            (run_id,),
        )
        row = cur.fetchone()
        assert row is not None
        return {
            "id": _uuid_str(row[0]),
            "plan_id": _uuid_str(row[1]),
            "approval_id": _uuid_str(row[2]),
            "is_resume": row[3],
            "resume_of_run_id": _uuid_str(row[4]),
            "snapshot_sha256": row[5],
            "resume_step_subset": row[6],
            "submitted_by_user_id": _uuid_str(row[7]),
            "environment_id": _uuid_str(row[8]),
            "state": row[9],
            "outcome": row[10],
            "fencing_generation": row[11],
            "owner_host": row[12],
            "owner_pid": row[13],
            "owner_pid_start_ticks": row[14],
            "owner_boot_id": _uuid_str(row[15]),
            "started_at": row[16],
            "finished_at": row[17],
            "cancellation_requested": row[18],
        }


PINNED_IMMUTABLE_COLUMNS: list[str] = [
    "installation_id",
    "iam_version",
    "pg_major",
    "iam_digest",
    "pg_digest",
    "stand_dir",
    "compose_project_name",
    "daemon_id",
    "daemon_root_dir",
    "docker_context",
    "daemon_rootless",
]


def test_environment_grants_privileges(runtime_connection: psycopg.Connection[Any]) -> None:
    with runtime_connection.cursor() as cur:
        for col in PINNED_IMMUTABLE_COLUMNS:
            cur.execute(
                "SELECT has_column_privilege('authsvc_runtime', 'environment', %s, 'UPDATE')",
                (col,),
            )
            assert cur.fetchone()[0] is False

        cur.execute(
            "SELECT has_column_privilege('authsvc_runtime', 'environment', 'quarantined', 'UPDATE')"
        )
        assert cur.fetchone()[0] is True

        cur.execute(
            "SELECT has_column_privilege('authsvc_runtime', 'environment', 'removed_at', 'UPDATE')"
        )
        assert cur.fetchone()[0] is True

        # Revision 0004: the settings saved through the API may be changed.
        for col in ("ports", "container_env"):
            cur.execute(
                "SELECT has_column_privilege('authsvc_runtime', 'environment', %s, 'UPDATE')",
                (col,),
            )
            assert cur.fetchone()[0] is True


def test_runtime_iam_digest_update_forbidden(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
) -> None:
    proj_id = seed.create_project(owner_connection, "iam-digest-proj")
    env_id = seed.create_environment(owner_connection, proj_id)
    before = _read_env_snapshot(owner_connection, env_id)

    with pytest.raises(InsufficientPrivilege) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET iam_digest = 'sha256:' || repeat('ff', 32) WHERE id = %s",
            (env_id,),
        )
    assert exc_info.value.sqlstate == "42501"

    after = _read_env_snapshot(owner_connection, env_id)
    assert after == before


DAEMON_IDENTITY_COLUMNS: list[tuple[str, Any]] = [
    ("daemon_id", "altered-daemon"),
    ("daemon_root_dir", "/altered/daemon/dir"),
    ("docker_context", "altered-context"),
    ("daemon_rootless", False),
]


@pytest.mark.parametrize(("col_name", "new_val"), DAEMON_IDENTITY_COLUMNS)
def test_daemon_identity_runtime_refused(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
    col_name: str,
    new_val: Any,
) -> None:
    proj_id = seed.create_project(owner_connection, f"daemon-rt-{col_name}")
    env_id = seed.create_environment(owner_connection, proj_id)
    before = _read_env_snapshot(owner_connection, env_id)

    with pytest.raises(InsufficientPrivilege) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(f"UPDATE environment SET {col_name} = %s WHERE id = %s", (new_val, env_id))
    assert exc_info.value.sqlstate == "42501"

    after = _read_env_snapshot(owner_connection, env_id)
    assert after == before


@pytest.mark.parametrize(("col_name", "new_val"), DAEMON_IDENTITY_COLUMNS)
def test_daemon_identity_owner_g13_refused(
    owner_connection: psycopg.Connection[Any],
    col_name: str,
    new_val: Any,
) -> None:
    proj_id = seed.create_project(owner_connection, f"daemon-own-{col_name}")
    env_id = seed.create_environment(owner_connection, proj_id)
    before = _read_env_snapshot(owner_connection, env_id)

    with pytest.raises(CheckViolation) as exc_info, owner_connection.cursor() as cur:
        cur.execute(f"UPDATE environment SET {col_name} = %s WHERE id = %s", (new_val, env_id))
    assert exc_info.value.sqlstate == "23514"

    after = _read_env_snapshot(owner_connection, env_id)
    assert after == before


def _setup_queued_run_fixture(
    conn: psycopg.Connection[Any],
    proj_name: str,
    *,
    env_state: str = "ready",
) -> tuple[str, str, str]:
    user_id = seed.create_user(conn, f"u_{proj_name}")
    proj_id = seed.create_project(conn, proj_name)
    env_id = seed.create_environment(conn, proj_id, state=env_state)
    plan_id = seed.create_plan(conn, environment_id=env_id, author_id=user_id)
    app_id = seed.approve_plan(conn, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        conn,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    return env_id, run_id, user_id


@pytest.mark.parametrize("target_condition", ["quarantined", "unknown", "removed"])
def test_start_blocked_preconditions(
    owner_connection: psycopg.Connection[Any],
    target_condition: str,
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, f"t55_{target_condition}")

    with owner_connection.cursor() as cur:
        if target_condition == "quarantined":
            cur.execute(
                "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
                (env_id,),
            )
        elif target_condition == "unknown":
            cur.execute("UPDATE environment SET state = 'unknown' WHERE id = %s", (env_id,))
        elif target_condition == "removed":
            cur.execute(
                "UPDATE environment SET removed_at = %s WHERE id = %s", (seed.now(), env_id)
            )

    env_before = _read_env_snapshot(owner_connection, env_id)
    run_before = _read_run_snapshot(owner_connection, run_id)
    gen_target = env_before["fencing_generation"] + 1
    run_boot = str(uuid.uuid4())
    lease_exp = seed.now() + timedelta(minutes=5)

    with (
        pytest.raises(CheckViolation) as exc_start,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            """
                UPDATE run SET state = 'running', fencing_generation = %s,
                       started_at = %s, finished_at = NULL, outcome = NULL,
                       owner_host = 'host-blocked', owner_pid = 1111,
                       owner_pid_start_ticks = 1, owner_boot_id = %s,
                       lease_expires_at = %s, heartbeat_at = %s WHERE id = %s
                """,
            (gen_target, seed.now(), run_boot, lease_exp, seed.now(), run_id),
        )
    assert exc_start.value.sqlstate == "23514"

    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before

    with (
        pytest.raises(CheckViolation) as exc_slot,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            """
                UPDATE environment SET active_run_id = %s,
                       fencing_generation = fencing_generation + 1
                WHERE id = %s
                """,
            (run_id, env_id),
        )
    assert exc_slot.value.sqlstate == "23514"

    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_independent_safety_quarantine_commits_and_fences(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t127_quarantine")
    run_gen = seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    assert run_gen == 1

    env_pre = _read_env_snapshot(owner_connection, env_id)
    assert env_pre["quarantined"] is False
    assert env_pre["fencing_generation"] == 1
    assert env_pre["active_run_id"] == run_id

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            """
            UPDATE environment SET quarantined = true, fencing_generation = fencing_generation + 1
            WHERE id = %s
            """,
            (env_id,),
        )

    env_post = _read_env_snapshot(owner_connection, env_id)
    run_post = _read_run_snapshot(owner_connection, run_id)

    assert env_post["quarantined"] is True
    assert env_post["fencing_generation"] == 2
    assert env_post["active_run_id"] == run_id
    assert run_post["state"] == "running"
    assert run_post["fencing_generation"] == 1


def test_fenced_terminal_finish_positive_path(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t128_fenced_finish")
    run_gen = seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    assert run_gen == 1

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            """
            UPDATE environment SET quarantined = true, fencing_generation = fencing_generation + 1
            WHERE id = %s
            """,
            (env_id,),
        )

    at = seed.now()
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            """
            UPDATE run SET state = 'finished', outcome = 'interrupted', finished_at = %s
            WHERE id = %s
            """,
            (at, run_id),
        )
        cur.execute(
            "UPDATE environment SET active_run_id = NULL WHERE id = %s",
            (env_id,),
        )

    env_post = _read_env_snapshot(owner_connection, env_id)
    run_post = _read_run_snapshot(owner_connection, run_id)

    assert run_post["state"] == "finished"
    assert run_post["outcome"] == "interrupted"
    assert run_post["fencing_generation"] == 1
    assert env_post["active_run_id"] is None
    assert env_post["quarantined"] is True
    assert env_post["fencing_generation"] == 2


def test_heartbeat_refused_while_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t129_hb")
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    run_before = _read_run_snapshot(owner_connection, run_id)
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET heartbeat_at = %s WHERE id = %s",
            (seed.now() + timedelta(seconds=10), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_lease_extension_refused_while_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t129_lease")
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    run_before = _read_run_snapshot(owner_connection, run_id)
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET lease_expires_at = %s WHERE id = %s",
            (seed.now() + timedelta(minutes=10), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_state_reconciling_refused_while_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t129_reconcile")
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    run_before = _read_run_snapshot(owner_connection, run_id)
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET state = 'reconciling' WHERE id = %s",
            (run_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_normal_finish_refused_while_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t129_finish")
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    run_before = _read_run_snapshot(owner_connection, run_id)
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'succeeded', "
            "finished_at = %s WHERE id = %s",
            (seed.now(), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_generation_rewrite_refused_while_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t129_gen")
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    run_before = _read_run_snapshot(owner_connection, run_id)
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET fencing_generation = 2 WHERE id = %s",
            (run_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_run_snapshot(owner_connection, run_id) == run_before
    assert _read_env_snapshot(owner_connection, env_id) == env_before


COUNTER_NEGATIVES: list[tuple[str, str, tuple[Any, ...]]]
COUNTER_NEGATIVES = [
    (
        "decrease_from_positive",
        "UPDATE environment SET fencing_generation = fencing_generation - 1 WHERE id = %s",
        (),
    ),
    (
        "grow_by_two",
        "UPDATE environment SET fencing_generation = fencing_generation + 2 WHERE id = %s",
        (),
    ),
    (
        "bare_grow_by_one",
        "UPDATE environment SET fencing_generation = fencing_generation + 1 WHERE id = %s",
        (),
    ),
    (
        "illicit_with_unchanged_slot",
        "UPDATE environment SET fencing_generation = fencing_generation + 1, "
        "stand_dir = stand_dir WHERE id = %s",
        (),
    ),
]


@pytest.mark.parametrize(("case_name", "sql_stmt", "extra_params"), COUNTER_NEGATIVES)
def test_environment_counter_monotonicity_negatives(
    owner_connection: psycopg.Connection[Any],
    case_name: str,
    sql_stmt: str,
    extra_params: tuple[Any, ...],
) -> None:
    proj_id = seed.create_project(owner_connection, f"t130_{case_name}")
    env_id = seed.create_environment(owner_connection, proj_id)
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    env_before = _read_env_snapshot(owner_connection, env_id)
    assert env_before["fencing_generation"] == 1

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(sql_stmt, (*extra_params, env_id))
    assert exc_info.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_slot_install_and_release_distinguished(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t131_canonical")
    env_0 = _read_env_snapshot(owner_connection, env_id)
    assert env_0["fencing_generation"] == 0
    assert env_0["active_run_id"] is None

    gen = seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    assert gen == 1

    env_1 = _read_env_snapshot(owner_connection, env_id)
    assert env_1["fencing_generation"] == 1
    assert env_1["active_run_id"] == run_id
    assert env_1["quarantined"] is False

    # Settings of an occupied environment stay as they are, for every role.
    settings = (
        "UPDATE environment SET ports = %s, container_env = %s WHERE id = %s",
        (Jsonb({"keycloak_http": 18090, "postgres": 15433}), Jsonb({}), env_id),
    )
    for connection in (owner_connection, runtime_connection):
        with (
            pytest.raises(CheckViolation, match="G13-ENVIRONMENT-SETTINGS-IDLE"),
            connection.transaction(),
            connection.cursor() as cur,
        ):
            cur.execute(*settings)
    assert _read_env_snapshot(owner_connection, env_id) == env_1

    seed.finish_run(owner_connection, run_id=run_id, environment_id=env_id)

    env_2 = _read_env_snapshot(owner_connection, env_id)
    assert env_2["fencing_generation"] == 1
    assert env_2["active_run_id"] is None
    assert env_2["quarantined"] is False

    # Once the slot is free the runtime role saves new settings, and nothing
    # else of the environment changes.
    with runtime_connection.cursor() as cur:
        cur.execute(*settings)
    env_3 = _read_env_snapshot(owner_connection, env_id)
    assert env_3["ports"] == {"keycloak_http": 18090, "postgres": 15433}
    assert env_3["container_env"] == {}
    assert {k: v for k, v in env_3.items() if k not in ("ports", "container_env")} == {
        k: v for k, v in env_2.items() if k not in ("ports", "container_env")
    }

    # A quarantined environment and one with recorded stand resources keep their
    # settings too: a created stand keeps the ports it was created with.
    for frozen in ("quarantined", "manifest"):
        other = seed.create_environment(
            owner_connection, seed.create_project(owner_connection, f"t131_{frozen}")
        )
        if frozen == "quarantined":
            with owner_connection.transaction(), owner_connection.cursor() as cur:
                cur.execute(
                    "UPDATE environment SET quarantined = true, "
                    "fencing_generation = fencing_generation + 1 WHERE id = %s",
                    (other,),
                )
        else:
            seed.ownership_manifest(owner_connection, environment_id=other)
        before = _read_env_snapshot(owner_connection, other)
        with (
            pytest.raises(CheckViolation, match="G13-ENVIRONMENT-SETTINGS-IDLE"),
            runtime_connection.transaction(),
            runtime_connection.cursor() as cur,
        ):
            cur.execute(settings[0], (*settings[1][:2], other))
        assert _read_env_snapshot(owner_connection, other) == before


def test_slot_installation_negatives(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run_id, _ = _setup_queued_run_fixture(owner_connection, "t131_neg_no_bump")
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE environment SET active_run_id = %s WHERE id = %s",
            (run_id, env_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_slot_seizure_on_already_occupied_refused(
    owner_connection: psycopg.Connection[Any],
) -> None:
    env_id, run1_id, _user_id = _setup_queued_run_fixture(owner_connection, "t131_occupied")
    seed.start_run(owner_connection, run_id=run1_id, environment_id=env_id)
    env_before = _read_env_snapshot(owner_connection, env_id)
    assert env_before["active_run_id"] == run1_id

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            """
                UPDATE environment SET active_run_id = %s,
                       fencing_generation = fencing_generation + 1
                WHERE id = %s
                """,
            (str(uuid.uuid4()), env_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_g16_unknown_to_ready_while_quarantined_refused(
    owner_connection: psycopg.Connection[Any],
) -> None:
    proj_id = seed.create_project(owner_connection, "g16_quarantine")
    env_id = seed.create_environment(owner_connection, proj_id, state="unknown")
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )
    env_before = _read_env_snapshot(owner_connection, env_id)
    assert env_before["state"] == "unknown"
    assert env_before["quarantined"] is True

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute("UPDATE environment SET state = 'ready' WHERE id = %s", (env_id,))
    assert exc_info.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_before


def test_g16_ready_to_unknown_allowed_even_if_quarantined(
    owner_connection: psycopg.Connection[Any],
) -> None:
    proj_id = seed.create_project(owner_connection, "g16_ready_to_unknown")
    env_id = seed.create_environment(owner_connection, proj_id, state="ready")
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'unknown' WHERE id = %s", (env_id,))

    env_after = _read_env_snapshot(owner_connection, env_id)
    assert env_after["state"] == "unknown"
    assert env_after["quarantined"] is True
    assert env_after["fencing_generation"] == 1


def test_g26_environment_removal_preconditions(
    owner_connection: psycopg.Connection[Any],
) -> None:
    proj_id = seed.create_project(owner_connection, "g26_rem")
    env_id = seed.create_environment(owner_connection, proj_id, state="unknown")
    env_before = _read_env_snapshot(owner_connection, env_id)

    with (
        pytest.raises(CheckViolation) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute("UPDATE environment SET removed_at = %s WHERE id = %s", (seed.now(), env_id))
    assert exc_info.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_before

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'ready' WHERE id = %s", (env_id,))

    rem_time = seed.now()
    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute("UPDATE environment SET removed_at = %s WHERE id = %s", (rem_time, env_id))

    env_removed = _read_env_snapshot(owner_connection, env_id)
    assert env_removed["removed_at"] is not None

    with (
        pytest.raises(CheckViolation) as exc_once,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (seed.now() + timedelta(seconds=1), env_id),
        )
    assert exc_once.value.sqlstate == "23514"
    assert _read_env_snapshot(owner_connection, env_id) == env_removed

    # A removed environment keeps the settings it was removed with.
    with (
        pytest.raises(CheckViolation, match="G13-ENVIRONMENT-SETTINGS-IDLE"),
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE environment SET container_env = %s WHERE id = %s",
            (Jsonb({"KC_HEALTH_ENABLED": True}), env_id),
        )
    assert _read_env_snapshot(owner_connection, env_id) == env_removed
