"""PostgreSQL integration tests for run lifecycle, identity, and slot semantics.

The cases follow the PostgreSQL guard contract of the run table.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest

from . import seed


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _setup_base_plan_and_env(
    conn: psycopg.Connection[Any],
) -> tuple[str, str, str, str, str]:
    user_id = seed.create_user(conn, f"usr_{_uuid_str()[:8]}")
    project_id = seed.create_project(conn, f"prj_{_uuid_str()[:8]}")
    env_id = seed.create_environment(conn, project_id)
    plan_id = seed.create_plan(conn, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(conn, plan_id=plan_id, approver_id=user_id)
    return user_id, project_id, env_id, plan_id, approval_id


def _fetch_run(conn: psycopg.Connection[Any], run_id: str) -> dict[str, Any]:
    with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
        cur.execute("SELECT * FROM run WHERE id = %s", (run_id,))
        row = cur.fetchone()
        assert row is not None
        return dict(row)


def _fetch_env(conn: psycopg.Connection[Any], env_id: str) -> dict[str, Any]:
    with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
        cur.execute("SELECT * FROM environment WHERE id = %s", (env_id,))
        row = cur.fetchone()
        assert row is not None
        return dict(row)


def test_outcome_and_finished_at_are_separate_iff_checks(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    before = _fetch_run(owner_connection, run_id)

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute("UPDATE run SET outcome = 'failed' WHERE id = %s", (run_id,))
    assert exc_info.value.sqlstate == "23514"
    assert exc_info.value.diag.constraint_name == "ck_run_outcome_iff_finished"
    assert _fetch_run(owner_connection, run_id) == before

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute("UPDATE run SET finished_at = %s WHERE id = %s", (_now(), run_id))
    assert exc_info.value.sqlstate == "23514"
    assert exc_info.value.diag.constraint_name == "ck_run_finished_at_iff_finished"
    assert _fetch_run(owner_connection, run_id) == before

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET state = 'finished', finished_at = %s, outcome = NULL WHERE id = %s",
            (_now(), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert exc_info.value.diag.constraint_name == "ck_run_outcome_iff_finished"
    assert _fetch_run(owner_connection, run_id) == before


def test_a_finished_row_is_entirely_immutable(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    seed.finish_run(owner_connection, run_id=run_id, environment_id=env_id, outcome="failed")
    before = _fetch_run(owner_connection, run_id)

    for stmt, params in [
        ("UPDATE run SET outcome = 'succeeded' WHERE id = %s", (run_id,)),
        ("UPDATE run SET finished_at = %s WHERE id = %s", (_now() + timedelta(days=1), run_id)),
        (
            "UPDATE run SET lease_expires_at = %s WHERE id = %s",
            (_now() + timedelta(hours=2), run_id),
        ),
        ("UPDATE run SET owner_boot_id = %s WHERE id = %s", (_uuid_str(), run_id)),
        ("UPDATE run SET snapshot_sha256 = %s WHERE id = %s", ("ef" * 32, run_id)),
    ]:
        with (
            pytest.raises(psycopg.Error) as exc_info,
            owner_connection.transaction(),
            owner_connection.cursor() as cur,
        ):
            cur.execute(stmt, params)
        assert exc_info.value.sqlstate == "23514"
        assert "[G10-RUN-FINISHED-IMMUTABLE]" in str(exc_info.value)
        assert _fetch_run(owner_connection, run_id) == before

    with (
        pytest.raises(psycopg.Error) as exc_info,
        runtime_connection.transaction(),
        runtime_connection.cursor() as cur,
    ):
        cur.execute("UPDATE run SET outcome = 'succeeded' WHERE id = %s", (run_id,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G10-RUN-FINISHED-IMMUTABLE]" in str(exc_info.value)
    assert _fetch_run(owner_connection, run_id) == before

    with (
        pytest.raises(psycopg.Error) as exc_info,
        runtime_connection.transaction(),
        runtime_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET snapshot_sha256 = %s WHERE id = %s",
            ("ef" * 32, run_id),
        )
    assert exc_info.value.sqlstate == "42501"
    assert _fetch_run(owner_connection, run_id) == before


def test_forged_success_completion_of_a_failed_plan_is_impossible(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    seed.finish_run(owner_connection, run_id=run_id, environment_id=env_id, outcome="failed")

    with owner_connection.cursor() as cur:
        cur.execute("SELECT state, resume_only FROM plan WHERE id = %s", (plan_id,))
        plan_before = cur.fetchone()

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (plan_id,))
    assert exc_info.value.sqlstate == "23514"
    assert "G01" in str(exc_info.value)

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE plan SET state = 'completed', resume_only = true WHERE id = %s",
            (plan_id,),
        )
    assert exc_info.value.sqlstate == "23514"

    with owner_connection.cursor() as cur:
        cur.execute("SELECT state, resume_only FROM plan WHERE id = %s", (plan_id,))
        assert cur.fetchone() == plan_before


def test_start_database_slot_and_generation_atomic_transition(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    boot_id = _uuid_str()
    initial_lease = _now() + timedelta(minutes=5)
    start_time = _now()

    with owner_connection.transaction():
        with owner_connection.cursor() as cur:
            cur.execute(
                "UPDATE environment SET active_run_id = %s, "
                "fencing_generation = fencing_generation + 1 "
                "WHERE id = %s RETURNING fencing_generation",
                (run_id, env_id),
            )
            gen = int(cur.fetchone()[0])
            assert gen == 1

            cur.execute(
                "UPDATE run SET state = 'running', fencing_generation = %s, "
                "started_at = %s, lease_expires_at = %s, heartbeat_at = %s, "
                "owner_host = 'host-1', owner_pid = 1001, owner_pid_start_ticks = 50, "
                "owner_boot_id = %s WHERE id = %s",
                (gen, start_time, initial_lease, start_time, boot_id, run_id),
            )

        run_inside = _fetch_run(owner_connection, run_id)
        env_inside = _fetch_env(owner_connection, env_id)
        assert run_inside["fencing_generation"] == 1
        assert env_inside["fencing_generation"] == 1
        assert str(env_inside["active_run_id"]) == run_id
        assert run_inside["state"] == "running"
        assert run_inside["started_at"] == start_time
        assert run_inside["owner_host"] == "host-1"
        assert run_inside["owner_boot_id"] == uuid.UUID(boot_id)

    run_after = _fetch_run(owner_connection, run_id)
    env_after = _fetch_env(owner_connection, env_id)
    assert run_after["fencing_generation"] == 1
    assert env_after["fencing_generation"] == 1
    assert str(env_after["active_run_id"]) == run_id
    assert run_after["state"] == "running"

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET fencing_generation = %s WHERE id = %s",
            (2, run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G12-GENERATION-WRITE-ONCE]" in str(exc_info.value)


def test_queued_cancellation_on_an_old_environment(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _project_id, env_id, base_plan_id, base_app_id = _setup_base_plan_and_env(
        owner_connection
    )

    # The first run uses the approved base plan.
    first_run_id = seed.create_run(
        owner_connection,
        plan_id=base_plan_id,
        approval_id=base_app_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=first_run_id, environment_id=env_id)
    seed.finish_run(
        owner_connection, run_id=first_run_id, environment_id=env_id, outcome="succeeded"
    )
    with owner_connection.cursor() as cur:
        cur.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (base_plan_id,))

    # Runs 2 through 7 start, finish and complete their plans.
    for _ in range(6):
        p_id = seed.create_plan(owner_connection, environment_id=env_id, author_id=user_id)
        a_id = seed.approve_plan(owner_connection, plan_id=p_id, approver_id=user_id)
        r_id = seed.create_run(
            owner_connection,
            plan_id=p_id,
            approval_id=a_id,
            environment_id=env_id,
            submitter_id=user_id,
        )
        seed.start_run(owner_connection, run_id=r_id, environment_id=env_id)
        seed.finish_run(owner_connection, run_id=r_id, environment_id=env_id, outcome="succeeded")
        with owner_connection.cursor() as cur:
            cur.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (p_id,))

    env_row = _fetch_env(owner_connection, env_id)
    assert env_row["fencing_generation"] >= 7
    assert env_row["active_run_id"] is None

    p_final = seed.create_plan(owner_connection, environment_id=env_id, author_id=user_id)
    a_final = seed.approve_plan(owner_connection, plan_id=p_final, approver_id=user_id)
    queued_run_id = seed.create_run(
        owner_connection,
        plan_id=p_final,
        approval_id=a_final,
        environment_id=env_id,
        submitter_id=user_id,
    )

    run_before = _fetch_run(owner_connection, queued_run_id)
    assert run_before["state"] == "queued"
    assert run_before["fencing_generation"] == 0
    assert run_before["started_at"] is None
    assert run_before["lease_expires_at"] is None

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'cancelled', finished_at = %s "
            "WHERE id = %s",
            (_now(), queued_run_id),
        )

    run_after = _fetch_run(owner_connection, queued_run_id)
    assert run_after["state"] == "finished"
    assert run_after["outcome"] == "cancelled"
    assert run_after["started_at"] is None
    assert run_after["finished_at"] is not None
    assert run_after["fencing_generation"] == 0
    env_after = _fetch_env(owner_connection, env_id)
    assert env_after["active_run_id"] is None


def test_normal_finish_does_not_move_the_lease_backwards(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    future_lease = _now() + timedelta(hours=3)
    with owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE run SET lease_expires_at = %s WHERE id = %s",
            (future_lease, run_id),
        )

    run_live = _fetch_run(owner_connection, run_id)
    assert run_live["lease_expires_at"] == future_lease

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET lease_expires_at = %s WHERE id = %s",
            (future_lease - timedelta(minutes=10), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G12-LEASE-MONOTONIC]" in str(exc_info.value)

    seed.finish_run(owner_connection, run_id=run_id, environment_id=env_id, outcome="succeeded")
    run_finished = _fetch_run(owner_connection, run_id)
    assert run_finished["state"] == "finished"
    assert run_finished["lease_expires_at"] == future_lease


def test_terminal_outcome_frees_the_slot_atomically(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)

    env_live = _fetch_env(owner_connection, env_id)
    assert str(env_live["active_run_id"]) == run_id

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'succeeded', finished_at = %s "
            "WHERE id = %s",
            (_now(), run_id),
        )
        cur.execute(
            "UPDATE environment SET active_run_id = NULL WHERE id = %s AND active_run_id = %s",
            (env_id, run_id),
        )

    env_after = _fetch_env(owner_connection, env_id)
    assert env_after["active_run_id"] is None

    with owner_connection.cursor() as cur:
        cur.execute(
            "SELECT count(*) FROM run WHERE environment_id = %s "
            "AND state IN ('running', 'reconciling')",
            (env_id,),
        )
        assert cur.fetchone()[0] == 0


def test_lease_identity_is_all_or_none_and_immutable(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    with owner_connection.transaction():
        gen = seed.install_run_slot(owner_connection, run_id=run_id, environment_id=env_id)

        with pytest.raises(psycopg.Error) as exc_info, owner_connection.cursor() as cur:
            cur.execute(
                "UPDATE run SET state = 'running', fencing_generation = %s, "
                "started_at = %s, lease_expires_at = %s, heartbeat_at = %s, "
                "owner_host = 'host-1', owner_pid = 1234, owner_pid_start_ticks = NULL, "
                "owner_boot_id = NULL WHERE id = %s",
                (gen, _now(), _now() + timedelta(minutes=5), _now(), run_id),
            )
        assert exc_info.value.sqlstate == "23514"
        assert exc_info.value.diag.constraint_name == "ck_run_identity"

    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    before = _fetch_run(owner_connection, run_id)
    assert before["owner_boot_id"] is not None

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET owner_boot_id = %s WHERE id = %s",
            (_uuid_str(), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G12-OWNER-IDENTITY-IMMUTABLE]" in str(exc_info.value)
    assert _fetch_run(owner_connection, run_id) == before


def test_started_at_is_write_once_after_start(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    queued_row = _fetch_run(owner_connection, run_id)
    assert queued_row["started_at"] is None

    seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    started_row = _fetch_run(owner_connection, run_id)
    original_started_at = started_row["started_at"]
    assert original_started_at is not None

    new_started_at = original_started_at + timedelta(minutes=1)
    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET started_at = %s WHERE id = %s",
            (new_started_at, run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G10-STARTED-AT-WRITE-ONCE]" in str(exc_info.value)
    assert _fetch_run(owner_connection, run_id)["started_at"] == original_started_at


def test_cancelled_before_start_leaves_started_at_null(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    run_before = _fetch_run(owner_connection, run_id)
    assert run_before["state"] == "queued"
    assert run_before["started_at"] is None

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'cancelled', finished_at = %s "
            "WHERE id = %s",
            (_now(), run_id),
        )

    run_after = _fetch_run(owner_connection, run_id)
    assert run_after["state"] == "finished"
    assert run_after["outcome"] == "cancelled"
    assert run_after["started_at"] is None
    assert run_after["finished_at"] is not None
    assert run_after["fencing_generation"] == 0
    assert _fetch_env(owner_connection, env_id)["active_run_id"] is None


def test_fenced_terminal_finish_then_quarantine_clearance_predicate_positive_path(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, project_id, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    run_gen = seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    assert run_gen == 1

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )

    env_quarantined = _fetch_env(owner_connection, env_id)
    assert env_quarantined["quarantined"] is True
    assert env_quarantined["fencing_generation"] == 2
    assert str(env_quarantined["active_run_id"]) == run_id

    run_pre = _fetch_run(owner_connection, run_id)
    assert run_pre["fencing_generation"] == 1

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET heartbeat_at = %s WHERE id = %s",
            (_now() + timedelta(seconds=10), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G11-FENCED-TERMINAL-ONLY]" in str(exc_info.value)

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'succeeded', finished_at = %s "
            "WHERE id = %s",
            (_now(), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G11-FENCED-TERMINAL-ONLY]" in str(exc_info.value)

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "UPDATE run SET state = 'finished', outcome = 'interrupted', finished_at = %s "
            "WHERE id = %s",
            (_now(), run_id),
        )
        cur.execute(
            "UPDATE environment SET active_run_id = NULL WHERE id = %s AND active_run_id = %s",
            (env_id, run_id),
        )
        cur.execute(
            "UPDATE plan SET resume_only = true WHERE id = %s",
            (plan_id,),
        )
        cur.execute(
            "INSERT INTO audit_event (occurred_at, actor_role, action_code, target_type, "
            "target_id, project_id, environment_id, outcome, detail) "
            "VALUES (%s, 'system', 'run.fenced_interrupted', 'run', %s, %s, %s, "
            "'interrupted', '{}'::jsonb)",
            (_now(), run_id, project_id, env_id),
        )

    run_finished = _fetch_run(owner_connection, run_id)
    env_finished = _fetch_env(owner_connection, env_id)
    assert run_finished["state"] == "finished"
    assert run_finished["outcome"] == "interrupted"
    assert run_finished["fencing_generation"] == 1
    assert env_finished["active_run_id"] is None
    assert env_finished["quarantined"] is True
    assert env_finished["fencing_generation"] == 2

    with owner_connection.cursor() as cur:
        cur.execute("SELECT state, resume_only FROM plan WHERE id = %s", (plan_id,))
        p_row = cur.fetchone()
        assert p_row == ("approved", True)

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute(
            "INSERT INTO audit_event (occurred_at, actor_role, action_code, target_type, "
            "target_id, project_id, environment_id, outcome, detail) "
            "VALUES (%s, 'administrator', 'environment.quarantine_cleared', 'environment', "
            "%s, %s, %s, 'success', '{}'::jsonb)",
            (_now(), env_id, project_id, env_id),
        )
        cur.execute(
            "UPDATE environment SET quarantined = false, state = 'unknown', "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )

    env_cleared = _fetch_env(owner_connection, env_id)
    assert env_cleared["quarantined"] is False
    assert env_cleared["state"] == "unknown"
    assert env_cleared["fencing_generation"] == 3


def test_run_generation_write_once_after_start_negatives(
    owner_connection: psycopg.Connection[Any],
) -> None:
    user_id, _, env_id, plan_id, approval_id = _setup_base_plan_and_env(owner_connection)
    run_id = seed.create_run(
        owner_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    queued_row = _fetch_run(owner_connection, run_id)
    assert queued_row["fencing_generation"] == 0

    gen = seed.start_run(owner_connection, run_id=run_id, environment_id=env_id)
    assert gen == 1
    live_before = _fetch_run(owner_connection, run_id)

    for target_gen in (gen + 1, gen - 1):
        with (
            pytest.raises(psycopg.Error) as exc_info,
            owner_connection.transaction(),
            owner_connection.cursor() as cur,
        ):
            cur.execute(
                "UPDATE run SET fencing_generation = %s WHERE id = %s",
                (target_gen, run_id),
            )
        assert exc_info.value.sqlstate == "23514"
        assert "[G12-GENERATION-WRITE-ONCE]" in str(exc_info.value)
        assert _fetch_run(owner_connection, run_id) == live_before

    with owner_connection.transaction(), owner_connection.cursor() as cur:
        cur.execute("UPDATE run SET state = 'reconciling' WHERE id = %s", (run_id,))
    reconciling_before = _fetch_run(owner_connection, run_id)

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET fencing_generation = %s WHERE id = %s",
            (gen + 1, run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G12-GENERATION-WRITE-ONCE]" in str(exc_info.value)
    assert _fetch_run(owner_connection, run_id) == reconciling_before

    seed.finish_run(owner_connection, run_id=run_id, environment_id=env_id, outcome="failed")
    finished_before = _fetch_run(owner_connection, run_id)

    with (
        pytest.raises(psycopg.Error) as exc_info,
        owner_connection.transaction(),
        owner_connection.cursor() as cur,
    ):
        cur.execute(
            "UPDATE run SET fencing_generation = %s WHERE id = %s",
            (gen + 1, run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G10-RUN-FINISHED-IMMUTABLE]" in str(exc_info.value)
    assert _fetch_run(owner_connection, run_id) == finished_before
