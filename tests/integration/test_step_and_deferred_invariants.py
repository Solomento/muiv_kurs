"""Integration tests for Step graph, parent, queued cancellation, and deferred invariants."""

from __future__ import annotations

import contextlib
import datetime
import re
import threading
import time
import uuid
from typing import Any

import psycopg
import pytest
from psycopg import errors
from tests.integration import seed
from tests.integration.conftest import DatabaseUnderTest

from authsvc.core.enums import StepState, allowed_transitions


def _uuid_str(val: Any) -> str:
    return str(val)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _read_step_state(conn: psycopg.Connection[Any], step_id: str) -> tuple[str, Any, Any]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT state, result, consequences FROM step WHERE id = %s",
            (step_id,),
        )
        row = cur.fetchone()
        assert row is not None, f"step {step_id} not found"
        return str(row[0]), row[1], row[2]


def _read_run_state(conn: psycopg.Connection[Any], run_id: str) -> tuple[str, str | None, int]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT state, outcome, fencing_generation FROM run WHERE id = %s",
            (run_id,),
        )
        row = cur.fetchone()
        assert row is not None, f"run {run_id} not found"
        return str(row[0]), (str(row[1]) if row[1] is not None else None), int(row[2])


def _read_env_state(conn: psycopg.Connection[Any], env_id: str) -> tuple[str | None, int, bool]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT active_run_id, fencing_generation, quarantined FROM environment WHERE id = %s",
            (env_id,),
        )
        row = cur.fetchone()
        assert row is not None, f"environment {env_id} not found"
        return (str(row[0]) if row[0] is not None else None), int(row[1]), bool(row[2])
def _read_full_step_row(conn: psycopg.Connection[Any], step_id: str) -> tuple[Any, ...]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, run_id, seq, adapter_action, args_frozen, state, result,
                   consequences, started_at, finished_at
            FROM step
            WHERE id = %s
            """,
            (step_id,),
        )
        row = cur.fetchone()
        assert row is not None, f"step {step_id} not found"
        return tuple(row)


def _wait_for_backend_blocked(
    observer_conn: psycopg.Connection[Any],
    blocked_pid: int,
    blocker_pid: int,
    timeout: float = 5.0,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with observer_conn.cursor() as cur:
            cur.execute(
                """
                SELECT %s = ANY(pg_catalog.pg_blocking_pids(%s))
                """,
                (blocker_pid, blocked_pid),
            )
            row = cur.fetchone()
            if row is not None and row[0] is True:
                return True
        time.sleep(0.02)
    return False
def _unwind_and_join_threads(
    threads: list[threading.Thread | None],
    join_timeout: float = 5.0,
) -> None:
    for t in threads:
        if t is not None and t.is_alive():
            t.join(timeout=join_timeout)
            assert not t.is_alive(), f"thread {t.name} failed to terminate within {join_timeout}s"


def test_raw_sql_terminal_without_slot_release_refused_at_commit(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Raw SQL finishing a run without slot release is refused at COMMIT.

    The installed deferred slot guard raises 23514 [INV-1-SLOT-LIVE-RUN] because a finished
    run cannot hold the live slot pointer at commit time.
    """
    project_id = seed.create_project(runtime_connection, "p-raw-sql-terminal")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_raw_sql_terminal")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    pre_env_slot, pre_env_gen, _ = _read_env_state(runtime_connection, env_id)
    assert pre_env_slot == run_id
    assert pre_env_gen == gen

    conn = database.connect_runtime()
    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE run
                SET state = 'finished', outcome = 'succeeded', finished_at = %s
                WHERE id = %s
                """,
                (_now(), run_id),
            )
        with pytest.raises(errors.CheckViolation) as exc_info:
            conn.commit()
        assert exc_info.value.sqlstate == "23514"
        assert "[INV-1-SLOT-LIVE-RUN]" in str(exc_info.value)
        conn.rollback()
    finally:
        conn.close()

    post_run_state, post_outcome, post_run_gen = _read_run_state(runtime_connection, run_id)
    assert post_run_state == "running"
    assert post_outcome is None
    assert post_run_gen == gen
    post_env_slot, post_env_gen, _ = _read_env_state(runtime_connection, env_id)
    assert post_env_slot == run_id
    assert post_env_gen == gen


def test_raw_sql_clearing_pointer_under_live_run_refused_at_commit(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """
    Raw SQL clearing environment.active_run_id under a live run is refused
    at COMMIT (INV-3).
    """
    project_id = seed.create_project(runtime_connection, "p-raw-sql-clearing")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_raw_sql_clearing")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    conn = database.connect_runtime()
    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET active_run_id = NULL
                WHERE id = %s
                """,
                (env_id,),
            )
        with pytest.raises(errors.CheckViolation) as exc_info:
            conn.commit()
        assert exc_info.value.sqlstate == "23514"
        assert "[INV-3-LIVE-RUN-SLOT-GENERATION]" in str(exc_info.value)
        conn.rollback()
    finally:
        conn.close()

    # Verify rollback restored environment slot
    env_slot, env_gen, _ = _read_env_state(runtime_connection, env_id)
    assert env_slot == run_id
    assert env_gen == gen


def test_no_steps_on_a_finished_run(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Inserting a step into a finished parent run is refused with 23514 G25."""
    project_id = seed.create_project(runtime_connection, "p-no_steps")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_no_steps_on")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    # Lawfully populate a step while queued (positive control)
    step0 = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    assert step0 is not None

    # Start and finish the run
    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)
    seed.finish_run(runtime_connection, run_id=run_id, environment_id=env_id, outcome="succeeded")

    run_state, outcome, _ = _read_run_state(runtime_connection, run_id)
    assert run_state == "finished"
    assert outcome == "succeeded"

    # Attempt to insert a new step into the finished run
    with pytest.raises(errors.CheckViolation) as exc_info:
        seed.create_step(runtime_connection, run_id=run_id, seq=1, state="PENDING")
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-NO-STEPS-ON-FINISHED-RUN]" in str(exc_info.value)

    # Verify no new row was inserted
    with runtime_connection.cursor() as cur:
        cur.execute("SELECT count(*) FROM step WHERE run_id = %s", (run_id,))
        assert cur.fetchone()[0] == 1


def test_step_state_machine_mirrors_core_transitions(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Step transitions mirror the core transition table and enforce G20 under a live parent."""
    with runtime_connection.cursor() as cur:
        cur.execute(
            """
            SELECT pg_get_constraintdef(c.oid)
            FROM pg_constraint c
            JOIN pg_class t ON c.conrelid = t.oid
            WHERE t.relname = 'step' AND c.conname = 'ck_step_state'
            """
        )
        row = cur.fetchone()
        assert row is not None, "ck_step_state constraint definition not found"
        check_def = row[0]
        literals = set(re.findall(r"'([^']+)'", check_def))
        expected_members = {member.value for member in StepState}
        assert literals == expected_members

    project_id = seed.create_project(runtime_connection, "p-step_state")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_step_state_machine")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_pending = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    step_run = seed.create_step(runtime_connection, run_id=run_id, seq=1, state="PENDING")
    step_succ = seed.create_step(runtime_connection, run_id=run_id, seq=2, state="PENDING")

    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    assert StepState.SUCCEEDED not in allowed_transitions(StepState.PENDING)
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE step SET state = 'SUCCEEDED' WHERE id = %s",
            (step_pending,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G20-ILLEGAL-TRANSITION]" in str(exc_info.value)

    with runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_run,))
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_run,))
    st, _, _ = _read_step_state(runtime_connection, step_run)
    assert st == "RUNNING"

    with runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_succ,))
        cur.execute("UPDATE step SET state = 'SUCCEEDED' WHERE id = %s", (step_succ,))
    st, _, _ = _read_step_state(runtime_connection, step_succ)
    assert st == "SUCCEEDED"

    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE step SET state = 'RUNNING' WHERE id = %s",
            (step_succ,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G20-STEP-TERMINAL]" in str(exc_info.value)


def test_step_update_under_finished_parent_is_refused(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Step update of a non-terminal step under finished parent is refused (G25)."""
    project_id = seed.create_project(runtime_connection, "p-step-update")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_step_update_under")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_pending = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    step_running = seed.create_step(runtime_connection, run_id=run_id, seq=1, state="PENDING")

    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    with runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_running,))

    seed.finish_run(runtime_connection, run_id=run_id, environment_id=env_id, outcome="succeeded")

    pre_p = _read_full_step_row(runtime_connection, step_pending)
    pre_r = _read_full_step_row(runtime_connection, step_running)

    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE step SET state = 'CANCELLED' WHERE id = %s",
            (step_pending,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)

    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE step SET state = 'SUCCEEDED' WHERE id = %s",
            (step_running,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)

    post_p = _read_full_step_row(runtime_connection, step_pending)
    post_r = _read_full_step_row(runtime_connection, step_running)
    assert post_p == pre_p
    assert post_r == pre_r


def test_queued_cancellation_may_still_close_pending_steps(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Queued run cancellation permits PENDING -> CANCELLED step transition (G25)."""
    # Variant A: negative boundary - cancellation_requested false before queued cancel
    p_a = seed.create_project(runtime_connection, "p-queued_cancellation-a")
    env_a = seed.create_environment(runtime_connection, p_a, state="ready")
    u_a = seed.create_user(runtime_connection, "u_queued_cancel_a")
    plan_a = seed.create_plan(runtime_connection, environment_id=env_a, author_id=u_a)
    app_a = seed.approve_plan(runtime_connection, plan_id=plan_a, approver_id=u_a)
    run_a = seed.create_run(
        runtime_connection,
        plan_id=plan_a,
        approval_id=app_a,
        environment_id=env_a,
        submitter_id=u_a,
    )
    step_a0 = seed.create_step(runtime_connection, run_id=run_a, seq=0, state="PENDING")
    seed.cancel_queued_run(runtime_connection, run_id=run_a)
    pre_a0 = _read_full_step_row(runtime_connection, step_a0)
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'CANCELLED' WHERE id = %s", (step_a0,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)
    assert _read_full_step_row(runtime_connection, step_a0) == pre_a0

    # Variant B: positive path - cancellation_requested true never-started parent permits
    # PENDING -> CANCELLED
    p_b = seed.create_project(runtime_connection, "p-queued_cancellation-b")
    env_b = seed.create_environment(runtime_connection, p_b, state="ready")
    u_b = seed.create_user(runtime_connection, "u_queued_cancel_b")
    plan_b = seed.create_plan(runtime_connection, environment_id=env_b, author_id=u_b)
    app_b = seed.approve_plan(runtime_connection, plan_id=plan_b, approver_id=u_b)
    run_b = seed.create_run(
        runtime_connection,
        plan_id=plan_b,
        approval_id=app_b,
        environment_id=env_b,
        submitter_id=u_b,
    )
    step_b0 = seed.create_step(runtime_connection, run_id=run_b, seq=0, state="PENDING")
    step_b1 = seed.create_step(runtime_connection, run_id=run_b, seq=1, state="PENDING")
    with runtime_connection.cursor() as cur:
        cur.execute(
            """
            UPDATE run
            SET state = 'finished', outcome = 'cancelled',
                finished_at = %s, cancellation_requested = true
            WHERE id = %s
            """,
            (_now(), run_b),
        )
        cur.execute(
            "SELECT started_at, cancellation_requested FROM run WHERE id = %s",
            (run_b,),
        )
        b_started_at, b_cancel_req = cur.fetchone()
    assert b_started_at is None
    assert b_cancel_req is True

    pre_b1 = _read_full_step_row(runtime_connection, step_b1)
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'SKIPPED' WHERE id = %s", (step_b1,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)
    assert _read_full_step_row(runtime_connection, step_b1) == pre_b1

    with runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'CANCELLED' WHERE id = %s", (step_b0,))
    st0, _, _ = _read_step_state(runtime_connection, step_b0)
    assert st0 == "CANCELLED"

    pre_b0_term = _read_full_step_row(runtime_connection, step_b0)
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'CANCELLED' WHERE id = %s", (step_b0,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G20-STEP-TERMINAL]" in str(exc_info.value)
    assert _read_full_step_row(runtime_connection, step_b0) == pre_b0_term

    # Variant C: negative boundary - started cancelled parent refuses step updates
    p_c = seed.create_project(runtime_connection, "p-queued_cancellation-c")
    env_c = seed.create_environment(runtime_connection, p_c, state="ready")
    u_c = seed.create_user(runtime_connection, "u_queued_cancel_c")
    plan_c = seed.create_plan(runtime_connection, environment_id=env_c, author_id=u_c)
    app_c = seed.approve_plan(runtime_connection, plan_id=plan_c, approver_id=u_c)
    run_c = seed.create_run(
        runtime_connection,
        plan_id=plan_c,
        approval_id=app_c,
        environment_id=env_c,
        submitter_id=u_c,
    )
    step_c0 = seed.create_step(runtime_connection, run_id=run_c, seq=0, state="PENDING")
    seed.start_run(runtime_connection, run_id=run_c, environment_id=env_c)
    seed.finish_run(runtime_connection, run_id=run_c, environment_id=env_c, outcome="cancelled")
    pre_c0 = _read_full_step_row(runtime_connection, step_c0)
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'CANCELLED' WHERE id = %s", (step_c0,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)
    assert _read_full_step_row(runtime_connection, step_c0) == pre_c0


def test_stale_step_write_after_old_run_finished_and_new_started(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Old owner attempting step write after run A finished and run B started is refused."""
    project_id = seed.create_project(runtime_connection, "p-stale_step")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_stale_step_write")

    plan_a = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    app_a = seed.approve_plan(runtime_connection, plan_id=plan_a, approver_id=user_id)
    run_a = seed.create_run(
        runtime_connection,
        plan_id=plan_a,
        approval_id=app_a,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_a = seed.create_step(runtime_connection, run_id=run_a, seq=0, state="PENDING")
    seed.start_run(runtime_connection, run_id=run_a, environment_id=env_id)

    with runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_a,))

    seed.finish_run(runtime_connection, run_id=run_a, environment_id=env_id, outcome="succeeded")
    with runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE plan SET state = 'completed' WHERE id = %s",
            (plan_a,),
        )

    plan_b = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    app_b = seed.approve_plan(runtime_connection, plan_id=plan_b, approver_id=user_id)
    run_b = seed.create_run(
        runtime_connection,
        plan_id=plan_b,
        approval_id=app_b,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_b = seed.create_step(runtime_connection, run_id=run_b, seq=0, state="PENDING")
    gen_b = seed.start_run(runtime_connection, run_id=run_b, environment_id=env_id)

    pre_step_a = _read_full_step_row(runtime_connection, step_a)
    pre_step_b = _read_full_step_row(runtime_connection, step_b)
    pre_run_b = _read_run_state(runtime_connection, run_b)

    old_conn = database.connect_runtime()
    try:
        with pytest.raises(errors.CheckViolation) as exc_info, old_conn.cursor() as cur:
            cur.execute(
                "UPDATE step SET state = 'SUCCEEDED' WHERE id = %s",
                (step_a,),
            )
        assert exc_info.value.sqlstate == "23514"
        assert "[G25-STEP-PARENT-FINISHED]" in str(exc_info.value)
    finally:
        old_conn.close()

    assert _read_full_step_row(runtime_connection, step_a) == pre_step_a
    assert _read_full_step_row(runtime_connection, step_b) == pre_step_b
    assert _read_run_state(runtime_connection, run_b) == pre_run_b
    slot_b, cur_env_gen, _ = _read_env_state(runtime_connection, env_id)
    assert slot_b == run_b
    assert cur_env_gen == gen_b


def test_live_active_run_step_write_succeeds_under_locked_read_set(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """
    A live run with a matching fencing counter accepts a step update while
    the required records are locked.
    """
    project_id = seed.create_project(runtime_connection, "p-live_active")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_live_active_run")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_id = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    # Perform canonical step write: lock run and env FOR NO KEY UPDATE, verify,
    # conditional step UPDATE
    with runtime_connection.transaction(), runtime_connection.cursor() as cur:
        cur.execute(
            """
                SELECT state, fencing_generation, environment_id
                FROM run WHERE id = %s FOR NO KEY UPDATE
                """,
            (run_id,),
        )
        r_state, r_gen, r_env = cur.fetchone()
        assert r_state == "running"
        assert r_gen == gen
        assert str(r_env) == env_id

        cur.execute(
            """
                SELECT active_run_id, fencing_generation, quarantined
                FROM environment WHERE id = %s FOR NO KEY UPDATE
                """,
            (env_id,),
        )
        e_slot, e_gen, e_quar = cur.fetchone()
        assert str(e_slot) == run_id
        assert e_gen == gen
        assert e_quar is False

        cur.execute(
            "UPDATE step SET state = 'RUNNING' WHERE id = %s",
            (step_id,),
        )

    st, _, _ = _read_step_state(runtime_connection, step_id)
    assert st == "RUNNING"


def test_canonical_start_statement_order_commits(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Raw DB portion: canonical lock & statement order starts run cleanly."""
    project_id = seed.create_project(runtime_connection, "p-canonical_start")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_canonical_start_statement")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    _, initial_env_gen, _ = _read_env_state(runtime_connection, env_id)
    initial_lease = _now() + datetime.timedelta(seconds=60)
    clock_now = _now()
    owner_boot = str(uuid.uuid4())

    with runtime_connection.transaction(), runtime_connection.cursor() as cur:
        cur.execute("SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE", (plan_id,))
        cur.execute("SELECT id FROM approval WHERE id = %s FOR NO KEY UPDATE", (approval_id,))
        cur.execute("SELECT state FROM run WHERE id = %s FOR UPDATE", (run_id,))

        cur.execute(
            """
                UPDATE environment
                SET active_run_id = %s, fencing_generation = fencing_generation + 1
                WHERE id = %s AND active_run_id IS NULL AND quarantined IS FALSE
                RETURNING fencing_generation
                """,
            (run_id, env_id),
        )
        row = cur.fetchone()
        assert row is not None, "environment slot CAS failed"
        new_gen = row[0]
        assert new_gen == initial_env_gen + 1

        cur.execute(
            """
                UPDATE run
                SET state = 'running',
                    started_at = %s,
                    lease_expires_at = %s,
                    heartbeat_at = %s,
                    fencing_generation = %s,
                    owner_host = 'integration-host',
                    owner_pid = 5555,
                    owner_pid_start_ticks = 100,
                    owner_boot_id = %s
                WHERE id = %s
                """,
            (clock_now, initial_lease, clock_now, new_gen, owner_boot, run_id),
        )

    r_state, r_out, r_gen = _read_run_state(runtime_connection, run_id)
    assert r_state == "running"
    assert r_out is None
    assert r_gen == new_gen
    with runtime_connection.cursor() as cur:
        cur.execute(
            """
            SELECT started_at, lease_expires_at, owner_host, owner_pid,
                   owner_pid_start_ticks, owner_boot_id
            FROM run WHERE id = %s
            """,
            (run_id,),
        )
        (s_at, l_exp, o_host, o_pid, o_ticks, o_boot) = cur.fetchone()
        assert s_at is not None
        assert l_exp == initial_lease
        assert o_host == "integration-host"
        assert o_pid == 5555
        assert o_ticks == 100
        assert str(o_boot) == owner_boot

    e_slot, e_gen, _ = _read_env_state(runtime_connection, env_id)
    assert e_slot == run_id
    assert e_gen == new_gen


def test_literal_second_generation_rewrite_refused_immediately(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """G12 rejects a second update to the fencing counter after a valid start."""
    project_id = seed.create_project(runtime_connection, "p-literal-rewrite")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_literal_second_generation")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    conn = database.connect_runtime()
    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET active_run_id = %s, fencing_generation = fencing_generation + 1
                WHERE id = %s AND active_run_id IS NULL
                RETURNING fencing_generation
                """,
                (run_id, env_id),
            )
            gen = cur.fetchone()[0]
            cur.execute(
                """
                UPDATE run
                SET state = 'running', fencing_generation = %s,
                    started_at = %s, lease_expires_at = %s, heartbeat_at = %s,
                    owner_host = 'host', owner_pid = 1, owner_pid_start_ticks = 1,
                    owner_boot_id = %s
                WHERE id = %s
                """,
                (gen, _now(), _now(), _now(), str(uuid.uuid4()), run_id),
            )
            with pytest.raises(errors.CheckViolation) as exc_info:
                cur.execute(
                    "UPDATE run SET fencing_generation = %s WHERE id = %s",
                    (gen + 99, run_id),
                )
            assert exc_info.value.sqlstate == "23514"
            assert "[G12-GENERATION-WRITE-ONCE]" in str(exc_info.value)
        conn.rollback()
    finally:
        conn.close()

    r_state, _, r_gen = _read_run_state(runtime_connection, run_id)
    assert r_state == "queued"
    assert r_gen == 0
    e_slot, e_gen, _ = _read_env_state(runtime_connection, env_id)
    assert e_slot is None
    assert e_gen == 0


def test_first_start_mismatch_refused_at_commit(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """
    A start with a mismatched fencing counter succeeds initially.
    The deferred slot guard rejects it at commit.
    """
    project_id = seed.create_project(runtime_connection, "p-start-mismatch")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_first_start_mismatch")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    conn = database.connect_runtime()
    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET active_run_id = %s, fencing_generation = fencing_generation + 1
                WHERE id = %s
                RETURNING fencing_generation
                """,
                (run_id, env_id),
            )
            env_gen = cur.fetchone()[0]

            # First start update assigning an intentional mismatched counter
            cur.execute(
                """
                UPDATE run
                SET state = 'running', fencing_generation = %s,
                    started_at = %s, lease_expires_at = %s, heartbeat_at = %s,
                    owner_host = 'host-mismatch', owner_pid = 2, owner_pid_start_ticks = 2,
                    owner_boot_id = %s
                WHERE id = %s
                """,
                (env_gen + 10, _now(), _now(), _now(), str(uuid.uuid4()), run_id),
            )
        # Statement succeeded; commit-time slot guard evaluates INV-3 and refuses
        with pytest.raises(errors.CheckViolation) as exc_info:
            conn.commit()
        assert exc_info.value.sqlstate == "23514"
        assert "[INV-3-LIVE-RUN-SLOT-GENERATION]" in str(exc_info.value)
        conn.rollback()
    finally:
        conn.close()

    # Verification of clean rollback
    r_state, _, r_gen = _read_run_state(runtime_connection, run_id)
    assert r_state == "queued"
    assert r_gen == 0
    e_slot, e_gen, _ = _read_env_state(runtime_connection, env_id)
    assert e_slot is None
    assert e_gen == 0


def test_quarantined_environment_refuses_step_insert_and_update(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Step INSERT and UPDATE are refused while environment is quarantined (G25)."""
    project_id = seed.create_project(runtime_connection, "p-quarantined_environment")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_quarantined_environment_refuses")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step0 = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    with runtime_connection.cursor() as cur:
        cur.execute(
            """
            UPDATE environment
            SET quarantined = true, fencing_generation = fencing_generation + 1
            WHERE id = %s
            RETURNING fencing_generation
            """,
            (env_id,),
        )
        quar_env_gen = cur.fetchone()[0]
    assert quar_env_gen == gen + 1

    slot, e_gen, is_quar = _read_env_state(runtime_connection, env_id)
    assert slot == run_id
    assert e_gen == quar_env_gen
    assert is_quar is True

    pre_step0 = _read_full_step_row(runtime_connection, step0)
    with runtime_connection.cursor() as cur:
        cur.execute("SELECT count(*) FROM step WHERE run_id = %s", (run_id,))
        initial_count = cur.fetchone()[0]

    with pytest.raises(errors.CheckViolation) as exc_info:
        seed.create_step(runtime_connection, run_id=run_id, seq=1, state="PENDING")
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-ENVIRONMENT-QUARANTINED]" in str(exc_info.value)

    with runtime_connection.cursor() as cur:
        cur.execute("SELECT count(*) FROM step WHERE run_id = %s", (run_id,))
        assert cur.fetchone()[0] == initial_count

    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            "UPDATE step SET state = 'RUNNING' WHERE id = %s",
            (step0,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-ENVIRONMENT-QUARANTINED]" in str(exc_info.value)

    post_step0 = _read_full_step_row(runtime_connection, step0)
    assert post_step0 == pre_step0

    r_state, r_out, r_gen = _read_run_state(runtime_connection, run_id)
    assert r_state == "running"
    assert r_out is None
    assert r_gen == gen
    post_slot, post_gen, post_quar = _read_env_state(runtime_connection, env_id)
    assert post_slot == run_id
    assert post_gen == quar_env_gen
    assert post_quar is True


def test_two_workers_race_to_start_the_same_queued_run_raw_db(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Real two-session race to start the same queued run under canonical lock order."""
    project_id = seed.create_project(runtime_connection, "p-two_workers")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_two_workers_race")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    _, initial_gen, _ = _read_env_state(runtime_connection, env_id)

    conn1 = database.connect_runtime()
    conn2 = database.connect_runtime()
    observer = database.connect_owner()

    results: dict[str, Any] = {}
    errors_map: dict[str, Exception] = {}
    w1_locked_plan = threading.Event()
    w1_can_commit = threading.Event()
    t1 = None
    t2 = None

    def worker1() -> None:
        try:
            conn1.autocommit = False
            with conn1.cursor() as cur:
                cur.execute("SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE", (plan_id,))
                cur.execute(
                    "SELECT id FROM approval WHERE id = %s FOR NO KEY UPDATE",
                    (approval_id,),
                )
                cur.execute("SELECT state FROM run WHERE id = %s FOR UPDATE", (run_id,))
                w1_locked_plan.set()

                if not w1_can_commit.wait(timeout=5.0):
                    raise TimeoutError("w1_can_commit wait expired")

                cur.execute(
                    """
                    UPDATE environment
                    SET active_run_id = %s, fencing_generation = fencing_generation + 1
                    WHERE id = %s AND active_run_id IS NULL
                    RETURNING fencing_generation
                    """,
                    (run_id, env_id),
                )
                new_gen = cur.fetchone()[0]
                cur.execute(
                    """
                    UPDATE run
                    SET state = 'running', started_at = %s, lease_expires_at = %s,
                        heartbeat_at = %s, fencing_generation = %s,
                        owner_host = 'host1', owner_pid = 101, owner_pid_start_ticks = 1,
                        owner_boot_id = %s
                    WHERE id = %s AND state = 'queued'
                    """,
                    (
                        _now(),
                        _now() + datetime.timedelta(seconds=60),
                        _now(),
                        new_gen,
                        str(uuid.uuid4()),
                        run_id,
                    ),
                )
                results["w1_rowcount"] = cur.rowcount
            conn1.commit()
            results["w1_committed"] = True
        except Exception as e:
            with contextlib.suppress(Exception):
                conn1.rollback()
            errors_map["w1"] = e

    def worker2() -> None:
        try:
            if not w1_locked_plan.wait(timeout=5.0):
                raise TimeoutError("w1_locked_plan wait expired")
            conn2.autocommit = False
            with conn2.cursor() as cur:
                cur.execute("SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE", (plan_id,))
                cur.execute(
                    "SELECT id FROM approval WHERE id = %s FOR NO KEY UPDATE",
                    (approval_id,),
                )
                cur.execute("SELECT state FROM run WHERE id = %s FOR UPDATE", (run_id,))
                row = cur.fetchone()
                run_state = row[0] if row else None

                cur.execute(
                    """
                    UPDATE run
                    SET state = 'running', started_at = %s, lease_expires_at = %s,
                        heartbeat_at = %s, fencing_generation = 999,
                        owner_host = 'host2', owner_pid = 102, owner_pid_start_ticks = 1,
                        owner_boot_id = %s
                    WHERE id = %s AND state = 'queued'
                    """,
                    (
                        _now(),
                        _now() + datetime.timedelta(seconds=60),
                        _now(),
                        str(uuid.uuid4()),
                        run_id,
                    ),
                )
                results["w2_rowcount"] = cur.rowcount
                results["w2_saw_state"] = run_state
            conn2.commit()
            results["w2_committed"] = True
        except Exception as e:
            with contextlib.suppress(Exception):
                conn2.rollback()
            errors_map["w2"] = e

    try:
        t1 = threading.Thread(target=worker1)
        t2 = threading.Thread(target=worker2)
        t1.start()
        t2.start()

        assert w1_locked_plan.wait(timeout=5.0), "worker 1 failed to acquire locks within timeout"
        pid1 = conn1.info.backend_pid
        pid2 = conn2.info.backend_pid
        blocked = _wait_for_backend_blocked(
            observer, blocked_pid=pid2, blocker_pid=pid1, timeout=5.0
        )
        assert blocked is True, "worker 2 did not block on worker 1 in PostgreSQL"

        w1_can_commit.set()
    finally:
        w1_can_commit.set()
        _unwind_and_join_threads([t1, t2])
        conn1.close()
        conn2.close()
        observer.close()

    assert "w1" not in errors_map, f"w1 failed: {errors_map.get('w1')}"
    assert results.get("w1_committed") is True
    assert results.get("w1_rowcount") == 1

    assert "w2" not in errors_map, f"w2 failed: {errors_map.get('w2')}"
    assert results.get("w2_committed") is True
    assert results.get("w2_rowcount") == 0
    assert results.get("w2_saw_state") == "running"

    final_slot, final_gen, _ = _read_env_state(runtime_connection, env_id)
    assert final_slot == run_id
    assert final_gen == initial_gen + 1
    r_state, _, r_gen = _read_run_state(runtime_connection, run_id)
    assert r_state == "running"
    assert r_gen == final_gen


def test_step_fencing_against_concurrent_generation_bump_partial_blocking(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Session A holds run/env FOR NO KEY UPDATE; Session B blocks and G12 refuses."""
    project_id = seed.create_project(runtime_connection, "p-step_fencing")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_step_fencing_against")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_id = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    conn_a = database.connect_runtime()
    conn_b = database.connect_runtime()
    observer = database.connect_owner()

    results: dict[str, Any] = {}
    errors_map: dict[str, Exception] = {}
    a_locked = threading.Event()
    a_can_commit = threading.Event()
    ta = None
    tb = None

    def session_a() -> None:
        try:
            conn_a.autocommit = False
            with conn_a.cursor() as cur:
                cur.execute(
                    "SELECT state, fencing_generation FROM run WHERE id = %s FOR NO KEY UPDATE",
                    (run_id,),
                )
                r_row = cur.fetchone()
                assert r_row is not None
                results["a_saw_run_gen"] = r_row[1]

                cur.execute(
                    """
                    SELECT active_run_id, fencing_generation
                    FROM environment WHERE id = %s FOR NO KEY UPDATE
                    """,
                    (env_id,),
                )
                e_row = cur.fetchone()
                assert e_row is not None
                results["a_saw_env_slot"] = str(e_row[0])
                results["a_saw_env_gen"] = e_row[1]

                a_locked.set()

                if not a_can_commit.wait(timeout=5.0):
                    raise TimeoutError("a_can_commit wait expired")

                cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_id,))
            conn_a.commit()
            results["a_committed"] = True
        except Exception as e:
            with contextlib.suppress(Exception):
                conn_a.rollback()
            errors_map["session_a"] = e

    def session_b() -> None:
        try:
            if not a_locked.wait(timeout=5.0):
                raise TimeoutError("a_locked wait expired")
            conn_b.autocommit = False
            with conn_b.cursor() as cur:
                cur.execute(
                    "UPDATE run SET fencing_generation = fencing_generation + 1 WHERE id = %s",
                    (run_id,),
                )
            conn_b.commit()
            results["b_committed"] = True
        except Exception as e:
            with contextlib.suppress(Exception):
                conn_b.rollback()
            errors_map["session_b"] = e

    try:
        ta = threading.Thread(target=session_a)
        tb = threading.Thread(target=session_b)
        ta.start()
        tb.start()

        assert a_locked.wait(timeout=5.0), "session A failed to acquire locks within timeout"
        pid_a = conn_a.info.backend_pid
        pid_b = conn_b.info.backend_pid
        blocked = _wait_for_backend_blocked(
            observer, blocked_pid=pid_b, blocker_pid=pid_a, timeout=5.0
        )
        assert blocked is True, "session B did not block on session A in PostgreSQL"

        a_can_commit.set()
    finally:
        a_can_commit.set()
        _unwind_and_join_threads([ta, tb])
        conn_a.close()
        conn_b.close()
        observer.close()

    assert "session_a" not in errors_map, f"session A failed: {errors_map.get('session_a')}"
    assert results.get("a_committed") is True
    assert results.get("a_saw_run_gen") == gen
    assert results.get("a_saw_env_slot") == run_id
    assert results.get("a_saw_env_gen") == gen
    st, _, _ = _read_step_state(runtime_connection, step_id)
    assert st == "RUNNING"

    assert "session_b" in errors_map
    err_b = errors_map["session_b"]
    assert isinstance(err_b, errors.CheckViolation)
    assert err_b.sqlstate == "23514"
    assert "[G12-GENERATION-WRITE-ONCE]" in str(err_b)

    _, _, final_r_gen = _read_run_state(runtime_connection, run_id)
    assert final_r_gen == gen




def test_positive_control_queued_and_live_step_insert(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Positive control: Step insertion into queued and lawful live runs is permitted."""
    project_id = seed.create_project(runtime_connection, "p-pos")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_pos")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    # 1. Step insert on queued run succeeds
    s0 = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    assert s0 is not None

    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    # 2. Step insert on live running run with unquarantined environment succeeds
    s1 = seed.create_step(runtime_connection, run_id=run_id, seq=1, state="PENDING")
    assert s1 is not None

    with runtime_connection.cursor() as cur:
        cur.execute("SELECT count(*) FROM step WHERE run_id = %s", (run_id,))
        assert cur.fetchone()[0] == 2


def test_g20_step_identity_fields_immutable(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """G20: Mutating write-once step identity fields is refused."""
    project_id = seed.create_project(runtime_connection, "p-g20-ident")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_g20")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    other_env_id = seed.create_environment(
        runtime_connection, project_id, state="ready"
    )
    other_plan_id = seed.create_plan(
        runtime_connection, environment_id=other_env_id, author_id=user_id
    )
    other_approval_id = seed.approve_plan(
        runtime_connection, plan_id=other_plan_id, approver_id=user_id
    )
    other_run_id = seed.create_run(
        runtime_connection,
        plan_id=other_plan_id,
        approval_id=other_approval_id,
        environment_id=other_env_id,
        submitter_id=user_id,
    )
    step_id = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)

    with pytest.raises(errors.InsufficientPrivilege) as exc_acl, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET seq = 99 WHERE id = %s", (step_id,))
    assert exc_acl.value.sqlstate == "42501"

    owner_conn = database.connect_owner()
    try:
        pre_step = _read_full_step_row(owner_conn, step_id)

        with pytest.raises(errors.CheckViolation) as exc_info, owner_conn.cursor() as cur:
            cur.execute(
                "UPDATE step SET run_id = %s WHERE id = %s",
                (other_run_id, step_id),
            )
        assert exc_info.value.sqlstate == "23514"
        assert "[G20-STEP-IDENTITY-IMMUTABLE]" in str(exc_info.value)
        assert _read_full_step_row(owner_conn, step_id) == pre_step

        with pytest.raises(errors.CheckViolation) as exc_info, owner_conn.cursor() as cur:
            cur.execute("UPDATE step SET seq = 99 WHERE id = %s", (step_id,))
        assert exc_info.value.sqlstate == "23514"
        assert "[G20-STEP-IDENTITY-IMMUTABLE]" in str(exc_info.value)
        assert _read_full_step_row(owner_conn, step_id) == pre_step

        with pytest.raises(errors.CheckViolation) as exc_info, owner_conn.cursor() as cur:
            cur.execute(
                "UPDATE step SET adapter_action = 'altered' WHERE id = %s",
                (step_id,),
            )
        assert exc_info.value.sqlstate == "23514"
        assert "[G20-STEP-IDENTITY-IMMUTABLE]" in str(exc_info.value)
        assert _read_full_step_row(owner_conn, step_id) == pre_step

        with pytest.raises(errors.CheckViolation) as exc_info, owner_conn.cursor() as cur:
            cur.execute(
                "UPDATE step SET args_frozen = '{\"k\": \"v\"}'::jsonb WHERE id = %s",
                (step_id,),
            )
        assert exc_info.value.sqlstate == "23514"
        assert "[G20-STEP-IDENTITY-IMMUTABLE]" in str(exc_info.value)
        assert _read_full_step_row(owner_conn, step_id) == pre_step
    finally:
        owner_conn.close()

    st, _, _ = _read_step_state(runtime_connection, step_id)
    assert st == "PENDING"


def test_ck_step_native_constraints(runtime_connection: psycopg.Connection[Any]) -> None:
    """Verify native CHECK constraints on step: ck_step_json, ck_step_state, ck_step_seq."""
    project_id = seed.create_project(runtime_connection, "p-ck-step")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_ck")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    # ck_step_seq: negative seq refused
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            """
                INSERT INTO step (id, run_id, seq, adapter_action, args_frozen, state)
                VALUES (%s, %s, -1, 'noop', '{}'::jsonb, 'PENDING')
                """,
            (str(uuid.uuid4()), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert (
        "ck_step_seq" in str(exc_info.value)
        or exc_info.value.diag.constraint_name == "ck_step_seq"
    )

    # ck_step_state: invalid state string refused
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            """
                INSERT INTO step (id, run_id, seq, adapter_action, args_frozen, state)
                VALUES (%s, %s, 0, 'noop', '{}'::jsonb, 'INVALID_STATE')
                """,
            (str(uuid.uuid4()), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert (
        "ck_step_state" in str(exc_info.value)
        or exc_info.value.diag.constraint_name == "ck_step_state"
    )

    # ck_step_json: non-object jsonb in args_frozen refused
    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute(
            """
                INSERT INTO step (id, run_id, seq, adapter_action, args_frozen, state)
                VALUES (%s, %s, 0, 'noop', '"not an object"'::jsonb, 'PENDING')
                """,
            (str(uuid.uuid4()), run_id),
        )
    assert exc_info.value.sqlstate == "23514"
    assert (
        "ck_step_json" in str(exc_info.value)
        or exc_info.value.diag.constraint_name == "ck_step_json"
    )

    # Unique constraint uq_step_run_seq: duplicate (run_id, seq) refused
    seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    with pytest.raises(errors.UniqueViolation) as exc_info_uq:
        seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")
    assert exc_info_uq.value.sqlstate == "23505"
    assert (
        "uq_step_run_seq" in str(exc_info_uq.value)
        or exc_info_uq.value.diag.constraint_name == "uq_step_run_seq"
    )


def test_step_parent_run_not_found(runtime_connection: psycopg.Connection[Any]) -> None:
    """Inserting a step with non-existent parent run is caught by G25 BEFORE INSERT trigger."""
    non_existent_run_id = str(uuid.uuid4())
    with pytest.raises(errors.CheckViolation) as exc_info:
        seed.create_step(runtime_connection, run_id=non_existent_run_id, seq=0, state="PENDING")
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-PARENT-RUN-NOT-FOUND]" in str(exc_info.value)


def test_step_update_parent_not_live_and_stale_generation_checks(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """G25: Step updates require parent run to be live (running/reconciling)."""
    project_id = seed.create_project(runtime_connection, "p-g25-stale")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_stale")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_id = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")

    with pytest.raises(errors.CheckViolation) as exc_info, runtime_connection.cursor() as cur:
        cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_id,))
    assert exc_info.value.sqlstate == "23514"
    assert "[G25-PARENT-NOT-LIVE]" in str(exc_info.value)

    gen = seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)
    pre_step = _read_full_step_row(runtime_connection, step_id)

    # Transient transaction: clear slot without counter bump, then reinstall with +1
    # to test G25-PARENT-NOT-ACTIVE on step update before rollback prevents a deferred
    # slot guard mismatch.
    trans_conn = database.connect_runtime()
    try:
        trans_conn.autocommit = False
        with trans_conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET active_run_id = NULL
                WHERE id = %s
                """,
                (env_id,),
            )
            cur.execute(
                """
                UPDATE environment
                SET active_run_id = %s, fencing_generation = fencing_generation + 1
                WHERE id = %s AND active_run_id IS NULL
                """,
                (run_id, env_id),
            )
            with pytest.raises(errors.CheckViolation) as exc_info:
                cur.execute("UPDATE step SET state = 'RUNNING' WHERE id = %s", (step_id,))
            assert exc_info.value.sqlstate == "23514"
            assert "[G25-PARENT-NOT-ACTIVE]" in str(exc_info.value)
        trans_conn.rollback()
    finally:
        trans_conn.close()

    post_step = _read_full_step_row(runtime_connection, step_id)
    assert post_step == pre_step
    e_slot, e_gen, _ = _read_env_state(runtime_connection, env_id)
    assert e_slot == run_id
    assert e_gen == gen


def test_step_append_only_delete_refused(runtime_connection: psycopg.Connection[Any]) -> None:
    """DELETE on step is refused by runtime ACL privilege (42501)."""
    project_id = seed.create_project(runtime_connection, "p-del-step")
    env_id = seed.create_environment(runtime_connection, project_id, state="ready")
    user_id = seed.create_user(runtime_connection, "u_del")
    plan_id = seed.create_plan(runtime_connection, environment_id=env_id, author_id=user_id)
    approval_id = seed.approve_plan(runtime_connection, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    step_id = seed.create_step(runtime_connection, run_id=run_id, seq=0, state="PENDING")

    with (
        pytest.raises(errors.InsufficientPrivilege) as exc_info,
        runtime_connection.cursor() as cur,
    ):
        cur.execute("DELETE FROM step WHERE id = %s", (step_id,))
    assert exc_info.value.sqlstate == "42501"

    st, _, _ = _read_step_state(runtime_connection, step_id)
    assert st == "PENDING"
