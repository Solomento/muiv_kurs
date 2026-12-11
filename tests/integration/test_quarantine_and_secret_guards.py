"""Integration tests for the quarantine and secret guards (G15, G16, G23 and the
deferred quarantine-clearance audit guard)."""

from __future__ import annotations

import uuid
from typing import Any

import psycopg
import pytest

from . import seed


def _uuid() -> str:
    return str(uuid.uuid4())


def _create_secret_ref(
    conn: psycopg.Connection[Any],
    *,
    environment_id: str,
    name: str,
    version: int = 1,
    active_version: int | None = None,
    state: str = "staged",
    sec_class: str = "runtime",
) -> str:
    ref_id = _uuid()
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO secret_ref (
                id, environment_id, name, class, version, active_version, state
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (ref_id, environment_id, name, sec_class, version, active_version, state),
        )
    return ref_id


def _execute_in_tx(conn: psycopg.Connection[Any], query: str, params: tuple[Any, ...]) -> None:
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(query, params)


def _audit_and_execute_in_tx(
    conn: psycopg.Connection[Any],
    *,
    action_code: str,
    audit_env_id: str,
    query: str,
    params: tuple[Any, ...],
) -> None:
    with conn.transaction():
        seed.audit_event(
            conn,
            action_code=action_code,
            environment_id=audit_env_id,
        )
        with conn.cursor() as cur:
            cur.execute(query, params)


def _savepoint_audit_and_execute_in_tx(
    conn: psycopg.Connection[Any],
    *,
    action_code: str,
    audit_env_id: str,
    query: str,
    params: tuple[Any, ...],
) -> None:
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SAVEPOINT sp1")
        seed.audit_event(
            conn,
            action_code=action_code,
            environment_id=audit_env_id,
        )
        with conn.cursor() as cur:
            cur.execute("RELEASE SAVEPOINT sp1")
            cur.execute(query, params)


def test_quarantine_positive_and_clearance_lifecycle(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "quarantine-lifecycle")
    env_id = seed.create_environment(conn, project_id, state="ready")
    user_id = seed.create_user(conn, "author-quarantine")
    plan_id = seed.create_plan(conn, environment_id=env_id, author_id=user_id, state="draft")
    app_id = seed.approve_plan(conn, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        conn,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=user_id,
    )

    # 1. Start run: gen 0 -> 1
    seed.start_run(conn, run_id=run_id, environment_id=env_id)

    # 2. Enter quarantine while run is occupied (lease expiry simulation): gen 1 -> 2
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 2 WHERE id = %s",
            (env_id,),
        )
        audit_id = seed.audit_event(
            conn,
            action_code="environment.quarantined",
            environment_id=env_id,
        )

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, action_code, environment_id
            FROM audit_event
            WHERE id = %s
            """,
            (audit_id,),
        )
        audit_row = cur.fetchone()
        assert audit_row is not None
        assert audit_row[0] == audit_id
        assert audit_row[1] == "environment.quarantined"
        assert str(audit_row[2]) == str(env_id)

        cur.execute(
            "SELECT quarantined, fencing_generation, active_run_id FROM environment WHERE id = %s",
            (env_id,),
        )
        row = cur.fetchone()
        assert row is not None
        assert row[0] is True
        assert row[1] == 2
        assert str(row[2]) == run_id

        cur.execute("SELECT fencing_generation, state FROM run WHERE id = %s", (run_id,))
        run_row = cur.fetchone()
        assert run_row is not None
        assert run_row[0] == 1
        assert run_row[1] == "running"

    # 3. Finish fenced interrupted run, clearing slot
    seed.finish_run(conn, run_id=run_id, environment_id=env_id, outcome="interrupted")

    # 4. Valid clearance with audit before update in top-level tx: gen 2 -> 3, state -> unknown
    with conn.transaction():
        seed.audit_event(
            conn,
            action_code="environment.quarantine_cleared",
            environment_id=env_id,
        )
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET quarantined = false, state = 'unknown', fencing_generation = 3
                WHERE id = %s
                """,
                (env_id,),
            )

    # 5. Restore unknown -> ready while unquarantined
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'ready' WHERE id = %s", (env_id,))

    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, state, fencing_generation FROM environment WHERE id = %s",
            (env_id,),
        )
        row = cur.fetchone()
        assert row is not None
        assert row[0] is False
        assert row[1] == "ready"
        assert row[2] == 3


def test_quarantine_clearance_audit_after_update(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-audit-after")
    env_id = seed.create_environment(conn, project_id, state="ready")

    # Quarantine
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    # Clearance with audit appended AFTER the update in the same top-level tx
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE environment
                SET quarantined = false, state = 'unknown', fencing_generation = 2
                WHERE id = %s
                """,
                (env_id,),
            )
        seed.audit_event(
            conn,
            action_code="environment.quarantine_cleared",
            environment_id=env_id,
        )

    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, fencing_generation FROM environment WHERE id = %s",
            (env_id,),
        )
        assert cur.fetchone() == (False, 2)


def test_quarantine_clearance_missing_audit_fails(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-missing-audit")
    env_id = seed.create_environment(conn, project_id, state="ready")

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            """
            UPDATE environment
            SET quarantined = false, state = 'unknown', fencing_generation = 2
            WHERE id = %s
            """,
            (env_id,),
        )
    assert exc_info.value.sqlstate == "23514"


def test_quarantine_clearance_old_audit_fails(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-old-audit")
    env_id = seed.create_environment(conn, project_id, state="ready")

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    # Old audit in prior transaction
    seed.audit_event(
        conn,
        action_code="environment.quarantine_cleared",
        environment_id=env_id,
    )

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            """
            UPDATE environment
            SET quarantined = false, state = 'unknown', fencing_generation = 2
            WHERE id = %s
            """,
            (env_id,),
        )
    assert exc_info.value.sqlstate == "23514"


def test_quarantine_clearance_wrong_environment_audit_fails(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-wrong-env-audit")
    env_id = seed.create_environment(conn, project_id, state="ready")
    other_env_id = seed.create_environment(conn, project_id, state="ready")

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    with pytest.raises(psycopg.Error) as exc_info:
        _audit_and_execute_in_tx(
            conn,
            action_code="environment.quarantine_cleared",
            audit_env_id=other_env_id,
            query="""
                UPDATE environment
                SET quarantined = false, state = 'unknown', fencing_generation = 2
                WHERE id = %s
                """,
            params=(env_id,),
        )
    assert exc_info.value.sqlstate == "23514"


def test_quarantine_clearance_savepoint_audit_fails(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-savepoint-audit")
    env_id = seed.create_environment(conn, project_id, state="ready")

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    with pytest.raises(psycopg.Error) as exc_info:
        _savepoint_audit_and_execute_in_tx(
            conn,
            action_code="environment.quarantine_cleared",
            audit_env_id=env_id,
            query="""
                UPDATE environment
                SET quarantined = false, state = 'unknown', fencing_generation = 2
                WHERE id = %s
                """,
            params=(env_id,),
        )
    assert exc_info.value.sqlstate == "23514"


def test_quarantine_clearance_preconditions_negatives(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "clearance-precond-neg")
    env_id = seed.create_environment(conn, project_id, state="ready")
    user_id = seed.create_user(conn, "user-clearance-neg")
    plan_id = seed.create_plan(conn, environment_id=env_id, author_id=user_id, state="draft")
    app_id = seed.approve_plan(conn, plan_id=plan_id, approver_id=user_id)
    run_id = seed.create_run(
        conn,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=user_id,
    )
    seed.start_run(conn, run_id=run_id, environment_id=env_id)

    # Enter quarantine: gen 1 -> 2
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 2 WHERE id = %s",
            (env_id,),
        )

    # Negative 1: Occupied slot cannot clear quarantine
    with pytest.raises(psycopg.Error) as exc_info:
        _audit_and_execute_in_tx(
            conn,
            action_code="environment.quarantine_cleared",
            audit_env_id=env_id,
            query="""
                UPDATE environment
                SET quarantined = false, state = 'unknown', fencing_generation = 3
                WHERE id = %s
                """,
            params=(env_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "G15-CLEARANCE-ACTIVE-RUN" in str(exc_info.value)

    # Verify environment row state unchanged after refusal
    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, fencing_generation, active_run_id FROM environment WHERE id = %s",
            (env_id,),
        )
        env_row = cur.fetchone()
        assert env_row is not None
        assert env_row[0] is True
        assert env_row[1] == 2
        assert str(env_row[2]) == run_id

    # Negative 2: Live run present without slot inside one transaction before commit;
    # failure reaches G15-CLEARANCE-LIVE-RUN and rolls back before deferred INV-3.
    def _attempt_clear_with_live_run() -> None:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE environment SET active_run_id = NULL WHERE id = %s",
                    (env_id,),
                )
            seed.audit_event(
                conn,
                action_code="environment.quarantine_cleared",
                environment_id=env_id,
            )
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE environment
                    SET quarantined = false, state = 'unknown', fencing_generation = 3
                    WHERE id = %s
                    """,
                    (env_id,),
                )

    with pytest.raises(psycopg.Error) as exc_info:
        _attempt_clear_with_live_run()
    assert exc_info.value.sqlstate == "23514"
    assert "G15-CLEARANCE-LIVE-RUN" in str(exc_info.value)

    # Ensure snapshot preserved and still quarantined with active run held
    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, fencing_generation, active_run_id FROM environment WHERE id = %s",
            (env_id,),
        )
        env_row = cur.fetchone()
        assert env_row is not None
        assert env_row[0] is True
        assert env_row[1] == 2
        assert str(env_row[2]) == run_id

    # Mark run terminal and clear slot cleanly using canonical finish
    seed.finish_run(conn, run_id=run_id, environment_id=env_id, outcome="interrupted")

    # Negative 3: Clearance cannot move to ready in same statement
    with pytest.raises(psycopg.Error) as exc_info:
        _audit_and_execute_in_tx(
            conn,
            action_code="environment.quarantine_cleared",
            audit_env_id=env_id,
            query="""
                UPDATE environment
                SET quarantined = false, state = 'ready', fencing_generation = 3
                WHERE id = %s
                """,
            params=(env_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "G15-CLEARANCE-TARGET-STATE" in str(exc_info.value)

    # Verify environment row state unchanged after refusal
    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, state, fencing_generation, active_run_id "
            "FROM environment WHERE id = %s",
            (env_id,),
        )
        env_row = cur.fetchone()
        assert env_row is not None
        assert env_row[0] is True
        assert env_row[1] == "ready"
        assert env_row[2] == 2
        assert env_row[3] is None

    # Clearing quarantine must advance the fencing counter by exactly one.
    with pytest.raises(psycopg.Error) as exc_info:
        _audit_and_execute_in_tx(
            conn,
            action_code="environment.quarantine_cleared",
            audit_env_id=env_id,
            query="""
                UPDATE environment
                SET quarantined = false, state = 'unknown'
                WHERE id = %s
                """,
            params=(env_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "G15-CLEARANCE-INCREMENT-REQUIRED" in str(exc_info.value)

    # Verify environment row state unchanged after refusal
    with conn.cursor() as cur:
        cur.execute(
            "SELECT quarantined, state, fencing_generation, active_run_id "
            "FROM environment WHERE id = %s",
            (env_id,),
        )
        env_row = cur.fetchone()
        assert env_row is not None
        assert env_row[0] is True
        assert env_row[1] == "ready"
        assert env_row[2] == 2
        assert env_row[3] is None


def test_quarantine_state_machine_rules(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    project_id = seed.create_project(conn, "quarantine-state-rules")
    env_id = seed.create_environment(conn, project_id, state="ready")

    # Ready -> unknown is always allowed
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'unknown' WHERE id = %s", (env_id,))

    # Unknown -> ready while not quarantined is allowed
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'ready' WHERE id = %s", (env_id,))

    # Enter quarantine: gen 0 -> 1
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 WHERE id = %s",
            (env_id,),
        )

    # Ready -> unknown while quarantined is allowed
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'unknown' WHERE id = %s", (env_id,))

    # Unknown -> ready while quarantined is refused
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(conn, "UPDATE environment SET state = 'ready' WHERE id = %s", (env_id,))
    assert exc_info.value.sqlstate == "23514"

    # Unchanged quarantine demands no audit
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE environment SET state = 'unknown' WHERE id = %s", (env_id,))


def test_secret_ref_guards(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    conn = runtime_connection
    owner_conn = owner_connection
    project_id = seed.create_project(conn, "secret-ref")
    env_id = seed.create_environment(conn, project_id, state="ready")

    ref_id = _create_secret_ref(
        conn,
        environment_id=env_id,
        name="db_key",
        version=2,
        active_version=None,
        state="staged",
    )

    # Harmless no-op update on staged
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE secret_ref SET state = 'staged' WHERE id = %s", (ref_id,))

    # Runtime role denied by column ACL (42501) for name and version updates
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            "UPDATE secret_ref SET name = 'other_key' WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "42501"

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            "UPDATE secret_ref SET version = 3 WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "42501"

    # Owner role possesses column privileges but is denied by G23 business guard (23514)
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            owner_conn,
            "UPDATE secret_ref SET name = 'other_key' WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "G23-SECRET-REF-IDENTITY-IMMUTABLE" in str(exc_info.value)

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            owner_conn,
            "UPDATE secret_ref SET version = 3 WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "23514"
    assert "G23-SECRET-REF-IDENTITY-IMMUTABLE" in str(exc_info.value)

    # Row remains untouched after negative attempts
    with conn.cursor() as cur:
        cur.execute(
            "SELECT name, version, state, active_version FROM secret_ref WHERE id = %s",
            (ref_id,),
        )
        row = cur.fetchone()
        assert row == ("db_key", 2, "staged", None)

    # Positive: staged -> active with active_version <= version
    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE secret_ref SET state = 'active', active_version = 2 WHERE id = %s",
            (ref_id,),
        )

    with conn.cursor() as cur:
        cur.execute("SELECT state, active_version FROM secret_ref WHERE id = %s", (ref_id,))
        assert cur.fetchone() == ("active", 2)

    # Harmless no-op update on active
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE secret_ref SET state = 'active' WHERE id = %s", (ref_id,))

    # Negative: active -> staged
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            "UPDATE secret_ref SET state = 'staged', active_version = NULL WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "23514"

    # Negative: active_version rewrite once active
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_in_tx(
            conn,
            "UPDATE secret_ref SET active_version = 1 WHERE id = %s",
            (ref_id,),
        )
    assert exc_info.value.sqlstate == "23514"

    # Row remains active with unchanged active_version
    with conn.cursor() as cur:
        cur.execute("SELECT state, active_version FROM secret_ref WHERE id = %s", (ref_id,))
        assert cur.fetchone() == ("active", 2)
