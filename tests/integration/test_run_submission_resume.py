from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest

from . import seed

pytestmark = pytest.mark.integration_db

SQLSTATE_RESTRICT_VIOLATION = "23503"
SQLSTATE_NOT_NULL_VIOLATION = "23502"
SQLSTATE_UNIQUE_VIOLATION = "23505"
SQLSTATE_CHECK_VIOLATION = "23514"
SQLSTATE_INSUFFICIENT_PRIVILEGE = "42501"


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)


def _diag_constraint(exc: BaseException) -> str | None:
    diag = getattr(exc, "diag", None)
    return getattr(diag, "constraint_name", None) if diag else None


def _diag_column(exc: BaseException) -> str | None:
    diag = getattr(exc, "diag", None)
    return getattr(diag, "column_name", None) if diag else None


def _extract_guard_tag(exc: BaseException) -> str | None:
    diag = getattr(exc, "diag", None)
    msg = getattr(diag, "message_primary", None) if diag else None
    if not msg:
        msg = str(exc)
    if msg and "[" in msg and "]" in msg:
        start = msg.index("[") + 1
        end = msg.index("]", start)
        return msg[start:end]
    return None


def _execute_raw_insert_run(
    conn: psycopg.Connection[Any],
    *,
    run_id: str,
    plan_id: str,
    approval_id: str,
    environment_id: str,
    submitter_id: str | None,
    is_resume: bool = False,
    resume_of_run_id: str | None = None,
    resume_step_subset_json: str | None = None,
    snapshot_sha256: str | None = None,
    state: str = "queued",
    fencing_generation: int = 0,
    started_at: datetime | None = None,
    outcome: str | None = None,
    finished_at: datetime | None = None,
    owner_host: str | None = None,
    owner_pid: int | None = None,
    owner_pid_start_ticks: int | None = None,
    owner_boot_id: str | None = None,
    lease_expires_at: datetime | None = None,
    heartbeat_at: datetime | None = None,
    cancellation_requested: bool = False,
) -> None:
    with conn.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO run (
                id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256,
                resume_step_subset, submitted_by_user_id, environment_id,
                state, fencing_generation, started_at, outcome, finished_at,
                owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                lease_expires_at, heartbeat_at, cancellation_requested
            ) VALUES (
                %s, %s, %s, %s, %s, %s,
                %s::jsonb, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s
            )
            """,
            (
                run_id,
                plan_id,
                approval_id,
                is_resume,
                resume_of_run_id,
                snapshot_sha256,
                resume_step_subset_json,
                submitter_id,
                environment_id,
                state,
                fencing_generation,
                started_at,
                outcome,
                finished_at,
                owner_host,
                owner_pid,
                owner_pid_start_ticks,
                owner_boot_id,
                lease_expires_at,
                heartbeat_at,
                cancellation_requested,
            ),
        )


def _execute_runtime_insert_run(
    conn: psycopg.Connection[Any],
    *,
    run_id: str,
    plan_id: str,
    approval_id: str,
    environment_id: str,
    submitter_id: str | None,
    is_resume: bool = False,
    resume_of_run_id: str | None = None,
    resume_step_subset_json: str | None = None,
    snapshot_sha256: str | None = None,
) -> None:
    with conn.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO run (
                id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256,
                resume_step_subset, submitted_by_user_id, environment_id
            ) VALUES (
                %s, %s, %s, %s, %s, %s,
                %s::jsonb, %s, %s
            )
            """,
            (
                run_id,
                plan_id,
                approval_id,
                is_resume,
                resume_of_run_id,
                snapshot_sha256,
                resume_step_subset_json,
                submitter_id,
                environment_id,
            ),
        )


def _assert_run_not_exists(conn: psycopg.Connection[Any], run_id: str) -> None:
    with conn.cursor() as cursor:
        cursor.execute("SELECT 1 FROM run WHERE id = %s", (run_id,))
        assert cursor.fetchone() is None


def _create_approved_plan_fixture(
    conn: psycopg.Connection[Any],
    *,
    label: str,
    steps: list[dict[str, Any]] | None = None,
    snapshot_steps: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    author_id = seed.create_user(conn, f"author_{label}_{uuid.uuid4().hex[:6]}")
    approver_id = seed.create_user(conn, f"approver_{label}_{uuid.uuid4().hex[:6]}")
    project_id = seed.create_project(conn, f"proj_{label}_{uuid.uuid4().hex[:6]}")
    environment_id = seed.create_environment(conn, project_id=project_id, state="ready")

    plan_id = seed.plan(
        conn,
        environment_id=environment_id,
        author_id=author_id,
        state="draft",
        steps=steps,
    )

    snap = (
        {"steps": snapshot_steps, "template_version": "v1"}
        if snapshot_steps is not None
        else {"steps": [{"seq": 10}, {"seq": 20}, {"seq": 40}], "template_version": "v1"}
    )
    approval_id = seed.approve_plan(
        conn,
        plan_id=plan_id,
        approver_id=approver_id,
        snapshot=snap,
    )

    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT snapshot_sha256 FROM approval WHERE id = %s", (approval_id,)
        )
        sha = cursor.fetchone()[0]

    return {
        "author_id": author_id,
        "approver_id": approver_id,
        "project_id": project_id,
        "environment_id": environment_id,
        "plan_id": plan_id,
        "approval_id": approval_id,
        "snapshot_sha256": sha,
    }


def _setup_lawful_resumable_initial(
    conn: psycopg.Connection[Any],
    *,
    label: str,
    snapshot_steps: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    ctx = _create_approved_plan_fixture(conn, label=label, snapshot_steps=snapshot_steps)
    initial_run_id = str(uuid.uuid4())
    _execute_runtime_insert_run(
        conn,
        run_id=initial_run_id,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
    )
    seed.start_run(conn, run_id=initial_run_id, environment_id=ctx["environment_id"])
    seed.finish_run(
        conn,
        run_id=initial_run_id,
        environment_id=ctx["environment_id"],
        outcome="interrupted",
    )
    with conn.cursor() as cursor:
        cursor.execute(
            "UPDATE plan SET resume_only = true WHERE id = %s", (ctx["plan_id"],)
        )
        cursor.execute(
            "SELECT resume_only FROM plan WHERE id = %s", (ctx["plan_id"],)
        )
        assert cursor.fetchone()[0] is True

    ctx["initial_run_id"] = initial_run_id
    return ctx


def test_positive_initial_submit_and_nullable_started_at(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _create_approved_plan_fixture(runtime_connection, label="initial_submit")
    run_id = str(uuid.uuid4())

    _execute_runtime_insert_run(
        runtime_connection,
        run_id=run_id,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
    )

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT state, fencing_generation, started_at, outcome, finished_at,
                   owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                   lease_expires_at, heartbeat_at, cancellation_requested
            FROM run WHERE id = %s
            """,
            (run_id,),
        )
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == "queued"
        assert row[1] == 0
        assert row[2] is None
        assert row[3] is None
        assert row[4] is None
        assert row[5] is None
        assert row[6] is None
        assert row[7] is None
        assert row[8] is None
        assert row[9] is None
        assert row[10] is None
        assert row[11] is False

        cursor.execute(
            """
            SELECT active_run_id FROM environment WHERE id = %s
            """,
            (ctx["environment_id"],),
        )
        env_row = cursor.fetchone()
        assert env_row is not None
        assert env_row[0] is None

        cursor.execute(
            """
            SELECT is_nullable FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'run' AND column_name = 'started_at'
            """
        )
        col = cursor.fetchone()
        assert col is not None
        assert col[0] == "YES"


def test_positive_resume_ordered_noncontiguous_subset(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _setup_lawful_resumable_initial(runtime_connection, label="pos_resume")
    resume_id = str(uuid.uuid4())

    _execute_runtime_insert_run(
        runtime_connection,
        run_id=resume_id,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=True,
        resume_of_run_id=ctx["initial_run_id"],
        resume_step_subset_json=json.dumps([10, 40]),
        snapshot_sha256=ctx["snapshot_sha256"],
    )

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT is_resume, resume_of_run_id, resume_step_subset, state,
                   fencing_generation, started_at, outcome, finished_at,
                   owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                   lease_expires_at, heartbeat_at, cancellation_requested
            FROM run WHERE id = %s
            """,
            (resume_id,),
        )
        row = cursor.fetchone()
        assert row is not None
        assert row[0] is True
        assert str(row[1]) == ctx["initial_run_id"]
        assert row[2] == [10, 40]
        assert row[3] == "queued"
        assert row[4] == 0
        assert row[5] is None
        assert row[6] is None
        assert row[7] is None
        assert row[8] is None
        assert row[9] is None
        assert row[10] is None
        assert row[11] is None
        assert row[12] is None
        assert row[13] is None
        assert row[14] is False

        cursor.execute(
            """
            SELECT active_run_id FROM environment WHERE id = %s
            """,
            (ctx["environment_id"],),
        )
        env_row = cursor.fetchone()
        assert env_row is not None
        assert env_row[0] is None


def test_numeric_large_integer_json_number_beyond_bigint(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _setup_lawful_resumable_initial(
        runtime_connection,
        label="n1_large_num",
        snapshot_steps=[{"seq": 10}, {"seq": 20}, {"seq": 40}],
    )
    resume_id = str(uuid.uuid4())
    large_num_subset = "[10, 9223372036854775808]"

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_id,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=ctx["initial_run_id"],
            resume_step_subset_json=large_num_subset,
            snapshot_sha256=ctx["snapshot_sha256"],
        )

    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    _assert_run_not_exists(runtime_connection, resume_id)


def test_numeric_integer_valued_json_numbers_compare_by_value(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx1 = _setup_lawful_resumable_initial(
        runtime_connection,
        label="n2_int_valued",
        snapshot_steps=[{"seq": 10}, {"seq": 20}, {"seq": 40}],
    )
    resume_id_1 = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=resume_id_1,
        plan_id=ctx1["plan_id"],
        approval_id=ctx1["approval_id"],
        environment_id=ctx1["environment_id"],
        submitter_id=ctx1["author_id"],
        is_resume=True,
        resume_of_run_id=ctx1["initial_run_id"],
        resume_step_subset_json="[10.0, 40]",
        snapshot_sha256=ctx1["snapshot_sha256"],
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT resume_step_subset FROM run WHERE id = %s", (resume_id_1,))
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == [10.0, 40]

    ctx2 = _setup_lawful_resumable_initial(
        runtime_connection,
        label="n2_float_snapshot",
        snapshot_steps=[{"seq": 10.0}, {"seq": 20}, {"seq": 40}],
    )
    resume_id_2 = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=resume_id_2,
        plan_id=ctx2["plan_id"],
        approval_id=ctx2["approval_id"],
        environment_id=ctx2["environment_id"],
        submitter_id=ctx2["author_id"],
        is_resume=True,
        resume_of_run_id=ctx2["initial_run_id"],
        resume_step_subset_json="[10, 40]",
        snapshot_sha256=ctx2["snapshot_sha256"],
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT resume_step_subset FROM run WHERE id = %s", (resume_id_2,))
        row2 = cursor.fetchone()
        assert row2 is not None
        assert row2[0] == [10, 40]


def test_numeric_string_seq_in_approval_does_not_authorize_numeric_element(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _setup_lawful_resumable_initial(
        runtime_connection,
        label="n3_string_in_snap",
        snapshot_steps=[{"seq": "10"}, {"seq": 20}, {"seq": 40}],
    )
    resume_id_neg = str(uuid.uuid4())

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_id_neg,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=ctx["initial_run_id"],
            resume_step_subset_json="[10, 40]",
            snapshot_sha256=ctx["snapshot_sha256"],
        )

    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    _assert_run_not_exists(runtime_connection, resume_id_neg)

    resume_id_pos = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=resume_id_pos,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=True,
        resume_of_run_id=ctx["initial_run_id"],
        resume_step_subset_json="[20, 40]",
        snapshot_sha256=ctx["snapshot_sha256"],
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT resume_step_subset FROM run WHERE id = %s", (resume_id_pos,))
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == [20, 40]


@pytest.mark.parametrize(
    ("field_name", "field_value", "expected_tag"),
    [
        ("state", "finished", "G08-INITIAL-STATE-QUEUED"),
        ("fencing_generation", 1, "G08-INITIAL-GENERATION-ZERO"),
        ("started_at", datetime.now(UTC), "G08-INITIAL-COLUMNS-DEFAULT"),
        ("outcome", "succeeded", "G08-INITIAL-COLUMNS-DEFAULT"),
        ("finished_at", datetime.now(UTC), "G08-INITIAL-COLUMNS-DEFAULT"),
        ("owner_host", "worker-1", "G08-INITIAL-COLUMNS-DEFAULT"),
        ("owner_pid", 1234, "G08-INITIAL-COLUMNS-DEFAULT"),
        ("owner_pid_start_ticks", 5678, "G08-INITIAL-COLUMNS-DEFAULT"),
        ("owner_boot_id", str(uuid.uuid4()), "G08-INITIAL-COLUMNS-DEFAULT"),
        ("lease_expires_at", datetime.now(UTC), "G08-INITIAL-COLUMNS-DEFAULT"),
        ("heartbeat_at", datetime.now(UTC), "G08-INITIAL-COLUMNS-DEFAULT"),
        ("cancellation_requested", True, "G08-INITIAL-COLUMNS-DEFAULT"),
    ],
)
def test_owner_lane_malformed_lifecycle_insert_fails_g08(
    owner_connection: psycopg.Connection[Any],
    field_name: str,
    field_value: Any,
    expected_tag: str,
) -> None:
    ctx = _create_approved_plan_fixture(owner_connection, label=f"lifecycle_{field_name}")
    run_id = str(uuid.uuid4())
    kwargs: dict[str, Any] = {
        "state": "queued",
        "fencing_generation": 0,
        "started_at": None,
        "outcome": None,
        "finished_at": None,
        "owner_host": None,
        "owner_pid": None,
        "owner_pid_start_ticks": None,
        "owner_boot_id": None,
        "lease_expires_at": None,
        "heartbeat_at": None,
        "cancellation_requested": False,
    }
    kwargs[field_name] = field_value

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_raw_insert_run(
            owner_connection,
            run_id=run_id,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=False,
            resume_of_run_id=None,
            resume_step_subset_json=None,
            snapshot_sha256=ctx["snapshot_sha256"],
            **kwargs,
        )

    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_info.value) == expected_tag
    _assert_run_not_exists(owner_connection, run_id)


def test_owner_lane_explicit_legal_defaults_positive(
    owner_connection: psycopg.Connection[Any],
) -> None:
    ctx = _create_approved_plan_fixture(owner_connection, label="owner_pos")
    run_id = str(uuid.uuid4())

    _execute_raw_insert_run(
        owner_connection,
        run_id=run_id,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
        state="queued",
        fencing_generation=0,
        started_at=None,
        outcome=None,
        finished_at=None,
        owner_host=None,
        owner_pid=None,
        owner_pid_start_ticks=None,
        owner_boot_id=None,
        lease_expires_at=None,
        heartbeat_at=None,
        cancellation_requested=False,
    )

    with owner_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT state, fencing_generation, started_at, outcome, finished_at,
                   owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                   lease_expires_at, heartbeat_at, cancellation_requested
            FROM run WHERE id = %s
            """,
            (run_id,),
        )
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == "queued"
        assert row[1] == 0
        assert row[2] is None
        assert row[3] is None
        assert row[4] is None
        assert row[5] is None
        assert row[6] is None
        assert row[7] is None
        assert row[8] is None
        assert row[9] is None
        assert row[10] is None
        assert row[11] is False


def test_submitter_provenance_null_and_unknown(
    owner_connection: psycopg.Connection[Any],
    record_property: Any,
) -> None:
    ctx = _create_approved_plan_fixture(owner_connection, label="prov")
    run_id_null = str(uuid.uuid4())

    with pytest.raises(psycopg.Error) as exc_null:
        _execute_raw_insert_run(
            owner_connection,
            run_id=run_id_null,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=None,
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    col_null = _diag_column(exc_null.value)
    record_property("null_column", col_null)
    assert _sqlstate(exc_null.value) == SQLSTATE_NOT_NULL_VIOLATION
    if col_null is not None:
        assert col_null == "submitted_by_user_id"
    _assert_run_not_exists(owner_connection, run_id_null)

    run_id_fk = str(uuid.uuid4())
    unknown_user_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_fk:
        _execute_raw_insert_run(
            owner_connection,
            run_id=run_id_fk,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=unknown_user_id,
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    constraint_fk = _diag_constraint(exc_fk.value)
    record_property("fk_constraint", constraint_fk)
    assert _sqlstate(exc_fk.value) == SQLSTATE_RESTRICT_VIOLATION
    if constraint_fk is not None:
        assert constraint_fk == "fk_run_app_user"
    _assert_run_not_exists(owner_connection, run_id_fk)


def test_one_initial_run_per_plan_and_approval(
    runtime_connection: psycopg.Connection[Any],
    record_property: Any,
) -> None:
    ctx = _create_approved_plan_fixture(runtime_connection, label="dup")
    run_id_1 = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=run_id_1,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
    )

    run_id_2 = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=run_id_2,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=False,
            resume_of_run_id=None,
            resume_step_subset_json=None,
            snapshot_sha256=ctx["snapshot_sha256"],
        )

    state = _sqlstate(exc_info.value)
    constraint = _diag_constraint(exc_info.value)
    record_property("observed_sqlstate", state)
    record_property("observed_constraint", constraint)

    assert state == SQLSTATE_UNIQUE_VIOLATION
    assert constraint in ("ux_run_initial_per_approval", "ux_run_initial_per_plan")
    _assert_run_not_exists(runtime_connection, run_id_2)

    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state, plan_id, approval_id FROM run WHERE id = %s", (run_id_1,))
        initial_row = cursor.fetchone()
        assert initial_row is not None
        assert initial_row[0] == "queued"
        assert str(initial_row[1]) == ctx["plan_id"]
        assert str(initial_row[2]) == ctx["approval_id"]


@pytest.mark.parametrize(
    ("env_kind", "env_state", "quarantined", "removed"),
    [
        ("quarantined", "ready", True, False),
        ("unknown_state", "unknown", False, False),
        ("removed", "ready", False, True),
    ],
)
def test_submission_environment_preconditions(
    runtime_connection: psycopg.Connection[Any],
    env_kind: str,
    env_state: str,
    quarantined: bool,
    removed: bool,
) -> None:
    author_id = seed.create_user(runtime_connection, f"author_s06_{env_kind}")
    approver_id = seed.create_user(runtime_connection, f"approver_s06_{env_kind}")
    project_id = seed.create_project(runtime_connection, f"proj_s06_{env_kind}")
    environment_id = seed.create_environment(
        runtime_connection, project_id=project_id, state=env_state
    )

    if quarantined:
        with runtime_connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE environment
                SET quarantined = true, fencing_generation = fencing_generation + 1
                WHERE id = %s
                """,
                (environment_id,),
            )
    if removed:
        with runtime_connection.cursor() as cursor:
            cursor.execute(
                "UPDATE environment SET removed_at = %s WHERE id = %s",
                (datetime.now(UTC), environment_id),
            )

    plan_id = seed.plan(
        runtime_connection,
        environment_id=environment_id,
        author_id=author_id,
        state="draft",
    )
    approval_id = seed.approve_plan(
        runtime_connection,
        plan_id=plan_id,
        approver_id=approver_id,
        snapshot={"steps": [{"seq": 10}], "template_version": "v1"},
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT snapshot_sha256 FROM approval WHERE id = %s",
            (approval_id,),
        )
        sha = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT quarantined, state, removed_at IS NOT NULL, fencing_generation
            FROM environment WHERE id = %s
            """,
            (environment_id,),
        )
        env_before = cursor.fetchone()

    run_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=run_id,
            plan_id=plan_id,
            approval_id=approval_id,
            environment_id=environment_id,
            submitter_id=author_id,
            is_resume=False,
            resume_of_run_id=None,
            resume_step_subset_json=None,
            snapshot_sha256=sha,
        )

    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_info.value) == "G08-ENVIRONMENT-NOT-READY"
    _assert_run_not_exists(runtime_connection, run_id)

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT quarantined, state, removed_at IS NOT NULL, fencing_generation
            FROM environment WHERE id = %s
            """,
            (environment_id,),
        )
        env_after = cursor.fetchone()
        assert env_before == env_after


def test_resume_plan_not_resumable_and_chain_eligibility(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _create_approved_plan_fixture(runtime_connection, label="not_resumable")
    run_id_initial = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=run_id_initial,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
    )

    resume_candidate_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_plan_not_resumable:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_candidate_id,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=run_id_initial,
            resume_step_subset_json=json.dumps([10, 40]),
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_plan_not_resumable.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_plan_not_resumable.value) == "G08-RESUME-PLAN-NOT-RESUMABLE"
    _assert_run_not_exists(runtime_connection, resume_candidate_id)

    lawful_ctx = _setup_lawful_resumable_initial(runtime_connection, label="lawful")

    resume_nonexistent_parent_id = str(uuid.uuid4())
    missing_parent_uuid = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_nonexistent_parent:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_nonexistent_parent_id,
            plan_id=lawful_ctx["plan_id"],
            approval_id=lawful_ctx["approval_id"],
            environment_id=lawful_ctx["environment_id"],
            submitter_id=lawful_ctx["author_id"],
            is_resume=True,
            resume_of_run_id=missing_parent_uuid,
            resume_step_subset_json=json.dumps([10, 40]),
            snapshot_sha256=lawful_ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_nonexistent_parent.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_nonexistent_parent.value) == "G09-PARENT-NOT-FOUND"
    _assert_run_not_exists(runtime_connection, resume_nonexistent_parent_id)

    other_plan_ctx = _setup_lawful_resumable_initial(
        runtime_connection, label="other_approval"
    )
    resume_other_app_parent_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_other_app:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_other_app_parent_id,
            plan_id=lawful_ctx["plan_id"],
            approval_id=lawful_ctx["approval_id"],
            environment_id=lawful_ctx["environment_id"],
            submitter_id=lawful_ctx["author_id"],
            is_resume=True,
            resume_of_run_id=other_plan_ctx["initial_run_id"],
            resume_step_subset_json=json.dumps([10, 40]),
            snapshot_sha256=lawful_ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_other_app.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_other_app.value) == "G09-PARENT-APPROVAL-MISMATCH"
    _assert_run_not_exists(runtime_connection, resume_other_app_parent_id)

    resume_first = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=resume_first,
        plan_id=lawful_ctx["plan_id"],
        approval_id=lawful_ctx["approval_id"],
        environment_id=lawful_ctx["environment_id"],
        submitter_id=lawful_ctx["author_id"],
        is_resume=True,
        resume_of_run_id=lawful_ctx["initial_run_id"],
        resume_step_subset_json=json.dumps([10, 20]),
        snapshot_sha256=lawful_ctx["snapshot_sha256"],
    )

    resume_chain_to_resume_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_chain_resume:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_chain_to_resume_id,
            plan_id=lawful_ctx["plan_id"],
            approval_id=lawful_ctx["approval_id"],
            environment_id=lawful_ctx["environment_id"],
            submitter_id=lawful_ctx["author_id"],
            is_resume=True,
            resume_of_run_id=resume_first,
            resume_step_subset_json=json.dumps([40]),
            snapshot_sha256=lawful_ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_chain_resume.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_chain_resume.value) == "G09-PARENT-NOT-INITIAL"
    _assert_run_not_exists(runtime_connection, resume_chain_to_resume_id)

    foreign_env_ctx = _create_approved_plan_fixture(
        runtime_connection, label="foreign_env"
    )
    resume_foreign_env_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_foreign_env:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_foreign_env_id,
            plan_id=lawful_ctx["plan_id"],
            approval_id=lawful_ctx["approval_id"],
            environment_id=foreign_env_ctx["environment_id"],
            submitter_id=lawful_ctx["author_id"],
            is_resume=True,
            resume_of_run_id=lawful_ctx["initial_run_id"],
            resume_step_subset_json=json.dumps([10, 40]),
            snapshot_sha256=lawful_ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_foreign_env.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_foreign_env.value) == "G08-ENVIRONMENT-MISMATCH"
    _assert_run_not_exists(runtime_connection, resume_foreign_env_id)


@pytest.mark.parametrize(
    ("bad_subset_repr", "expected_tag"),
    [
        ("null", "G09-SUBSET-NOT-ARRAY"),
        ("{\"a\": 1}", "G09-SUBSET-NOT-ARRAY"),
        ('"10,40"', "G09-SUBSET-NOT-ARRAY"),
        ("true", "G09-SUBSET-NOT-ARRAY"),
        ("42", "G09-SUBSET-NOT-ARRAY"),
        ("[]", "G09-SUBSET-EMPTY"),
        ("[10, 10]", "G09-SUBSET-NOT-STRICTLY-INCREASING"),
        ("[40, 20]", "G09-SUBSET-NOT-STRICTLY-INCREASING"),
        ("[1.5, 40]", "G09-SUBSET-NON-INTEGER"),
        ("[true, 40]", "G09-SUBSET-NON-INTEGER"),
        ('["10", 40]', "G09-SUBSET-NON-INTEGER"),
        ('[{"seq": 10}, 40]', "G09-SUBSET-NON-INTEGER"),
        ("[null, 40]", "G09-SUBSET-NON-INTEGER"),
        ("[50]", "G09-SUBSET-SEQ-NOT-IN-SNAPSHOT"),
    ],
)
def test_malformed_resume_subsets_rejected(
    runtime_connection: psycopg.Connection[Any],
    bad_subset_repr: str,
    expected_tag: str,
) -> None:
    ctx = _setup_lawful_resumable_initial(runtime_connection, label="subsets")
    run_id = str(uuid.uuid4())

    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=run_id,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=ctx["initial_run_id"],
            resume_step_subset_json=bad_subset_repr,
            snapshot_sha256=ctx["snapshot_sha256"],
        )

    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    assert _extract_guard_tag(exc_info.value) == expected_tag
    _assert_run_not_exists(runtime_connection, run_id)


def test_missing_resume_link_fields_raises_check_violation(
    runtime_connection: psycopg.Connection[Any],
    record_property: Any,
) -> None:
    ctx = _setup_lawful_resumable_initial(runtime_connection, label="missing_link")
    run_id_no_parent = str(uuid.uuid4())

    with pytest.raises(psycopg.Error) as exc_no_parent:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=run_id_no_parent,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=None,
            resume_step_subset_json=json.dumps([10, 40]),
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    state_no_parent = _sqlstate(exc_no_parent.value)
    constraint_no_parent = _diag_constraint(exc_no_parent.value)
    tag_no_parent = _extract_guard_tag(exc_no_parent.value)
    record_property("no_parent_sqlstate", state_no_parent)
    record_property("no_parent_constraint", constraint_no_parent)
    record_property("no_parent_tag", tag_no_parent)
    assert state_no_parent == SQLSTATE_CHECK_VIOLATION
    assert tag_no_parent == "G08-RESUME-LINK-MANDATORY"
    _assert_run_not_exists(runtime_connection, run_id_no_parent)

    run_id_no_subset = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_no_subset:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=run_id_no_subset,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=ctx["initial_run_id"],
            resume_step_subset_json=None,
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    state_no_subset = _sqlstate(exc_no_subset.value)
    constraint_no_subset = _diag_constraint(exc_no_subset.value)
    tag_no_subset = _extract_guard_tag(exc_no_subset.value)
    record_property("no_subset_sqlstate", state_no_subset)
    record_property("no_subset_constraint", constraint_no_subset)
    record_property("no_subset_tag", tag_no_subset)
    assert state_no_subset == SQLSTATE_CHECK_VIOLATION
    assert tag_no_subset == "G08-RESUME-LINK-MANDATORY"
    _assert_run_not_exists(runtime_connection, run_id_no_subset)


def test_plan_steps_seq_not_in_approval_is_unauthorized(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    ctx = _create_approved_plan_fixture(
        runtime_connection,
        label="plan_steps_only",
        steps=[{"seq": 10}, {"seq": 20}, {"seq": 40}, {"seq": 99}],
        snapshot_steps=[{"seq": 10}, {"seq": 20}, {"seq": 40}],
    )
    initial_run_id = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=initial_run_id,
        plan_id=ctx["plan_id"],
        approval_id=ctx["approval_id"],
        environment_id=ctx["environment_id"],
        submitter_id=ctx["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx["snapshot_sha256"],
    )
    seed.start_run(
        runtime_connection,
        run_id=initial_run_id,
        environment_id=ctx["environment_id"],
    )
    seed.finish_run(
        runtime_connection,
        run_id=initial_run_id,
        environment_id=ctx["environment_id"],
        outcome="interrupted",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE plan SET resume_only = true WHERE id = %s", (ctx["plan_id"],)
        )

    resume_id = str(uuid.uuid4())
    with pytest.raises(psycopg.Error) as exc_info:
        _execute_runtime_insert_run(
            runtime_connection,
            run_id=resume_id,
            plan_id=ctx["plan_id"],
            approval_id=ctx["approval_id"],
            environment_id=ctx["environment_id"],
            submitter_id=ctx["author_id"],
            is_resume=True,
            resume_of_run_id=initial_run_id,
            resume_step_subset_json=json.dumps([10, 99]),
            snapshot_sha256=ctx["snapshot_sha256"],
        )
    assert _sqlstate(exc_info.value) == SQLSTATE_CHECK_VIOLATION
    _assert_run_not_exists(runtime_connection, resume_id)


def test_resume_fields_immutability_runtime_acl_and_owner_lane(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    ctx_init = _create_approved_plan_fixture(runtime_connection, label="init_target")
    target_init_id = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=target_init_id,
        plan_id=ctx_init["plan_id"],
        approval_id=ctx_init["approval_id"],
        environment_id=ctx_init["environment_id"],
        submitter_id=ctx_init["author_id"],
        is_resume=False,
        resume_of_run_id=None,
        resume_step_subset_json=None,
        snapshot_sha256=ctx_init["snapshot_sha256"],
    )

    ctx_res = _setup_lawful_resumable_initial(runtime_connection, label="res_target")
    target_res_id = str(uuid.uuid4())
    _execute_runtime_insert_run(
        runtime_connection,
        run_id=target_res_id,
        plan_id=ctx_res["plan_id"],
        approval_id=ctx_res["approval_id"],
        environment_id=ctx_res["environment_id"],
        submitter_id=ctx_res["author_id"],
        is_resume=True,
        resume_of_run_id=ctx_res["initial_run_id"],
        resume_step_subset_json=json.dumps([10, 40]),
        snapshot_sha256=ctx_res["snapshot_sha256"],
    )

    def read_trio(conn: psycopg.Connection[Any], run_id: str) -> tuple[Any, ...]:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT is_resume, resume_of_run_id, resume_step_subset FROM run WHERE id = %s",
                (run_id,),
            )
            return cur.fetchone()

    with runtime_connection.cursor() as cursor:
        for col in ("is_resume", "resume_of_run_id", "resume_step_subset"):
            cursor.execute(
                "SELECT has_column_privilege('authsvc_runtime', 'run', %s, 'UPDATE')",
                (col,),
            )
            assert cursor.fetchone()[0] is False

    init_base = read_trio(owner_connection, target_init_id)
    assert init_base == (False, None, None)
    res_base = read_trio(owner_connection, target_res_id)
    assert res_base[0] is True
    assert str(res_base[1]) == str(ctx_res["initial_run_id"])
    assert res_base[2] == [10, 40]

    rt_cases = [
        (
            target_init_id,
            "UPDATE run SET resume_step_subset = '[20, 40]'::jsonb WHERE id = %s",
            (target_init_id,),
        ),
        (
            target_init_id,
            "UPDATE run SET resume_of_run_id = %s WHERE id = %s",
            (str(uuid.uuid4()), target_init_id),
        ),
        (
            target_init_id,
            "UPDATE run SET is_resume = NOT is_resume WHERE id = %s",
            (target_init_id,),
        ),
        (
            target_init_id,
            """
            UPDATE run
            SET is_resume = true,
                resume_of_run_id = %s,
                resume_step_subset = '[10, 40]'::jsonb
            WHERE id = %s
            """,
            (str(uuid.uuid4()), target_init_id),
        ),
        (
            target_res_id,
            "UPDATE run SET resume_step_subset = '[20, 40]'::jsonb WHERE id = %s",
            (target_res_id,),
        ),
        (
            target_res_id,
            "UPDATE run SET resume_of_run_id = %s WHERE id = %s",
            (str(uuid.uuid4()), target_res_id),
        ),
        (
            target_res_id,
            "UPDATE run SET is_resume = NOT is_resume WHERE id = %s",
            (target_res_id,),
        ),
        (
            target_res_id,
            """
            UPDATE run
            SET is_resume = false,
                resume_of_run_id = NULL,
                resume_step_subset = NULL
            WHERE id = %s
            """,
            (target_res_id,),
        ),
    ]

    for tid, sql, params in rt_cases:
        before_trio = read_trio(owner_connection, tid)
        with pytest.raises(psycopg.Error) as exc_rt, runtime_connection.cursor() as cur:
            cur.execute(sql, params)
        assert _sqlstate(exc_rt.value) == SQLSTATE_INSUFFICIENT_PRIVILEGE
        after_trio = read_trio(owner_connection, tid)
        assert before_trio == after_trio

    owner_cases = [
        (
            target_init_id,
            "UPDATE run SET is_resume = true WHERE id = %s",
            (target_init_id,),
        ),
        (
            target_init_id,
            "UPDATE run SET resume_of_run_id = %s WHERE id = %s",
            (str(uuid.uuid4()), target_init_id),
        ),
        (
            target_init_id,
            "UPDATE run SET resume_step_subset = '[10, 40]'::jsonb WHERE id = %s",
            (target_init_id,),
        ),
        (
            target_init_id,
            """
            UPDATE run
            SET is_resume = true,
                resume_of_run_id = %s,
                resume_step_subset = '[10, 40]'::jsonb
            WHERE id = %s
            """,
            (str(uuid.uuid4()), target_init_id),
        ),
        (
            target_res_id,
            "UPDATE run SET is_resume = false WHERE id = %s",
            (target_res_id,),
        ),
        (
            target_res_id,
            "UPDATE run SET resume_of_run_id = %s WHERE id = %s",
            (str(uuid.uuid4()), target_res_id),
        ),
        (
            target_res_id,
            "UPDATE run SET resume_step_subset = '[20, 40]'::jsonb WHERE id = %s",
            (target_res_id,),
        ),
        (
            target_res_id,
            """
            UPDATE run
            SET is_resume = false,
                resume_of_run_id = NULL,
                resume_step_subset = NULL
            WHERE id = %s
            """,
            (target_res_id,),
        ),
    ]

    for tid, sql, params in owner_cases:
        before_trio = read_trio(owner_connection, tid)
        with pytest.raises(psycopg.Error) as exc_own, owner_connection.cursor() as cur:
            cur.execute(sql, params)
        assert _sqlstate(exc_own.value) == SQLSTATE_CHECK_VIOLATION
        assert _extract_guard_tag(exc_own.value) == "G09-RESUME-FIELDS-IMMUTABLE"
        after_trio = read_trio(owner_connection, tid)
        assert before_trio == after_trio

    with owner_connection.cursor() as cursor:
        for tid in (target_init_id, target_res_id):
            before_noop = read_trio(owner_connection, tid)
            cursor.execute(
                """
                UPDATE run
                SET is_resume = is_resume,
                    resume_of_run_id = resume_of_run_id,
                    resume_step_subset = resume_step_subset
                WHERE id = %s
                """,
                (tid,),
            )
            after_noop = read_trio(owner_connection, tid)
            assert before_noop == after_noop

            cursor.execute(
                "SELECT cancellation_requested, state FROM run WHERE id = %s",
                (tid,),
            )
            cr_before, state_before = cursor.fetchone()
            assert cr_before is False
            assert state_before == "queued"

            cursor.execute(
                "UPDATE run SET cancellation_requested = true WHERE id = %s",
                (tid,),
            )
            after_mutation = read_trio(owner_connection, tid)
            assert before_noop == after_mutation

            cursor.execute(
                "SELECT cancellation_requested, state FROM run WHERE id = %s",
                (tid,),
            )
            cr_after, state_after = cursor.fetchone()
            assert cr_after is True
            assert state_after == "queued"
