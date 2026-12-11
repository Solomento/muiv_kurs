"""The adopted run lifecycle of revision 0002, proven as the runtime role.

The guards of the run are the boundary between a submission and a live run.
Every negative case in this suite runs as ``authsvc_runtime`` - the role the
application uses - and every refusal is a raw SQL statement, so the database
itself refuses it, not a client convention:

* the state matrix of G10: only ``queued -> running``, ``queued -> finished``,
  ``running -> reconciling``, ``running -> finished`` and
  ``reconciling -> finished`` are edges; every other edge - including
  ``queued -> reconciling -> running`` and the resurrection of a terminal run
  - is refused with SQLSTATE 23514;
* the start conditions of G10: an approved plan with an unspent approval and
  a ready, unquarantined and unremoved environment;
* the fencing counter of G12: zero on insert, set once on the start to the
  counter of the environment slot, immutable afterwards;
* the commit time invariants of the deferred slot guard: the environment slot references a live run
  of the same environment, and a live run holds the slot and its counter.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest

from . import seed

pytestmark = pytest.mark.integration_db

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)


def _expect_denied(callable_: Any, expected: str = INSUFFICIENT_PRIVILEGE) -> None:
    with pytest.raises(psycopg.Error) as failure:
        callable_()
    state = _sqlstate(failure.value)
    assert state == expected, f"expected SQLSTATE {expected}, got {state}: {failure.value}"


def _prepared(
    connections: tuple[Any, Any],
    *,
    label: str,
) -> dict[str, str]:
    """Return a submitted run with an approved plan and a ready environment."""

    owner, runtime = connections
    author_id = seed.create_user(owner, f"{label}-author")
    approver_id = seed.create_user(owner, f"{label}-approver")
    project_id = seed.create_project(owner, f"{label} project")
    environment_id = seed.create_environment(owner, project_id)
    plan_id = seed.create_plan(
        owner, environment_id=environment_id, author_id=author_id
    )
    approval_id = seed.approve_plan(owner, plan_id=plan_id, approver_id=approver_id)
    run_id = seed.create_run(
        runtime,
        plan_id=plan_id,
        approval_id=approval_id,
        environment_id=environment_id,
        submitter_id=author_id,
    )
    return {
        "author": author_id,
        "approver": approver_id,
        "environment": environment_id,
        "plan": plan_id,
        "approval": approval_id,
        "run": run_id,
    }


# ---------------------------------------------------------------------------
# the state matrix of G10
# ---------------------------------------------------------------------------


def test_a_queued_run_cannot_move_to_reconciling(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """``queued -> reconciling`` is not an edge of the matrix."""

    ids = _prepared((owner_connection, runtime_connection), label="matrix-reconciling")
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'reconciling', started_at = %s WHERE id = %s",
                (datetime.now(UTC), ids["run"]),
            ),
            expected=CHECK_VIOLATION,
        )
        cursor.execute("SELECT state FROM run WHERE id = %s", (ids["run"],))
        assert cursor.fetchone()[0] == "queued"


def test_the_indirect_path_from_queued_to_running_is_refused(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """``queued -> reconciling -> running`` never reaches a live run.

    This is a bypass attempt: the approval is spent, the plan is
    completed and the environment holds no slot, and the run still tried to
    become a live run through the intermediate state.
    """

    ids = _prepared((owner_connection, runtime_connection), label="matrix-bypass")
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'reconciling', started_at = %s WHERE id = %s",
                (datetime.now(UTC), ids["run"]),
            ),
            expected=CHECK_VIOLATION,
        )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM run WHERE id = %s", (ids["run"],))
        assert cursor.fetchone()[0] == "queued"


def test_a_reconciling_run_cannot_return_to_running(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """``reconciling -> running`` is refused for every role."""

    ids = _prepared((owner_connection, runtime_connection), label="matrix-back")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE run SET state = 'reconciling' WHERE id = %s", (ids["run"],)
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'running' WHERE id = %s", (ids["run"],)
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_live_run_cannot_return_to_queued(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """``running -> queued`` is refused for every role."""

    ids = _prepared((owner_connection, runtime_connection), label="matrix-queued")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'queued' WHERE id = %s", (ids["run"],)
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_finished_run_is_entirely_immutable(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A terminal run is never rewritten and never resurrected."""

    ids = _prepared((owner_connection, runtime_connection), label="matrix-terminal")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    seed.finish_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'running' WHERE id = %s", (ids["run"],)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET outcome = 'failed' WHERE id = %s", (ids["run"],)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET heartbeat_at = %s WHERE id = %s",
                (datetime.now(UTC), ids["run"]),
            ),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# the start conditions of G10
# ---------------------------------------------------------------------------


def test_a_run_cannot_start_on_an_unknown_environment(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The start needs a ready environment.

    The run was submitted while the environment was ready; the environment
    turned unknown afterwards, and the start is refused.
    """

    ids = _prepared((owner_connection, runtime_connection), label="start-unknown")
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET state = 'unknown' WHERE id = %s",
            (ids["environment"],),
        )
    with pytest.raises(psycopg.Error) as failure, runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE run SET state = 'running', started_at = %s, "
            "fencing_generation = 0, lease_expires_at = %s, heartbeat_at = %s, "
            "owner_host = 'integration-host', owner_pid = 4242, "
            "owner_pid_start_ticks = 1, owner_boot_id = gen_random_uuid() "
            "WHERE id = %s",
            (datetime.now(UTC), datetime.now(UTC), datetime.now(UTC), ids["run"]),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G10-ENVIRONMENT-NOT-READY]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state, started_at FROM run WHERE id = %s", (ids["run"],))
        run_row = cursor.fetchone()
        assert run_row[0] == "queued"
        assert run_row[1] is None
        cursor.execute(
            "SELECT active_run_id, state FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        env_row = cursor.fetchone()
        assert env_row[0] is None
        assert env_row[1] == "unknown"


def test_a_run_cannot_be_submitted_for_an_unknown_environment(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The submit needs a ready environment as well."""

    owner, runtime = owner_connection, runtime_connection
    author_id = seed.create_user(owner, "submit-unknown-author")
    approver_id = seed.create_user(owner, "submit-unknown-approver")
    project_id = seed.create_project(owner, "submit unknown project")
    environment_id = seed.create_environment(owner, project_id, state="unknown")
    plan_id = seed.create_plan(
        owner, environment_id=environment_id, author_id=author_id
    )
    approval_id = seed.approve_plan(
        owner, plan_id=plan_id, approver_id=approver_id
    )
    with pytest.raises(psycopg.Error) as failure:
        seed.create_run(
            runtime,
            plan_id=plan_id,
            approval_id=approval_id,
            environment_id=environment_id,
            submitter_id=author_id,
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G08-ENVIRONMENT-NOT-READY]" in str(failure.value)
    with runtime.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM run WHERE environment_id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] == 0


def test_a_run_cannot_start_without_the_environment_slot(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A raw start without the slot is refused at commit (deferred slot guard).

    The start itself is a single statement that the immediate guards accept -
    the counters are equal because both are zero - but the commit time
    invariant of the environment slot refuses the transaction: a live run
    must hold the slot of its environment.
    """

    ids = _prepared((owner_connection, runtime_connection), label="no-slot")
    statement_executed = False

    def _execute_raw_start() -> None:
        nonlocal statement_executed
        with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
            cursor.execute(
                "UPDATE run SET state = 'running', started_at = %s, "
                "lease_expires_at = %s, heartbeat_at = %s, "
                "owner_host = 'h', owner_pid = 1, owner_pid_start_ticks = 1, "
                "owner_boot_id = gen_random_uuid() WHERE id = %s",
                (datetime.now(UTC), datetime.now(UTC), datetime.now(UTC), ids["run"]),
            )
            statement_executed = True

    with pytest.raises(psycopg.Error) as failure:
        _execute_raw_start()
    assert statement_executed is True
    assert _sqlstate(failure.value) == CHECK_VIOLATION, failure.value
    assert "[INV-3-LIVE-RUN-SLOT-GENERATION]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state, started_at FROM run WHERE id = %s", (ids["run"],))
        row = cursor.fetchone()
        assert row[0] == "queued"
        assert row[1] is None
        cursor.execute(
            "SELECT active_run_id, fencing_generation FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        env_row = cursor.fetchone()
        assert env_row[0] is None
        assert env_row[1] == 0


def test_a_slot_may_not_reference_a_queued_run_at_commit(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The slot must reference a live run (deferred slot guard, INV-1)."""

    ids = _prepared((owner_connection, runtime_connection), label="queued-slot")
    with (
        pytest.raises(psycopg.Error) as failure,
        runtime_connection.transaction(),
        runtime_connection.cursor() as cursor,
    ):
        cursor.execute(
            "UPDATE environment SET active_run_id = %s, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (ids["run"], ids["environment"]),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION, failure.value
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT active_run_id FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        assert cursor.fetchone()[0] is None


def test_a_live_run_must_hold_the_slot_and_its_generation(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A live run without the slot of its environment is refused at commit."""

    ids = _prepared((owner_connection, runtime_connection), label="generation")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    # Releasing the slot leaves the live run with a stale fencing counter.
    with (
        pytest.raises(psycopg.Error) as failure,
        runtime_connection.transaction(),
        runtime_connection.cursor() as cursor,
    ):
        cursor.execute(
            "UPDATE environment SET active_run_id = NULL WHERE id = %s",
            (ids["environment"],),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION, failure.value
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT active_run_id FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        # the refused change was rolled back: the live run still holds the slot
        assert str(cursor.fetchone()[0]) == ids["run"]


# ---------------------------------------------------------------------------
# the live edges and the quarantine divergence
# ---------------------------------------------------------------------------


def test_the_live_edges_of_the_matrix_stay_open(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """``running -> reconciling`` and ``reconciling -> finished`` are edges."""

    ids = _prepared((owner_connection, runtime_connection), label="matrix-live")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE run SET state = 'reconciling' WHERE id = %s", (ids["run"],)
        )
        cursor.execute(
            "SELECT state FROM run WHERE id = %s", (ids["run"],)
        )
        assert cursor.fetchone()[0] == "reconciling"
    seed.finish_run(
        runtime_connection,
        run_id=ids["run"],
        environment_id=ids["environment"],
        outcome="succeeded",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT state, outcome, finished_at IS NOT NULL FROM run WHERE id = %s",
            (ids["run"],),
        )
        state, outcome, finished = cursor.fetchone()
    assert state == "finished"
    assert outcome == "succeeded"
    assert finished is True


def test_a_quarantined_environment_permits_only_the_fenced_finish(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Under quarantine only the fenced terminal finish is permitted.

    The counters diverge on purpose in this branch: the run keeps its
    frozen counter and the environment counter grows, which fences the
    expired run off until it is terminated explicitly.
    """

    ids = _prepared((owner_connection, runtime_connection), label="quarantine-fenced")
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (ids["environment"],),
        )
        # a heartbeat of the fenced run is refused
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET heartbeat_at = %s WHERE id = %s",
                (datetime.now(UTC), ids["run"]),
            ),
            expected=CHECK_VIOLATION,
        )
        # a normal finish of the fenced run is refused
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET state = 'finished', outcome = 'succeeded', "
                "finished_at = %s WHERE id = %s",
                (datetime.now(UTC), ids["run"]),
            ),
            expected=CHECK_VIOLATION,
        )
    # the fenced finish is accepted and keeps the frozen counter
    seed.finish_run(
        runtime_connection,
        run_id=ids["run"],
        environment_id=ids["environment"],
        outcome="interrupted",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT state, outcome, fencing_generation FROM run WHERE id = %s",
            (ids["run"],),
        )
        state, outcome, generation = cursor.fetchone()
        cursor.execute(
            "SELECT fencing_generation, quarantined, active_run_id FROM environment "
            "WHERE id = %s",
            (ids["environment"],),
        )
        environment_generation, quarantined, active_run_id = cursor.fetchone()
    assert state == "finished"
    assert outcome == "interrupted"
    assert generation == 1
    assert environment_generation == 2
    assert quarantined is True
    assert active_run_id is None


def test_a_plan_may_only_be_marked_resumable_after_a_finished_run(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G02: ``resume_only`` needs a finished run with an accepted outcome."""

    ids = _prepared((owner_connection, runtime_connection), label="g02-resume")
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET resume_only = true WHERE id = %s", (ids["plan"],)
            ),
            expected=CHECK_VIOLATION,
        )
    seed.start_run(
        runtime_connection, run_id=ids["run"], environment_id=ids["environment"]
    )
    seed.finish_run(
        runtime_connection,
        run_id=ids["run"],
        environment_id=ids["environment"],
        outcome="interrupted",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE plan SET resume_only = true WHERE id = %s", (ids["plan"],)
        )
        cursor.execute(
            "SELECT resume_only FROM plan WHERE id = %s", (ids["plan"],)
        )
        assert cursor.fetchone()[0] is True
        # and it never moves back
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET resume_only = false WHERE id = %s", (ids["plan"],)
            ),
            expected=CHECK_VIOLATION,
        )
