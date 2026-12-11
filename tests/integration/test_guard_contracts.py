"""The frozen protection guards of revision 0002, proven as the runtime role.

Every negative case runs as ``authsvc_runtime`` - the role the application
actually uses - against the guards the revision installs: the run-start
guard (G08), the environment removal and fencing guards (G26, G14, G15,
G16) and the explicit plan lifecycle table.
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


def _approved_plan(connections: tuple[Any, Any], *, label: str) -> dict[str, str]:
    owner, _runtime = connections
    author_id = seed.create_user(owner, f"{label}-author")
    approver_id = seed.create_user(owner, f"{label}-approver")
    project_id = seed.create_project(owner, f"{label} project")
    environment_id = seed.create_environment(owner, project_id)
    plan_id = seed.create_plan(
        owner, environment_id=environment_id, author_id=author_id
    )
    approval_id = seed.approve_plan(owner, plan_id=plan_id, approver_id=approver_id)
    return {
        "author": author_id,
        "approver": approver_id,
        "environment": environment_id,
        "plan": plan_id,
        "approval": approval_id,
    }


# ---------------------------------------------------------------------------
# G08: a spent approval can never start a run
# ---------------------------------------------------------------------------


def test_a_run_starts_from_an_unspent_approval(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The valid path stays open: the guard accepts the approved snapshot."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-valid")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM run WHERE id = %s", (run_id,))
        assert cursor.fetchone()[0] == "queued"


def test_a_spent_approval_cannot_start_another_run(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A resume run referencing the invalidated approval is refused.

    The invalidation and the run insert share one transaction: the moment the
    approval is spent, the run-start guard refuses the insert whatever the
    rest of the transaction would have committed.
    """

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-spent")
    initial_run = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )

    def attempt_resume_of_spent_approval() -> None:
        with runtime_connection.transaction():
            with runtime_connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
                    (datetime.now(UTC), ids["approval"]),
                )
            seed.create_run(
                runtime_connection,
                plan_id=ids["plan"],
                approval_id=ids["approval"],
                environment_id=ids["environment"],
                submitter_id=ids["author"],
                is_resume=True,
                resume_of_run_id=initial_run,
                resume_step_subset=[{"seq": 0, "action": "noop"}],
            )

    with pytest.raises(psycopg.Error) as failure:
        attempt_resume_of_spent_approval()
    assert _sqlstate(failure.value) == CHECK_VIOLATION, failure.value


def test_an_approval_of_a_different_plan_cannot_start_a_run(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The approval must belong to the plan the run names."""

    first = _approved_plan((owner_connection, runtime_connection), label="g08-plan-a")
    second = _approved_plan((owner_connection, runtime_connection), label="g08-plan-b")
    with owner_connection.cursor() as cursor:
        cursor.execute(
            "SELECT snapshot_sha256 FROM approval WHERE id = %s", (first["approval"],)
        )
        first_sha = cursor.fetchone()[0]
    _expect_denied(
        lambda: seed.create_run(
            runtime_connection,
            plan_id=second["plan"],
            approval_id=first["approval"],
            environment_id=second["environment"],
            submitter_id=second["author"],
            snapshot_sha256=first_sha,
        ),
        expected=CHECK_VIOLATION,
    )


def test_a_run_must_carry_the_approved_snapshot_hash(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A hash that differs from the approval hash is refused."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-hash")
    _expect_denied(
        lambda: seed.create_run(
            runtime_connection,
            plan_id=ids["plan"],
            approval_id=ids["approval"],
            environment_id=ids["environment"],
            submitter_id=ids["author"],
            snapshot_sha256="ee" * 32,
        ),
        expected=CHECK_VIOLATION,
    )


def test_a_run_cannot_start_from_a_plan_that_is_no_longer_approved(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A completed plan no longer starts runs, even with an unspent approval."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-state")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    seed.start_run(runtime_connection, run_id=run_id, environment_id=ids["environment"])
    seed.finish_run(
        runtime_connection,
        run_id=run_id,
        environment_id=ids["environment"],
        outcome="succeeded",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE plan SET state = 'completed' WHERE id = %s", (ids["plan"],)
        )
        _expect_denied(
            lambda: seed.create_run(
                runtime_connection,
                plan_id=ids["plan"],
                approval_id=ids["approval"],
                environment_id=ids["environment"],
                submitter_id=ids["author"],
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_run_cannot_name_a_foreign_environment(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The run must name the environment of the approved plan (G08).

    An approval of a plan of environment A never authorises a run that names
    environment B.
    """

    first = _approved_plan((owner_connection, runtime_connection), label="g08-env-a")
    second = _approved_plan((owner_connection, runtime_connection), label="g08-env-b")
    _expect_denied(
        lambda: seed.create_run(
            runtime_connection,
            plan_id=first["plan"],
            approval_id=first["approval"],
            environment_id=second["environment"],
            submitter_id=first["author"],
        ),
        expected=CHECK_VIOLATION,
    )
    # the run of the plan of environment B is still accepted
    seed.create_run(
        runtime_connection,
        plan_id=second["plan"],
        approval_id=second["approval"],
        environment_id=second["environment"],
        submitter_id=second["author"],
    )


def test_a_queued_run_cannot_start_after_the_approval_was_invalidated(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The currency of the approval is rechecked when the run starts (G10).

    The run was queued while the approval was unspent; the approval is
    invalidated (spent) within a transient transaction, and the queued-to-running
    transition is then refused by the spent-approval check before commit.
    Rolling back the outer transaction restores the approval, run, plan,
    and slot state.
    """

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-invalidated")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )

    def attempt_start_under_spent_approval() -> None:
        with runtime_connection.transaction():
            with runtime_connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
                    (datetime.now(UTC), ids["approval"]),
                )
            seed.start_run(
                runtime_connection, run_id=run_id, environment_id=ids["environment"]
            )

    with pytest.raises(psycopg.Error) as failure:
        attempt_start_under_spent_approval()

    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G10-APPROVAL-SPENT]" in str(failure.value)

    # Rollback readback: approval remains unspent, plan remains approved,
    # run remains queued, and environment slot remains unassigned
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT readback_invalidated_at FROM approval WHERE id = %s",
            (ids["approval"],),
        )
        assert cursor.fetchone()[0] is None
        cursor.execute("SELECT state FROM plan WHERE id = %s", (ids["plan"],))
        assert cursor.fetchone()[0] == "approved"
        cursor.execute(
            "SELECT state, started_at, fencing_generation FROM run WHERE id = %s",
            (run_id,),
        )
        row = cursor.fetchone()
        assert row[0] == "queued"
        assert row[1] is None
        assert row[2] == 0
        cursor.execute(
            "SELECT active_run_id, fencing_generation FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        env_row = cursor.fetchone()
        assert env_row[0] is None
        assert env_row[1] == 0


def test_a_queued_run_cannot_start_after_the_plan_was_demoted(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A plan that is no longer approved never starts a queued run (G08)."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g08-demoted")
    seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), ids["approval"]),
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'validated' WHERE id = %s", (ids["plan"],)
            ),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# G12: the fencing counter of a run
# ---------------------------------------------------------------------------


def test_a_run_cannot_be_inserted_as_running(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A run is inserted in the queued state with counter zero."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-insert")
    _expect_denied(
        lambda: _insert_running_run(
            runtime_connection,
            plan_id=ids["plan"],
            approval_id=ids["approval"],
            environment_id=ids["environment"],
            submitter_id=ids["author"],
        )
    )


def test_a_queued_run_cannot_rewrite_its_generation(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The counter of a queued run is fixed until it starts."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-rewrite")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET fencing_generation = 7 WHERE id = %s", (run_id,)
            ),
            expected=CHECK_VIOLATION,
        )


def test_the_generation_is_set_once_on_the_queued_to_running_transition(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The valid path: the run takes the counter of the environment slot."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-start")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    generation = seed.start_run(
        runtime_connection, run_id=run_id, environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT fencing_generation, state, started_at IS NOT NULL FROM run "
            "WHERE id = %s",
            (run_id,),
        )
        run_generation, state, started = cursor.fetchone()
        cursor.execute(
            "SELECT fencing_generation FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        environment_generation = cursor.fetchone()[0]
    assert state == "running"
    assert started is True
    assert run_generation == generation
    # the counters match during the live execution
    assert run_generation == environment_generation


def test_a_run_generation_must_match_the_environment_generation(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A run that claims a foreign counter never starts."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-mismatch")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    with runtime_connection.transaction():
        seed.install_run_slot(
            runtime_connection, run_id=run_id, environment_id=ids["environment"]
        )
        with runtime_connection.cursor() as cursor:
            _expect_denied(
                lambda: cursor.execute(
                    "UPDATE run SET state = 'running', started_at = %s, "
                    "fencing_generation = 9 WHERE id = %s",
                    (datetime.now(UTC), run_id),
                ),
                expected=CHECK_VIOLATION,
            )


def test_the_generation_is_immutable_after_the_start(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A started run never rewrites its counter (G12)."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-immutable")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    seed.start_run(
        runtime_connection, run_id=run_id, environment_id=ids["environment"]
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE run SET fencing_generation = fencing_generation + 1 "
                "WHERE id = %s",
                (run_id,),
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_queued_run_can_be_cancelled_without_a_started_at(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A never-started cancellation keeps ``started_at`` NULL (G10)."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g12-cancel")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    seed.cancel_queued_run(runtime_connection, run_id=run_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT state, outcome, started_at, fencing_generation FROM run "
            "WHERE id = %s",
            (run_id,),
        )
        state, outcome, started_at, generation = cursor.fetchone()
    assert state == "finished"
    assert outcome == "cancelled"
    assert started_at is None
    assert generation == 0


def _insert_running_run(
    connection: psycopg.Connection[Any],
    *,
    plan_id: str,
    approval_id: str,
    environment_id: str,
    submitter_id: str,
) -> None:
    """Insert a run directly in the running state - the refused shortcut."""

    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT snapshot_sha256 FROM approval WHERE id = %s", (approval_id,)
        )
        snapshot_sha256 = cursor.fetchone()[0]
        cursor.execute(
            """
            INSERT INTO run (
                id, plan_id, approval_id, is_resume, snapshot_sha256,
                submitted_by_user_id, environment_id, state, fencing_generation,
                cancellation_requested, started_at
            ) VALUES (
                gen_random_uuid(), %s, %s, false, %s,
                %s, %s, 'running', 0, false, now()
            )
            """,
            (plan_id, approval_id, snapshot_sha256, submitter_id, environment_id),
        )


# ---------------------------------------------------------------------------
# G26, G14, G15, G16: environment removal and fencing
# ---------------------------------------------------------------------------


def _ready_environment(
    owner: psycopg.Connection[Any], runtime: psycopg.Connection[Any], *, label: str
) -> str:
    project_id = seed.create_project(owner, f"{label} project")
    environment_id = seed.create_environment(owner, project_id)
    with runtime.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET state = 'ready' WHERE id = %s", (environment_id,)
        )
    return environment_id


def test_an_unknown_environment_cannot_be_removed(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G26: state='unknown' blocks removal."""

    project_id = seed.create_project(owner_connection, "g26 unknown project")
    environment_id = seed.create_environment(
        owner_connection, project_id, state="unknown"
    )
    with pytest.raises(psycopg.Error) as failure, runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (datetime.now(UTC), environment_id),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G26-REMOVAL-PRECONDITIONS]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT removed_at FROM environment WHERE id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] is None


def test_a_quarantined_environment_cannot_be_removed(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G26: quarantine blocks removal."""

    environment_id = _ready_environment(
        owner_connection, runtime_connection, label="g26 quarantine"
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 1 "
            "WHERE id = %s",
            (environment_id,),
        )
    with pytest.raises(psycopg.Error) as failure, runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (datetime.now(UTC), environment_id),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G26-REMOVAL-PRECONDITIONS]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT removed_at FROM environment WHERE id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] is None


def test_an_occupied_environment_cannot_be_removed(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G26: an installed run slot blocks removal."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g26 occupied")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    # the slot may only reference a live run of the same environment
    seed.start_run(
        runtime_connection, run_id=run_id, environment_id=ids["environment"]
    )
    with pytest.raises(psycopg.Error) as failure, runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (datetime.now(UTC), ids["environment"]),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G26-REMOVAL-PRECONDITIONS]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT removed_at FROM environment WHERE id = %s",
            (ids["environment"],),
        )
        assert cursor.fetchone()[0] is None


def test_a_clean_ready_environment_can_be_removed_exactly_once(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G26: the valid removal works and removed_at stays write-once."""

    environment_id = _ready_environment(
        owner_connection, runtime_connection, label="g26 valid"
    )
    first_removal = datetime.now(UTC)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (first_removal, environment_id),
        )
        cursor.execute(
            "SELECT removed_at FROM environment WHERE id = %s",
            (environment_id,),
        )
        recorded_removal = cursor.fetchone()[0]
        assert recorded_removal is not None
    with pytest.raises(psycopg.Error) as failure, runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET removed_at = %s WHERE id = %s",
            (datetime.now(UTC), environment_id),
        )
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[G26-REMOVED-AT-WRITE-ONCE]" in str(failure.value)
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT removed_at FROM environment WHERE id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] == recorded_removal


def test_fencing_generation_only_grows_by_one(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G14: no jump, no decrement, no increment without a canonical event."""

    environment_id = _ready_environment(
        owner_connection, runtime_connection, label="g14 bounded"
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE environment SET fencing_generation = 5 WHERE id = %s",
                (environment_id,),
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE environment SET fencing_generation = -1 WHERE id = %s",
                (environment_id,),
            ),
            expected=CHECK_VIOLATION,
        )
        # +1 without any canonical transition is refused as well
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE environment SET fencing_generation = 1 WHERE id = %s",
                (environment_id,),
            ),
            expected=CHECK_VIOLATION,
        )


def test_fencing_generation_increments_on_the_canonical_events_only(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G14/G15: slot install, quarantine and clearance each carry exactly +1."""

    ids = _approved_plan((owner_connection, runtime_connection), label="g14 canonical")
    environment_id = ids["environment"]
    run_id = seed.create_run(
        runtime_connection,
        plan_id=ids["plan"],
        approval_id=ids["approval"],
        environment_id=environment_id,
        submitter_id=ids["author"],
    )
    with runtime_connection.cursor() as cursor:
        # slot installation and the start of the run: one transaction, the
        # slot may only reference a live run
        seed.start_run(
            runtime_connection, run_id=run_id, environment_id=environment_id
        )
        cursor.execute(
            "SELECT fencing_generation FROM environment WHERE id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] == 1
        # quarantine: +1
        cursor.execute(
            "UPDATE environment SET quarantined = true, fencing_generation = 2 "
            "WHERE id = %s",
            (environment_id,),
        )
        # the fenced terminal finish releases the slot and leaves the
        # counter of the run frozen
        seed.finish_run(
            runtime_connection,
            run_id=run_id,
            environment_id=environment_id,
            outcome="interrupted",
        )
        # clearance: +1, state -> unknown and top-level audit event in the same transaction
        with runtime_connection.transaction():
            seed.audit_event(
                runtime_connection,
                action_code="environment.quarantine_cleared",
                environment_id=environment_id,
            )
            cursor.execute(
                "UPDATE environment SET quarantined = false, state = 'unknown', "
                "fencing_generation = 3 WHERE id = %s",
                (environment_id,),
            )
        cursor.execute(
            "SELECT fencing_generation FROM environment WHERE id = %s",
            (environment_id,),
        )
        assert cursor.fetchone()[0] == 3


# ---------------------------------------------------------------------------
# the explicit plan lifecycle table
# ---------------------------------------------------------------------------


def test_the_plan_lifecycle_table_is_enforced(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Only the documented transitions are possible."""

    ids = _approved_plan((owner_connection, runtime_connection), label="lifecycle")
    plan_id = ids["plan"]
    # approved -> validated is the documented demotion route; the invalidation
    # and the demotion commit together so the currency rule stays satisfied
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), ids["approval"]),
        )
        cursor.execute(
            "UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)
        )
    with runtime_connection.cursor() as cursor:
        # validated -> rejected
        cursor.execute(
            "UPDATE plan SET state = 'rejected' WHERE id = %s", (plan_id,)
        )
        # rejected is terminal
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_draft_plan_cannot_skip_the_chain(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """draft -> approved and draft -> completed are refused."""

    author_id = seed.create_user(owner_connection, "skip-author")
    project_id = seed.create_project(owner_connection, "skip project")
    environment_id = seed.create_environment(owner_connection, project_id)
    plan_id = seed.create_plan(
        owner_connection, environment_id=environment_id, author_id=author_id
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'approved' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'completed' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )


def test_a_completed_plan_is_terminal(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """completed -> superseded and completed -> approved are refused."""

    ids = _approved_plan((owner_connection, runtime_connection), label="terminal")
    plan_id = ids["plan"]
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=ids["approval"],
        environment_id=ids["environment"],
        submitter_id=ids["author"],
    )
    seed.start_run(runtime_connection, run_id=run_id, environment_id=ids["environment"])
    seed.finish_run(
        runtime_connection,
        run_id=run_id,
        environment_id=ids["environment"],
        outcome="succeeded",
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE plan SET state = 'completed' WHERE id = %s", (plan_id,)
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'superseded' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'approved' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )


def test_the_demotion_and_reapproval_route_stays_open(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The accepted reuse route: demote with invalidation, re-approve fresh."""

    ids = _approved_plan((owner_connection, runtime_connection), label="reuse")
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), ids["approval"]),
        )
        cursor.execute(
            "UPDATE plan SET state = 'validated' WHERE id = %s", (ids["plan"],)
        )
    fresh_approval = seed.approve_plan(
        runtime_connection, plan_id=ids["plan"], approver_id=ids["approver"]
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (ids["plan"],))
        assert cursor.fetchone()[0] == "approved"
        cursor.execute(
            "SELECT readback_invalidated_at IS NULL FROM approval WHERE id = %s",
            (fresh_approval,),
        )
        assert cursor.fetchone()[0] is True
