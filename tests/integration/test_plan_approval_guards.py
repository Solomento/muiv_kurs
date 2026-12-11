"""Integration tests for plan and approval guards (G01-G07 and the deferred
approval-currency guard).

Covers plan state machine, immutability, invalidation, approval insert,
spend monotonicity, deferred currency, and concurrency races.
"""

from __future__ import annotations

import contextlib
import json
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest

from . import seed

pytestmark = pytest.mark.integration_db

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"
UNIQUE_VIOLATION = "23505"


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)


def _expect_denied(callable_: Any, expected: str = INSUFFICIENT_PRIVILEGE) -> None:
    with pytest.raises(psycopg.Error) as failure:
        callable_()
    state = _sqlstate(failure.value)
    assert state == expected, f"expected SQLSTATE {expected}, got {state}: {failure.value}"


def _setup_env_and_author(
    owner: psycopg.Connection[Any], label: str
) -> tuple[str, str, str]:
    author_id = seed.create_user(owner, f"{label}-author")
    project_id = seed.create_project(owner, f"{label}-project")
    environment_id = seed.create_environment(owner, project_id)
    return author_id, project_id, environment_id


def _setup_approved_plan(
    owner: psycopg.Connection[Any], label: str
) -> tuple[str, str, str, str]:
    author_id, _project_id, environment_id = _setup_env_and_author(owner, label)
    approver_id = seed.create_user(owner, f"{label}-approver")
    plan_id = seed.create_plan(
        owner, environment_id=environment_id, author_id=author_id
    )
    approval_id = seed.approve_plan(
        owner, plan_id=plan_id, approver_id=approver_id
    )
    return author_id, environment_id, plan_id, approval_id


def _acquire_runtime_connections(
    database: Any, count: int
) -> list[psycopg.Connection[Any]]:
    """Safely acquire a group of runtime connections under immediate cleanup.

    If any connect_runtime() call fails, all previously acquired connections
    in the group are immediately closed before re-raising the exception.
    """
    acquired: list[psycopg.Connection[Any]] = []
    try:
        for _ in range(count):
            acquired.append(database.connect_runtime())
        return acquired
    except BaseException:
        for conn in acquired:
            with contextlib.suppress(Exception):
                conn.close()
        raise


# ---------------------------------------------------------------------------
# Plan state machine accepts and rejects
# ---------------------------------------------------------------------------


def test_state_matrix_accepts_and_rejects(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Test accepted and rejected state transitions of plan."""
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "state_matrix")
    approver_id = seed.create_user(owner_connection, "state_matrix-approver")

    # 1. draft -> validated succeeds
    p1 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p1,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p1,))
        assert cursor.fetchone()[0] == "validated"

    # 2. draft -> rejected succeeds
    p2 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'rejected' WHERE id = %s", (p2,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p2,))
        assert cursor.fetchone()[0] == "rejected"

    # 3. validated -> rejected succeeds
    p3 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p3,))
        cursor.execute("UPDATE plan SET state = 'rejected' WHERE id = %s", (p3,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p3,))
        assert cursor.fetchone()[0] == "rejected"

    # 4. validated -> approved succeeds (when unspent approval exists)
    p4 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    app4 = seed.approve_plan(owner_connection, plan_id=p4, approver_id=approver_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p4,))
        assert cursor.fetchone()[0] == "approved"

    # 5. approved -> completed succeeds after a succeeded run
    r4 = seed.create_run(
        runtime_connection,
        plan_id=p4,
        approval_id=app4,
        environment_id=env_id,
        submitter_id=author_id,
    )
    seed.start_run(runtime_connection, run_id=r4, environment_id=env_id)
    seed.finish_run(
        runtime_connection, run_id=r4, environment_id=env_id, outcome="succeeded"
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (p4,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p4,))
        assert cursor.fetchone()[0] == "completed"

    # Negative 1: draft -> approved is refused (23514)
    p5 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'approved' WHERE id = %s", (p5,)),
            expected=CHECK_VIOLATION,
        )

    # Negative 2: approved -> rejected is refused (23514)
    author2, _proj2, env2 = _setup_env_and_author(owner_connection, "state_matrix-neg")
    p6 = seed.create_plan(owner_connection, environment_id=env2, author_id=author2)
    seed.approve_plan(owner_connection, plan_id=p6, approver_id=approver_id)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'rejected' WHERE id = %s", (p6,)),
            expected=CHECK_VIOLATION,
        )

    # Negative 3: any update out of rejected raises 23514
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p2,)),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'draft' WHERE id = %s", (p2,)),
            expected=CHECK_VIOLATION,
        )

    # Negative 4: any update out of completed raises 23514
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'approved' WHERE id = %s", (p4,)),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'superseded' WHERE id = %s", (p4,)),
            expected=CHECK_VIOLATION,
        )

    # Negative 5: any update out of superseded raises 23514
    author3, _proj3, env3 = _setup_env_and_author(owner_connection, "state_matrix-sup")
    p7 = seed.create_plan(owner_connection, environment_id=env3, author_id=author3)
    seed.approve_plan(owner_connection, plan_id=p7, approver_id=approver_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'superseded' WHERE id = %s", (p7,))
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'approved' WHERE id = %s", (p7,)),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p7,)),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# G02: All five frozen plan fields are write-once
# ---------------------------------------------------------------------------


def test_all_five_frozen_plan_fields_write_once(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G02: steps, template_version, author_id, environment_id, created_at are write-once.

    Runtime role receives 42501 (ACL privilege boundary).
    Owner role receives 23514 ([G02-PLAN-WRITE-ONCE] database invariant).
    """
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "g02-all5")
    other_author = seed.create_user(owner_connection, "g02-other-author")
    other_project = seed.create_project(owner_connection, "g02-other-project")
    other_env = seed.create_environment(owner_connection, other_project)

    plan_id = seed.create_plan(
        owner_connection, environment_id=env_id, author_id=author_id
    )

    # 1. Runtime role is denied by column privileges (42501)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = '[]'::jsonb WHERE id = %s", (plan_id,)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET template_version = 'v2' WHERE id = %s", (plan_id,)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET author_id = %s WHERE id = %s", (other_author, plan_id)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET environment_id = %s WHERE id = %s", (other_env, plan_id)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET created_at = %s WHERE id = %s",
                (datetime.now(UTC), plan_id),
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )

    # 2. Owner role has table privileges, but G02 trigger refuses (23514)
    with owner_connection.cursor() as cursor:
        for update_stmt, param in [
            ("UPDATE plan SET steps = '[]'::jsonb WHERE id = %s", (plan_id,)),
            ("UPDATE plan SET template_version = 'v2' WHERE id = %s", (plan_id,)),
            ("UPDATE plan SET author_id = %s WHERE id = %s", (other_author, plan_id)),
            ("UPDATE plan SET environment_id = %s WHERE id = %s", (other_env, plan_id)),
            (
                "UPDATE plan SET created_at = %s WHERE id = %s",
                (datetime.now(UTC), plan_id),
            ),
        ]:
            with pytest.raises(psycopg.Error) as failure:
                cursor.execute(update_stmt, param)
            assert _sqlstate(failure.value) == CHECK_VIOLATION
            assert "[G02-PLAN-WRITE-ONCE]" in str(failure.value)


# ---------------------------------------------------------------------------
# Steps are write-once in every state
# ---------------------------------------------------------------------------


def test_steps_are_write_once_in_every_state(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Steps cannot be updated in draft, validated, or approved state."""
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "steps_write_once")
    approver_id = seed.create_user(owner_connection, "steps_write_once-approver")
    new_steps = json.dumps([{"seq": 99, "action": "modified"}])

    # 1. Draft state
    p_draft = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_draft)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
    with owner_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_draft)
            ),
            expected=CHECK_VIOLATION,
        )

    # 2. Validated state
    p_val = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with owner_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p_val,))
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_val)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
    with owner_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_val)
            ),
            expected=CHECK_VIOLATION,
        )

    # 3. Approved state
    p_app = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    seed.approve_plan(owner_connection, plan_id=p_app, approver_id=approver_id)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_app)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )
    with owner_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = %s::jsonb WHERE id = %s", (new_steps, p_app)
            ),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# Recomputation is a new plan and the old one is rejected
# ---------------------------------------------------------------------------


def test_recomputation_is_a_new_plan_and_the_old_one_is_rejected(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Rejected old plan + approved new plan for recomputation."""
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "recomputation")
    approver_id = seed.create_user(owner_connection, "recomputation-approver")

    # Create plan 1 and validate it
    p1 = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p1,))

    # Transient read-back diff: old validated plan is moved to rejected
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'rejected' WHERE id = %s", (p1,))

    # Insert a new plan row with the recomputed steps
    recomputed_steps = [{"seq": 0, "action": "recomputed"}]
    p2 = seed.plan(
        owner_connection,
        environment_id=env_id,
        author_id=author_id,
        state="draft",
        steps=recomputed_steps,
    )

    # Approve new plan
    seed.approve_plan(owner_connection, plan_id=p2, approver_id=approver_id)

    # Assert old plan is rejected and holds no approval
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p1,))
        assert cursor.fetchone()[0] == "rejected"
        cursor.execute("SELECT count(*) FROM approval WHERE plan_id = %s", (p1,))
        assert cursor.fetchone()[0] == 0

        # Assert new plan is approved with exactly one unspent approval
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p2,))
        assert cursor.fetchone()[0] == "approved"
        cursor.execute(
            "SELECT count(*) FROM approval WHERE plan_id = %s "
            "AND readback_invalidated_at IS NULL",
            (p2,),
        )
        assert cursor.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# G06: Approval insert requires a validated plan and valid metadata
# ---------------------------------------------------------------------------


def test_approval_insert_requires_a_validated_plan(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Approval cannot be inserted for an already approved plan."""
    _author, _env, plan_id, _app_id = _setup_approved_plan(owner_connection, "approval_insert")
    approver_id = seed.create_user(owner_connection, "approval_insert-second-approver")

    # Attempting to insert a second approval while plan is approved raises 23514
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: seed.approval(
                runtime_connection, plan_id=plan_id, approver_id=approver_id
            ),
            expected=CHECK_VIOLATION,
        )
        cursor.execute("SELECT count(*) FROM approval WHERE plan_id = %s", (plan_id,))
        assert cursor.fetchone()[0] == 1


def test_g06_approval_insert_eligibility_guards(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G06: Approval insert requires validated plan, non-null decided_at, and no runs.

    Documents reachable and unreachable eligibility conditions:
    - decided_at NULL is refused ([G06-APPROVAL-DECIDED-AT-NULL])
    - draft plan is refused ([G06-APPROVAL-PLAN-NOT-VALIDATED])
    - already approved plan is refused ([G06-APPROVAL-PLAN-NOT-VALIDATED])
    - rejected plan is refused ([G06-APPROVAL-PLAN-NOT-VALIDATED])
    - resume_only=true is reachable on a validated plan via raw plan INSERT:
      refused immediately on approval insert ([G06-APPROVAL-PLAN-RESUME-ONLY])
    - positive path: validated plan with resume_only=false accepts approval insert
      and completes approve_plan
    - existing runs are unreachable on validated plan: G03 forbids demoting
      a plan if any run exists ([G03-PLAN-RUN-EXISTS]), and draft plans cannot
      have runs (G08).
    """
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "g06-elig")
    approver_id = seed.create_user(owner_connection, "g06-approver")

    # 1. decided_at NULL is refused
    p_val = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (p_val,))
        with pytest.raises(psycopg.Error) as failure:
            cursor.execute(
                "INSERT INTO approval (plan_id, approver_id, snapshot, "
                "snapshot_sha256, decided_at) VALUES (%s, %s, '{}'::jsonb, %s, NULL)",
                (p_val, approver_id, "ab" * 32),
            )
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G06-APPROVAL-DECIDED-AT-NULL]" in str(failure.value)

    # 2. draft plan is refused
    p_draft = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor():
        with pytest.raises(psycopg.Error) as failure:
            seed.approval(runtime_connection, plan_id=p_draft, approver_id=approver_id)
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G06-APPROVAL-PLAN-NOT-VALIDATED]" in str(failure.value)

    # 3. already approved plan is refused
    author2, _proj2, env2 = _setup_env_and_author(owner_connection, "g06-app")
    p_app = seed.create_plan(owner_connection, environment_id=env2, author_id=author2)
    seed.approve_plan(owner_connection, plan_id=p_app, approver_id=approver_id)
    with runtime_connection.cursor():
        with pytest.raises(psycopg.Error) as failure:
            seed.approval(runtime_connection, plan_id=p_app, approver_id=approver_id)
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G06-APPROVAL-PLAN-NOT-VALIDATED]" in str(failure.value)

    # 4. rejected plan is refused
    p_rej = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'rejected' WHERE id = %s", (p_rej,))
        with pytest.raises(psycopg.Error) as failure:
            seed.approval(runtime_connection, plan_id=p_rej, approver_id=approver_id)
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G06-APPROVAL-PLAN-NOT-VALIDATED]" in str(failure.value)

    # 5. resume_only=true on a validated plan is refused by G06
    author_res, _proj_res, env_res = _setup_env_and_author(owner_connection, "g06-res")
    p_res = str(uuid.uuid4())
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO plan (
                id, environment_id, author_id, template_version, steps, state,
                resume_only, created_at
            ) VALUES (
                %s, %s, %s, 'v1', '[{"seq": 0, "action": "noop"}]'::jsonb,
                'validated', true, %s
            )
            """,
            (p_res, env_res, author_res, seed.now()),
        )

    with runtime_connection.cursor():
        with pytest.raises(psycopg.Error) as failure:
            seed.approval(runtime_connection, plan_id=p_res, approver_id=approver_id)
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G06-APPROVAL-PLAN-RESUME-ONLY]" in str(failure.value)

    # 6. Retained positive validated approval + approve route
    author_pos, _proj_pos, env_pos = _setup_env_and_author(owner_connection, "g06-pos")
    p_pos = seed.create_plan(owner_connection, environment_id=env_pos, author_id=author_pos)
    app_id = seed.approve_plan(owner_connection, plan_id=p_pos, approver_id=approver_id)
    assert app_id is not None
    with owner_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (p_pos,))
        assert cursor.fetchone()[0] == "approved"


# ---------------------------------------------------------------------------
# G01: Completed requires a finished run of THIS plan with outcome succeeded
# ---------------------------------------------------------------------------


def test_g01_completed_requires_succeeded_run_of_this_plan(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """G01: approved->completed requires a finished run with outcome succeeded OF THIS PLAN.

    A succeeded finished run of another plan does not satisfy G01.
    """
    author_id, env_id, plan1_id, app1_id = _setup_approved_plan(
        owner_connection, "g01-succ-plan1"
    )
    author2, _proj2, env2 = _setup_env_and_author(owner_connection, "g01-succ-plan2")
    approver2 = seed.create_user(owner_connection, "g01-succ-approver2")
    plan2_id = seed.create_plan(
        owner_connection, environment_id=env2, author_id=author2
    )
    app2_id = seed.approve_plan(
        owner_connection, plan_id=plan2_id, approver_id=approver2
    )

    # Run for plan2 succeeds
    run2 = seed.create_run(
        runtime_connection,
        plan_id=plan2_id,
        approval_id=app2_id,
        environment_id=env2,
        submitter_id=author2,
    )
    seed.start_run(runtime_connection, run_id=run2, environment_id=env2)
    seed.finish_run(
        runtime_connection, run_id=run2, environment_id=env2, outcome="succeeded"
    )

    # Attempting to complete plan1 (which has no succeeded run) is refused with 23514
    with runtime_connection.cursor() as cursor:
        with pytest.raises(psycopg.Error) as failure:
            cursor.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (plan1_id,))
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G01-PLAN-COMPLETED-REQUIRES-SUCCEEDED-RUN]" in str(failure.value)

    # Now create and finish a succeeded run for plan1
    run1 = seed.create_run(
        runtime_connection,
        plan_id=plan1_id,
        approval_id=app1_id,
        environment_id=env_id,
        submitter_id=author_id,
    )
    seed.start_run(runtime_connection, run_id=run1, environment_id=env_id)
    seed.finish_run(
        runtime_connection, run_id=run1, environment_id=env_id, outcome="succeeded"
    )

    # Now plan1 can legally complete
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'completed' WHERE id = %s", (plan1_id,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan1_id,))
        assert cursor.fetchone()[0] == "completed"


# ---------------------------------------------------------------------------
# Demotion requires every approval spent
# ---------------------------------------------------------------------------


def test_demotion_requires_every_approval_spent(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Demoting an approved plan with unspent approval raises 23514."""
    _author, _env, plan_id, _app_id = _setup_approved_plan(owner_connection, "demotion_unspent")
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# Demotion then fresh approval is legal for a never-run plan
# ---------------------------------------------------------------------------


def test_demotion_then_fresh_approval_is_legal_for_a_never_run_plan(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Spend approval, demote, insert fresh approval, approve again."""
    _author, _env, plan_id, app_id = _setup_approved_plan(owner_connection, "demotion_reapprove")
    approver2 = seed.create_user(owner_connection, "demotion_reapprove-reapprover")

    # In one transaction: spend approval and demote
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), app_id),
        )
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,))

    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_id,))
        assert cursor.fetchone()[0] == "validated"
        cursor.execute(
            "SELECT count(*) FROM approval WHERE plan_id = %s "
            "AND readback_invalidated_at IS NULL",
            (plan_id,),
        )
        assert cursor.fetchone()[0] == 0

    # Fresh approval over the same plan
    seed.approve_plan(
        runtime_connection, plan_id=plan_id, approver_id=approver2
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_id,))
        assert cursor.fetchone()[0] == "approved"
        cursor.execute(
            "SELECT count(*) FROM approval WHERE plan_id = %s "
            "AND readback_invalidated_at IS NULL",
            (plan_id,),
        )
        assert cursor.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# Approved to validated allowed only without resume and without run
# ---------------------------------------------------------------------------


def test_approved_to_validated_allowed_only_without_resume_and_without_run(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Demotion succeeds for spent approval, resume_only=false, no runs."""
    _author, _env, plan_id, app_id = _setup_approved_plan(owner_connection, "demotion_allowed")
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), app_id),
        )
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,))

    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state, resume_only FROM plan WHERE id = %s", (plan_id,))
        state, resume_only = cursor.fetchone()
        assert state == "validated"
        assert resume_only is False
        cursor.execute(
            "SELECT count(*) FROM approval WHERE plan_id = %s "
            "AND readback_invalidated_at IS NULL",
            (plan_id,),
        )
        assert cursor.fetchone()[0] == 0


# ---------------------------------------------------------------------------
# Approved to validated refused when resume_only
# ---------------------------------------------------------------------------


def test_approved_to_validated_refused_when_resume_only(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A resumable plan cannot be demoted to validated."""
    author_id, env_id, plan_id, app_id = _setup_approved_plan(
        owner_connection, "demotion_resume_only"
    )
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=author_id,
    )
    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)
    seed.finish_run(
        runtime_connection, run_id=run_id, environment_id=env_id, outcome="failed"
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET resume_only = true WHERE id = %s", (plan_id,))

    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), app_id),
        )
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)),
            expected=CHECK_VIOLATION,
        )
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_id,))
        assert cursor.fetchone()[0] == "approved"


# ---------------------------------------------------------------------------
# Approved to validated refused when any run exists
# ---------------------------------------------------------------------------


def test_approved_to_validated_refused_when_any_run_exists(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Demotion is refused if any run exists for the plan."""
    author_id, env_id, plan_id, app_id = _setup_approved_plan(
        owner_connection, "demotion_with_runs"
    )
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=author_id,
    )
    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)
    seed.finish_run(
        runtime_connection, run_id=run_id, environment_id=env_id, outcome="succeeded"
    )
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), app_id),
        )
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# Deferred approval-currency guard: approval currency enforced at commit, rollback preserves state
# ---------------------------------------------------------------------------


def test_approval_currency_at_commit_with_rollback_verification(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Deferred currency triggers at transaction commit and restores state.

    Case A: Validated plan + unspent approval insert succeeds as a statement,
    fails at COMMIT ([D2-APPROVAL-CURRENCY-UNSPENT]), and rollback restores state.
    Case B: Approved plan + approval spend succeeds as a statement,
    fails at COMMIT ([D2-APPROVAL-CURRENCY-APPROVED]), and rollback restores state.
    """
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "approval_currency-curr")
    approver_id = seed.create_user(owner_connection, "approval_currency-approver")

    # Case A: validated plan + unspent approval
    plan_a = seed.create_plan(owner_connection, environment_id=env_id, author_id=author_id)
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_a,))

    with pytest.raises(psycopg.Error) as failure, runtime_connection.transaction():
        # Immediate statement succeeds:
        seed.approval(runtime_connection, plan_id=plan_a, approver_id=approver_id)
        # Exiting the block triggers COMMIT, which fires the deferred approval-currency guard
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[D2-APPROVAL-CURRENCY-UNSPENT]" in str(failure.value)

    # Rollback verification for Case A: no unspent approval was committed
    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM approval WHERE plan_id = %s", (plan_a,))
        assert cursor.fetchone()[0] == 0
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_a,))
        assert cursor.fetchone()[0] == "validated"

    # Case B: approved plan + spend approval without demoting plan
    author_b, _proj_b, env_b = _setup_env_and_author(owner_connection, "approval_currency-spend")
    plan_b = seed.create_plan(owner_connection, environment_id=env_b, author_id=author_b)
    app_b = seed.approve_plan(owner_connection, plan_id=plan_b, approver_id=approver_id)

    with (
        pytest.raises(psycopg.Error) as failure,
        runtime_connection.transaction(),
        runtime_connection.cursor() as cursor,
    ):
        # Immediate statement succeeds:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (datetime.now(UTC), app_b),
        )
        # Exiting the block triggers COMMIT, which fires the deferred approval-currency guard
    assert _sqlstate(failure.value) == CHECK_VIOLATION
    assert "[D2-APPROVAL-CURRENCY-APPROVED]" in str(failure.value)

    # Rollback verification for Case B: readback_invalidated_at remains NULL
    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT readback_invalidated_at FROM approval WHERE id = %s", (app_b,)
        )
        assert cursor.fetchone()[0] is None
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_b,))
        assert cursor.fetchone()[0] == "approved"


# ---------------------------------------------------------------------------
# Resume only requires a real non-success terminal outcome
# ---------------------------------------------------------------------------


def test_resume_only_requires_a_real_non_success_terminal_outcome(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """resume_only=true requires a finished run with non-success outcome."""
    author_id, env_id, plan_id, app_id = _setup_approved_plan(owner_connection, "resume_only")

    # 1. No finished run at all
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET resume_only = true WHERE id = %s", (plan_id,)),
            expected=CHECK_VIOLATION,
        )

    # 2. Succeeded finished run refuses resume_only
    run_succeeded = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=author_id,
    )
    seed.start_run(runtime_connection, run_id=run_succeeded, environment_id=env_id)
    seed.finish_run(
        runtime_connection, run_id=run_succeeded, environment_id=env_id, outcome="succeeded"
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("UPDATE plan SET resume_only = true WHERE id = %s", (plan_id,)),
            expected=CHECK_VIOLATION,
        )

    # 3. Failed finished run admits resume_only
    author2, _proj2, env2 = _setup_env_and_author(owner_connection, "resume_only-failed")
    approver2 = seed.create_user(owner_connection, "resume_only-failed-approver")
    plan2 = seed.create_plan(owner_connection, environment_id=env2, author_id=author2)
    app2 = seed.approve_plan(owner_connection, plan_id=plan2, approver_id=approver2)
    run_failed = seed.create_run(
        runtime_connection,
        plan_id=plan2,
        approval_id=app2,
        environment_id=env2,
        submitter_id=author2,
    )
    seed.start_run(runtime_connection, run_id=run_failed, environment_id=env2)
    seed.finish_run(
        runtime_connection, run_id=run_failed, environment_id=env2, outcome="failed"
    )
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET resume_only = true WHERE id = %s", (plan2,))
        cursor.execute("SELECT resume_only FROM plan WHERE id = %s", (plan2,))
        assert cursor.fetchone()[0] is True


# ---------------------------------------------------------------------------
# One approved slot per environment
# ---------------------------------------------------------------------------


def test_one_approved_slot_per_environment(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Partial unique index allows only one approved plan per environment."""
    author_id, env_id, _plan1_id, _app1 = _setup_approved_plan(owner_connection, "one_slot")
    approver2 = seed.create_user(owner_connection, "one_slot-approver2")
    plan2_id = seed.create_plan(
        owner_connection, environment_id=env_id, author_id=author_id
    )

    # In a single transaction: validate -> insert approval -> try to approve.
    # The unique index immediately rejects the UPDATE with 23505 without tripping the
    # deferred approval-currency guard.
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan2_id,))
        seed.approval(runtime_connection, plan_id=plan2_id, approver_id=approver2)
        with pytest.raises(psycopg.Error) as failure:
            cursor.execute("UPDATE plan SET state = 'approved' WHERE id = %s", (plan2_id,))
    assert _sqlstate(failure.value) == UNIQUE_VIOLATION


# ---------------------------------------------------------------------------
# Approval snapshot immutable after decision
# ---------------------------------------------------------------------------


def test_approval_snapshot_immutable_after_decision(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Snapshot, snapshot hash and identity are frozen in approval."""
    _author, _env, _plan_id, app_id = _setup_approved_plan(owner_connection, "snapshot_frozen")

    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE approval SET snapshot = '{}'::jsonb WHERE id = %s", (app_id,)
            ),
            expected=INSUFFICIENT_PRIVILEGE,
        )

    with owner_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE approval SET snapshot = '{}'::jsonb WHERE id = %s", (app_id,)
            ),
            expected=CHECK_VIOLATION,
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE approval SET snapshot_sha256 = %s WHERE id = %s",
                ("ab" * 32, app_id),
            ),
            expected=CHECK_VIOLATION,
        )
        cursor.execute("SELECT snapshot_sha256 FROM approval WHERE id = %s", (app_id,))
        assert cursor.fetchone()[0] == "cd" * 32


# ---------------------------------------------------------------------------
# Supersede refused while a run is queued, running, or reconciling
# ---------------------------------------------------------------------------


def test_supersede_refused_while_a_run_is_queued_running_or_reconciling(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Supersede is blocked by live or queued runs."""
    author_id, env_id, plan_id, app_id = _setup_approved_plan(owner_connection, "supersede_live")
    run_id = seed.create_run(
        runtime_connection,
        plan_id=plan_id,
        approval_id=app_id,
        environment_id=env_id,
        submitter_id=author_id,
    )

    # 1. Queued run blocks supersede
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'superseded' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )

    # 2. Running run blocks supersede
    seed.start_run(runtime_connection, run_id=run_id, environment_id=env_id)
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'superseded' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )

    # 3. Reconciling run blocks supersede
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE run SET state = 'reconciling' WHERE id = %s", (run_id,))
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET state = 'superseded' WHERE id = %s", (plan_id,)
            ),
            expected=CHECK_VIOLATION,
        )


# ---------------------------------------------------------------------------
# Supersede is not refused merely by quarantine
# ---------------------------------------------------------------------------


def test_supersede_is_not_refused_merely_by_quarantine(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """A quarantined environment with no live run permits superseding."""
    _author, env_id, plan_id, _app_id = _setup_approved_plan(
        owner_connection, "supersede_quarantine"
    )

    # Quarantine advances the fencing counter by one.
    with owner_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET quarantined = true, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s",
            (env_id,),
        )

    # Supersede should succeed
    with runtime_connection.cursor() as cursor:
        cursor.execute("UPDATE plan SET state = 'superseded' WHERE id = %s", (plan_id,))
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_id,))
        assert cursor.fetchone()[0] == "superseded"

        cursor.execute("SELECT quarantined FROM environment WHERE id = %s", (env_id,))
        assert cursor.fetchone()[0] is True


# ---------------------------------------------------------------------------
# Approval spend is one way
# ---------------------------------------------------------------------------


def test_approval_spend_is_one_way(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """readback_invalidated_at cannot be cleared or modified once set (G07)."""
    _author, _env, plan_id, app_id = _setup_approved_plan(owner_connection, "spend_one_way")
    t1 = datetime.now(UTC)

    # Lawfully spend the approval in a transaction that demotes the plan, satisfying the
    # deferred approval-currency guard
    with runtime_connection.transaction(), runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
            (t1, app_id),
        )
        cursor.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,))

    # Now approval is spent: G07 forbids clearing or altering readback_invalidated_at
    with runtime_connection.cursor() as cursor:
        with pytest.raises(psycopg.Error) as failure:
            cursor.execute(
                "UPDATE approval SET readback_invalidated_at = NULL WHERE id = %s",
                (app_id,),
            )
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G07-APPROVAL-SPEND-MONOTONIC]" in str(failure.value)

        with pytest.raises(psycopg.Error) as failure:
            cursor.execute(
                "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
                (datetime.now(UTC), app_id),
            )
        assert _sqlstate(failure.value) == CHECK_VIOLATION
        assert "[G07-APPROVAL-SPEND-MONOTONIC]" in str(failure.value)


# ---------------------------------------------------------------------------
# Same-plan concurrent approval race
# ---------------------------------------------------------------------------


def test_same_plan_concurrent_approval_race(
    database: Any,
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Same-plan concurrent approval race: exactly one wins, loser gets 23514 or 23505."""
    author_id, _proj, env_id = _setup_env_and_author(owner_connection, "race-same")
    approver1 = seed.create_user(owner_connection, "race-approver-1")
    approver2 = seed.create_user(owner_connection, "race-approver-2")
    plan_id = seed.create_plan(
        owner_connection, environment_id=env_id, author_id=author_id
    )

    event_holder_locked = threading.Event()
    event_release_holder = threading.Event()
    outcomes: list[str] = []
    lock = threading.Lock()

    conn_holder, conn_contender, conn_obs = _acquire_runtime_connections(database, 3)

    pid_holder: int = 0
    pid_contender: int = 0
    try:
        with conn_holder.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_holder = cur.fetchone()[0]
        with conn_contender.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_contender = cur.fetchone()[0]
    except BaseException:
        conn_holder.close()
        conn_contender.close()
        conn_obs.close()
        raise

    def wait_for_backend_blocking(
        observer_conn: psycopg.Connection[Any],
        blocked_pid: int,
        expected_blocker_pid: int,
        timeout: float = 5.0,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with observer_conn.cursor() as cur:
                cur.execute(
                    "SELECT %s = ANY(pg_blocking_pids(%s))",
                    (expected_blocker_pid, blocked_pid),
                )
                row = cur.fetchone()
                if row and row[0]:
                    return True
            time.sleep(0.05)
        return False

    def attempt_holder() -> None:
        try:
            with conn_holder.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            with conn_holder.transaction():
                with conn_holder.cursor() as cur:
                    cur.execute(
                        "SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE",
                        (plan_id,),
                    )
                    row = cur.fetchone()
                    if row and row[0] == "draft":
                        cur.execute(
                            "UPDATE plan SET state = 'validated' WHERE id = %s",
                            (plan_id,),
                        )
                seed.approval(
                    conn_holder, plan_id=plan_id, approver_id=approver1
                )
                event_holder_locked.set()
                if not event_release_holder.wait(timeout=5):
                    raise TimeoutError("timed out waiting to release approval holder")
                with conn_holder.cursor() as cur:
                    cur.execute(
                        "UPDATE plan SET state = 'approved' WHERE id = %s",
                        (plan_id,),
                    )
            with lock:
                outcomes.append("won")
        except psycopg.Error as error:
            with lock:
                outcomes.append(_sqlstate(error) or "error")
        except BaseException as exc:
            with lock:
                outcomes.append(f"exception:{type(exc).__name__}")
        finally:
            with contextlib.suppress(Exception):
                conn_holder.close()

    def attempt_contender() -> None:
        try:
            with conn_contender.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            if not event_holder_locked.wait(timeout=5):
                raise TimeoutError("timed out waiting for approval holder lock")
            seed.approve_plan(conn_contender, plan_id=plan_id, approver_id=approver2)
            with lock:
                outcomes.append("won")
        except psycopg.Error as error:
            with lock:
                outcomes.append(_sqlstate(error) or "error")
        except BaseException as exc:
            with lock:
                outcomes.append(f"exception:{type(exc).__name__}")
        finally:
            with contextlib.suppress(Exception):
                conn_contender.close()

    t1 = threading.Thread(target=attempt_holder)
    t2 = threading.Thread(target=attempt_contender)
    try:
        t1.start()
        t2.start()
        assert event_holder_locked.wait(timeout=5), "holder failed to reach locked state"
        blocked = wait_for_backend_blocking(
            conn_obs, pid_contender, pid_holder, timeout=5.0
        )
        assert blocked, (
            f"contender {pid_contender} was not blocked by holder {pid_holder}"
        )
        event_release_holder.set()
    finally:
        event_release_holder.set()
        t1.join(timeout=10)
        t2.join(timeout=10)
        if t1.is_alive():
            with contextlib.suppress(Exception):
                conn_holder.cancel()
            t1.join(timeout=2)
        if t2.is_alive():
            with contextlib.suppress(Exception):
                conn_contender.cancel()
            t2.join(timeout=2)
        with contextlib.suppress(Exception):
            conn_holder.close()
        with contextlib.suppress(Exception):
            conn_contender.close()
        with contextlib.suppress(Exception):
            conn_obs.close()
        assert not t1.is_alive(), "worker thread 1 did not terminate"
        assert not t2.is_alive(), "worker thread 2 did not terminate"

    assert len(outcomes) == 2
    assert outcomes.count("won") == 1
    # Loser must be 23514 (G06 / plan not validated or approval currency) or 23505
    loser_err = next(o for o in outcomes if o != "won")
    assert loser_err in (CHECK_VIOLATION, UNIQUE_VIOLATION)

    with owner_connection.cursor() as cursor:
        cursor.execute("SELECT state FROM plan WHERE id = %s", (plan_id,))
        assert cursor.fetchone()[0] == "approved"
        cursor.execute(
            "SELECT count(*) FROM approval WHERE plan_id = %s "
            "AND readback_invalidated_at IS NULL",
            (plan_id,),
        )
        assert cursor.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# Serialization of demotion and run insert, both orderings
# ---------------------------------------------------------------------------


def test_prestart_invalidation_versus_concurrent_run_insert(
    database: Any,
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Serialization ensures demotion and run insert never both commit.

    Exercises both orderings using real concurrent threads with explicit synchronization:
    - Order A: Demotion holds row lock first, blocking run insert; demotion commits,
      unblocking run insert which is refused (42501).
    - Order B: Run insert starts and holds FOR SHARE, blocking demotion; run insert
      commits, unblocking demotion which is refused with 23514 ([G03-PLAN-RUN-EXISTS]).
    - Invariant: A validated plan and a run of that plan never coexist.
    """
    def wait_for_backend_blocking(
        observer_conn: psycopg.Connection[Any],
        blocked_pid: int,
        expected_blocker_pid: int,
        timeout: float = 5.0,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with observer_conn.cursor() as cur:
                cur.execute(
                    "SELECT %s = ANY(pg_blocking_pids(%s))",
                    (expected_blocker_pid, blocked_pid),
                )
                row = cur.fetchone()
                if row and row[0]:
                    return True
            time.sleep(0.05)
        return False

    # -----------------------------------------------------------------------
    # Order A: Demotion holds row lock first, blocking run insert
    # -----------------------------------------------------------------------
    author_a, env_a, plan_a, app_a = _setup_approved_plan(owner_connection, "order-A")
    conn_demote_a, conn_run_a, conn_obs_a = _acquire_runtime_connections(database, 3)

    event_demote_locked = threading.Event()
    event_release_demote = threading.Event()
    order_a_results: dict[str, Any] = {}

    pid_demote_a: int = 0
    pid_run_a: int = 0
    try:
        with conn_demote_a.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_demote_a = cur.fetchone()[0]
        with conn_run_a.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_run_a = cur.fetchone()[0]
    except BaseException:
        conn_demote_a.close()
        conn_run_a.close()
        conn_obs_a.close()
        raise

    def worker_demote_a() -> None:
        try:
            with conn_demote_a.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            with conn_demote_a.transaction(), conn_demote_a.cursor() as cur:
                cur.execute(
                    "SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE",
                    (plan_a,),
                )
                cur.execute(
                    "SELECT id FROM approval WHERE plan_id = %s ORDER BY id FOR UPDATE",
                    (plan_a,),
                )
                cur.execute(
                    "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
                    (datetime.now(UTC), app_a),
                )
                event_demote_locked.set()
                if not event_release_demote.wait(timeout=5):
                    raise TimeoutError("timed out waiting to release demote A")
                cur.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_a,))
            order_a_results["demote"] = "committed"
        except BaseException as exc:
            order_a_results["demote"] = exc
        finally:
            with contextlib.suppress(Exception):
                conn_demote_a.close()

    def worker_run_a() -> None:
        try:
            with conn_run_a.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            if not event_demote_locked.wait(timeout=5):
                raise TimeoutError("timed out waiting for demote lock A")
            seed.create_run(
                conn_run_a,
                plan_id=plan_a,
                approval_id=app_a,
                environment_id=env_a,
                submitter_id=author_a,
            )
            order_a_results["run"] = "committed"
        except BaseException as exc:
            order_a_results["run"] = exc
        finally:
            with contextlib.suppress(Exception):
                conn_run_a.close()

    t_demote_a = threading.Thread(target=worker_demote_a)
    t_run_a = threading.Thread(target=worker_run_a)
    try:
        t_demote_a.start()
        t_run_a.start()
        assert event_demote_locked.wait(timeout=5), "demote A failed to lock approval"
        blocked = wait_for_backend_blocking(conn_obs_a, pid_run_a, pid_demote_a, timeout=5.0)
        assert blocked, f"backend run {pid_run_a} was not blocked by demote {pid_demote_a}"
        event_release_demote.set()
    finally:
        event_release_demote.set()
        t_demote_a.join(timeout=10)
        t_run_a.join(timeout=10)
        if t_demote_a.is_alive():
            with contextlib.suppress(Exception):
                conn_demote_a.cancel()
            t_demote_a.join(timeout=2)
        if t_run_a.is_alive():
            with contextlib.suppress(Exception):
                conn_run_a.cancel()
            t_run_a.join(timeout=2)
        with contextlib.suppress(Exception):
            conn_demote_a.close()
        with contextlib.suppress(Exception):
            conn_run_a.close()
        with contextlib.suppress(Exception):
            conn_obs_a.close()
        assert not t_demote_a.is_alive(), "t_demote_a worker thread did not terminate"
        assert not t_run_a.is_alive(), "t_run_a worker thread did not terminate"

    assert order_a_results.get("demote") == "committed"
    assert isinstance(order_a_results.get("run"), psycopg.Error)
    assert _sqlstate(order_a_results["run"]) == CHECK_VIOLATION

    # -----------------------------------------------------------------------
    # Order B: Run insert holds FOR SHARE first, blocking demotion
    # -----------------------------------------------------------------------
    author_b, env_b, plan_b, app_b = _setup_approved_plan(owner_connection, "order-B")
    conn_run_b, conn_demote_b, conn_obs_b = _acquire_runtime_connections(database, 3)

    event_run_inserted = threading.Event()
    event_release_run = threading.Event()
    order_b_results: dict[str, Any] = {}

    pid_run_b: int = 0
    pid_demote_b: int = 0
    try:
        with conn_run_b.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_run_b = cur.fetchone()[0]
        with conn_demote_b.cursor() as cur:
            cur.execute("SELECT pg_backend_pid()")
            pid_demote_b = cur.fetchone()[0]
    except BaseException:
        conn_run_b.close()
        conn_demote_b.close()
        conn_obs_b.close()
        raise

    def worker_run_b() -> None:
        try:
            with conn_run_b.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            with conn_run_b.transaction(), conn_run_b.cursor() as cur:
                cur.execute(
                    "INSERT INTO run (id, plan_id, approval_id, environment_id, "
                    "submitted_by_user_id, is_resume, snapshot_sha256) "
                    "VALUES (gen_random_uuid(), %s, %s, %s, %s, false, %s)",
                    (plan_b, app_b, env_b, author_b, "cd" * 32),
                )
                event_run_inserted.set()
                if not event_release_run.wait(timeout=5):
                    raise TimeoutError("timed out waiting to release run B")
            order_b_results["run"] = "committed"
        except BaseException as exc:
            order_b_results["run"] = exc
        finally:
            with contextlib.suppress(Exception):
                conn_run_b.close()

    def worker_demote_b() -> None:
        try:
            with conn_demote_b.cursor() as cur:
                cur.execute("SET statement_timeout = '5s'")
                cur.execute("SET lock_timeout = '5s'")
            if not event_run_inserted.wait(timeout=5):
                raise TimeoutError("timed out waiting for run insert B")
            with conn_demote_b.transaction(), conn_demote_b.cursor() as cur:
                cur.execute(
                    "SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE",
                    (plan_b,),
                )
                cur.execute(
                    "SELECT id FROM approval WHERE plan_id = %s ORDER BY id FOR UPDATE",
                    (plan_b,),
                )
                cur.execute(
                    "UPDATE approval SET readback_invalidated_at = %s WHERE id = %s",
                    (datetime.now(UTC), app_b),
                )
                cur.execute("UPDATE plan SET state = 'validated' WHERE id = %s", (plan_b,))
            order_b_results["demote"] = "committed"
        except BaseException as exc:
            order_b_results["demote"] = exc
        finally:
            with contextlib.suppress(Exception):
                conn_demote_b.close()

    t_run_b = threading.Thread(target=worker_run_b)
    t_demote_b = threading.Thread(target=worker_demote_b)
    try:
        t_run_b.start()
        t_demote_b.start()
        assert event_run_inserted.wait(timeout=5), "run B failed to insert"
        blocked = wait_for_backend_blocking(conn_obs_b, pid_demote_b, pid_run_b, timeout=5.0)
        assert blocked, f"backend demote {pid_demote_b} was not blocked by run {pid_run_b}"
        event_release_run.set()
    finally:
        event_release_run.set()
        t_run_b.join(timeout=10)
        t_demote_b.join(timeout=10)
        if t_run_b.is_alive():
            with contextlib.suppress(Exception):
                conn_run_b.cancel()
            t_run_b.join(timeout=2)
        if t_demote_b.is_alive():
            with contextlib.suppress(Exception):
                conn_demote_b.cancel()
            t_demote_b.join(timeout=2)
        with contextlib.suppress(Exception):
            conn_run_b.close()
        with contextlib.suppress(Exception):
            conn_demote_b.close()
        with contextlib.suppress(Exception):
            conn_obs_b.close()
        assert not t_run_b.is_alive(), "t_run_b worker thread did not terminate"
        assert not t_demote_b.is_alive(), "t_demote_b worker thread did not terminate"

    assert order_b_results.get("run") == "committed"
    assert isinstance(order_b_results.get("demote"), psycopg.Error)
    assert _sqlstate(order_b_results["demote"]) == CHECK_VIOLATION
    assert "[G03-PLAN-RUN-EXISTS]" in str(order_b_results["demote"])

    # -----------------------------------------------------------------------
    # Invariant: A validated plan and a run of that plan never coexist
    # -----------------------------------------------------------------------
    with owner_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT count(*) FROM plan p
            JOIN run r ON r.plan_id = p.id
            WHERE p.state = 'validated'
            """
        )
        assert cursor.fetchone()[0] == 0


def test_acquire_runtime_connections_partial_failure_cleanup() -> None:
    """Regression: failure on 2nd or 3rd acquisition closes earlier connections."""

    class FakeConn:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    # 1. Failure on 2nd acquisition
    conns_first: list[FakeConn] = []

    class FailingDatabaseSecond:
        def __init__(self) -> None:
            self.call_count = 0

        def connect_runtime(self) -> FakeConn:
            self.call_count += 1
            if self.call_count == 2:
                raise RuntimeError("simulated 2nd connect failure")
            conn = FakeConn()
            conns_first.append(conn)
            return conn

    db_fail2 = FailingDatabaseSecond()
    with pytest.raises(RuntimeError, match="simulated 2nd connect failure"):
        _acquire_runtime_connections(db_fail2, 3)

    assert len(conns_first) == 1
    assert conns_first[0].closed is True

    # 2. Failure on 3rd acquisition
    conns_second: list[FakeConn] = []

    class FailingDatabaseThird:
        def __init__(self) -> None:
            self.call_count = 0

        def connect_runtime(self) -> FakeConn:
            self.call_count += 1
            if self.call_count == 3:
                raise RuntimeError("simulated 3rd connect failure")
            conn = FakeConn()
            conns_second.append(conn)
            return conn

    db_fail3 = FailingDatabaseThird()
    with pytest.raises(RuntimeError, match="simulated 3rd connect failure"):
        _acquire_runtime_connections(db_fail3, 3)

    assert len(conns_second) == 2
    assert conns_second[0].closed is True
    assert conns_second[1].closed is True
