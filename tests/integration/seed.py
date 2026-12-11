"""Row factories for the storage integration tests.

Every factory writes a row that satisfies the real CHECK constraints of the
schema, so a failure in a test points at the behaviour under test and not at an
invalid fixture.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import psycopg

__all__ = [
    "approve_plan",
    "audit_event",
    "cancel_queued_run",
    "create_environment",
    "create_plan",
    "create_project",
    "create_role_row",
    "create_run",
    "create_step",
    "create_user",
    "finish_run",
    "install_run_slot",
    "now",
    "ownership_manifest",
    "plan",
    "start_run",
    "tombstone",
]


def now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return str(uuid.uuid4())


def create_user(connection: psycopg.Connection[Any], username: str) -> str:
    user_id = _new_id()
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO app_user (
                id, username, password_scrypt, is_disabled, created_at, updated_at
            )
            VALUES (%s, %s, %s, false, %s, %s)
            """,
            (user_id, username, "scrypt$stub-not-a-real-hash", now(), now()),
        )
    return user_id


def create_role_row(connection: psycopg.Connection[Any], code: str, role_id: int) -> int:
    """Insert one seeded role row.  The role table carries no server sequence."""

    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO role (id, code) VALUES (%s, %s) RETURNING id",
            (role_id, code),
        )
        return int(cursor.fetchone()[0])


def create_project(connection: psycopg.Connection[Any], name: str) -> str:
    project_id = _new_id()
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO project (id, name, description, created_at) VALUES (%s, %s, %s, %s)",
            (project_id, name, "integration fixture", now()),
        )
    return project_id


def create_environment(
    connection: psycopg.Connection[Any],
    project_id: str,
    *,
    state: str = "ready",
) -> str:
    """Insert one environment row.

    The environment is created in the ``ready`` state: the adopted guard
    contract only accepts a run for a ready, unquarantined and unremoved
    environment, so a fixture that has to submit a run needs a ready
    environment.  A fixture that exercises the refusal of an unknown
    environment asks for ``state="unknown"`` explicitly.
    """

    environment_id = _new_id()
    digest = "sha256:" + "ab" * 32
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO environment (
                id, installation_id, project_id, iam_version, pg_major, iam_digest, pg_digest,
                amd64_manifest_digests, stand_dir, compose_project_name, ports, container_env,
                state, quarantined, fencing_generation, daemon_id, daemon_root_dir,
                docker_context, daemon_rootless, created_at
            ) VALUES (
                %s, %s, %s, '26.3.0', 18, %s, %s,
                %s::jsonb, '/tmp/stand-fixture', 'compose_fixture',
                %s::jsonb, '{}'::jsonb,
                %s, false, 0, 'daemon-fixture', '/tmp/daemon-fixture',
                'default', true, %s
            )
            """,
            (
                environment_id,
                _new_id(),
                project_id,
                digest,
                digest,
                json.dumps({"linux/amd64": digest}),
                json.dumps({"keycloak_http": 8080, "postgres": 5432}),
                state,
                now(),
            ),
        )
    return environment_id


def plan(
    connection: psycopg.Connection[Any],
    *,
    environment_id: str,
    author_id: str,
    state: str = "draft",
    steps: list[dict[str, Any]] | None = None,
) -> str:
    plan_id = _new_id()
    payload = steps if steps is not None else [{"seq": 0, "action": "noop"}]
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO plan (
                id, environment_id, author_id, template_version, steps, state,
                resume_only, created_at
            ) VALUES (%s, %s, %s, 'v1', %s::jsonb, %s, false, %s)
            """,
            (plan_id, environment_id, author_id, json.dumps(payload), state, now()),
        )
    return plan_id


def create_plan(
    connection: psycopg.Connection[Any],
    *,
    environment_id: str,
    author_id: str,
    state: str = "draft",
) -> str:
    return plan(
        connection, environment_id=environment_id, author_id=author_id, state=state
    )


def approval(
    connection: psycopg.Connection[Any],
    *,
    plan_id: str,
    approver_id: str,
    snapshot: dict[str, Any] | None = None,
) -> str:
    approval_id = _new_id()
    payload = snapshot if snapshot is not None else {"steps": [], "template_version": "v1"}
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO approval (
                id, plan_id, approver_id, snapshot, snapshot_sha256, state_fingerprint, decided_at
            ) VALUES (%s, %s, %s, %s::jsonb, %s, 'fingerprint', %s)
            """,
            (
                approval_id,
                plan_id,
                approver_id,
                json.dumps(payload),
                "cd" * 32,
                now(),
            ),
        )
    return approval_id


def approve_plan(
    connection: psycopg.Connection[Any],
    *,
    plan_id: str,
    approver_id: str,
    snapshot: dict[str, Any] | None = None,
) -> str:
    """Insert the approval and move the plan through the accepted chain.

    The plan guard only allows ``draft -> validated -> approved``, and the
    approval insert guard requires a ``validated`` plan.  The draft plan
    is moved to ``validated`` before the approval insert, and the plan is then
    moved to ``approved`` in the same transaction.  An already validated plan
    (such as in reapproval) preserves its state and skips the first transition.
    """

    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT state FROM plan WHERE id = %s FOR NO KEY UPDATE", (plan_id,)
            )
            row = cursor.fetchone()
            current_state = row[0] if row else None
            if current_state == "draft":
                cursor.execute(
                    "UPDATE plan SET state = 'validated' WHERE id = %s", (plan_id,)
                )
        approval_id = approval(
            connection, plan_id=plan_id, approver_id=approver_id, snapshot=snapshot
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE plan SET state = 'approved' WHERE id = %s", (plan_id,)
            )
    return approval_id


def create_run(
    connection: psycopg.Connection[Any],
    *,
    plan_id: str,
    approval_id: str,
    environment_id: str,
    submitter_id: str,
    is_resume: bool = False,
    resume_of_run_id: str | None = None,
    resume_step_subset: Any = None,
    snapshot_sha256: str | None = None,
) -> str:
    """Insert a queued run that satisfies the run-start guard (G08).

    The run carries the snapshot hash of its approval unless the caller
    supplies an explicit one to probe the mismatch refusal.
    """

    run_id = _new_id()
    if snapshot_sha256 is None:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT snapshot_sha256 FROM approval WHERE id = %s", (approval_id,)
            )
            snapshot_sha256 = cursor.fetchone()[0]
    with connection.cursor() as cursor:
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
                None if resume_step_subset is None else json.dumps(resume_step_subset),
                submitter_id,
                environment_id,
            ),
        )
    return run_id


def install_run_slot(
    connection: psycopg.Connection[Any],
    *,
    run_id: str,
    environment_id: str,
) -> int:
    """Install the run slot in the environment and return the new counter.

    Assigning the slot advances the environment fencing counter by one.
    The run takes that value when it starts.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "UPDATE environment SET active_run_id = %s, "
            "fencing_generation = fencing_generation + 1 WHERE id = %s "
            "RETURNING fencing_generation",
            (run_id, environment_id),
        )
        return int(cursor.fetchone()[0])


def start_run(
    connection: psycopg.Connection[Any],
    *,
    run_id: str,
    environment_id: str,
) -> int:
    """Move a queued run to running through the accepted lifecycle.

    The slot is grabbed first and the run then takes the counter of the
    environment slot, so the two counters match during the live execution
    exactly as the contract demands.  Both statements run in **one**
    transaction: the slot may only reference a live run, and the deferred
    commit-time invariant of the environment slot would refuse a committed
    slot that points at a queued run.  The owner identity fields are set
    together, because ``ck_run_identity`` refuses a partial identity.
    """

    with connection.transaction():
        generation = install_run_slot(
            connection, run_id=run_id, environment_id=environment_id
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE run SET state = 'running', fencing_generation = %s, "
                "started_at = %s, finished_at = NULL, outcome = NULL, "
                "owner_host = 'integration-host', owner_pid = 4242, "
                "owner_pid_start_ticks = 1, owner_boot_id = %s, "
                "lease_expires_at = %s, heartbeat_at = %s WHERE id = %s",
                (generation, now(), _new_id(), now(), now(), run_id),
            )
    return generation


def finish_run(
    connection: psycopg.Connection[Any],
    *,
    run_id: str,
    environment_id: str,
    outcome: str = "succeeded",
) -> None:
    """Finish a live run and release the environment slot.

    The run is finished first and the slot is released afterwards, in one
    transaction: the terminal guard reads the environment while the slot is
    still held by the run that is finishing.
    """

    with connection.transaction(), connection.cursor() as cursor:
        cursor.execute(
            "UPDATE run SET state = 'finished', outcome = %s, finished_at = %s "
            "WHERE id = %s",
            (outcome, now(), run_id),
        )
        cursor.execute(
            "UPDATE environment SET active_run_id = NULL WHERE id = %s "
            "AND active_run_id = %s",
            (environment_id, run_id),
        )


def cancel_queued_run(connection: psycopg.Connection[Any], *, run_id: str) -> None:
    """Cancel a queued run that never started.

    The cancellation leaves ``started_at`` NULL: the contract allows a
    never-started cancellation, and the run keeps the counter it was
    inserted with.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "UPDATE run SET state = 'finished', outcome = 'cancelled', "
            "finished_at = %s WHERE id = %s",
            (now(), run_id),
        )


def create_step(
    connection: psycopg.Connection[Any],
    *,
    run_id: str,
    seq: int = 0,
    state: str = "PENDING",
    result: Any = None,
) -> str:
    step_id = _new_id()
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO step (
                id, run_id, seq, adapter_action, args_frozen, state, result, consequences,
                started_at, finished_at
            ) VALUES (%s, %s, %s, 'noop', '{}'::jsonb, %s, %s::jsonb, NULL, NULL, NULL)
            """,
            (
                step_id,
                run_id,
                seq,
                state,
                None if result is None else json.dumps(result),
            ),
        )
    return step_id


def audit_event(
    connection: psycopg.Connection[Any],
    *,
    actor_role: str = "administrator",
    action_code: str = "plan.approved",
    environment_id: str | None = None,
    project_id: str | None = None,
) -> int:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO audit_event (
                occurred_at, actor_user_id, actor_role, action_code, target_type, target_id,
                project_id, environment_id, outcome, detail
            ) VALUES (%s, NULL, %s, %s, 'plan', 'fixture', %s, %s, 'success', '{}'::jsonb)
            RETURNING id
            """,
            (now(), actor_role, action_code, project_id, environment_id),
        )
        return int(cursor.fetchone()[0])


def ownership_manifest(connection: psycopg.Connection[Any], *, environment_id: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO ownership_manifest (
                env_id, captured_at, compose_project, daemon_id, daemon_root_dir,
                docker_context, daemon_rootless, resources
            ) VALUES (%s, %s, 'compose_fixture', 'daemon-fixture', '/tmp/daemon-fixture',
                'default', true, '{}'::jsonb)
            """,
            (environment_id, now()),
        )


def tombstone(connection: psycopg.Connection[Any], *, environment_id: str) -> str:
    tombstone_id = _new_id()
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO tombstone (
                id, environment_id, installation_id, resources, volumes_kept, origin, created_at
            ) VALUES (%s, %s, %s, '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, %s)
            """,
            (tombstone_id, environment_id, _new_id(), now()),
        )
    return tombstone_id
