"""Append-only behaviour of the audit tables, proven against a real cluster.

``audit_event``, ``ownership_manifest`` and ``tombstone`` accept an insert and a
select and nothing else.  The refusal is checked at two levels: the runtime
role has no UPDATE, DELETE or TRUNCATE privilege, and the guard triggers
refuse the same operations even for the table owner.
"""

from __future__ import annotations

from typing import Any

import psycopg
import pytest

from . import seed

pytestmark = pytest.mark.integration_db

INSUFFICIENT_PRIVILEGE = "42501"


def _expect_denied(callable_: Any) -> None:
    with pytest.raises(psycopg.Error) as failure:
        callable_()
    state = getattr(failure.value, "sqlstate", None) or getattr(
        failure.value, "pgcode", None
    )
    assert state == INSUFFICIENT_PRIVILEGE, f"expected SQLSTATE 42501, got {state}"


def test_runtime_may_append_to_the_audit_tables(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The runtime role writes audit rows and reads them back."""

    project_id = seed.create_project(owner_connection, "audit project")
    environment_id = seed.create_environment(owner_connection, project_id)

    with runtime_connection.cursor() as cursor:
        event_id = seed.audit_event(
            runtime_connection, environment_id=environment_id, project_id=project_id
        )
        cursor.execute("SELECT count(*) FROM audit_event WHERE id = %s", (event_id,))
        assert cursor.fetchone()[0] == 1
        seed.ownership_manifest(runtime_connection, environment_id=environment_id)
        cursor.execute(
            "SELECT count(*) FROM ownership_manifest WHERE env_id = %s", (environment_id,)
        )
        assert cursor.fetchone()[0] == 1
        tombstone_id = seed.tombstone(runtime_connection, environment_id=environment_id)
        cursor.execute("SELECT count(*) FROM tombstone WHERE id = %s", (tombstone_id,))
        assert cursor.fetchone()[0] == 1


def test_runtime_cannot_update_or_delete_the_audit_tables(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """UPDATE and DELETE are refused for the runtime role on all three tables."""

    project_id = seed.create_project(owner_connection, "audit immutability project")
    environment_id = seed.create_environment(owner_connection, project_id)

    with runtime_connection.cursor() as cursor:
        event_id = seed.audit_event(
            runtime_connection, environment_id=environment_id, project_id=project_id
        )
        seed.ownership_manifest(runtime_connection, environment_id=environment_id)
        tombstone_id = seed.tombstone(runtime_connection, environment_id=environment_id)

        _expect_denied(
            lambda: cursor.execute(
                "UPDATE audit_event SET outcome = 'tampered' WHERE id = %s", (event_id,)
            )
        )
        _expect_denied(lambda: cursor.execute("DELETE FROM audit_event WHERE id = %s", (event_id,)))
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE ownership_manifest SET resources = '{}'::jsonb WHERE env_id = %s",
                (environment_id,),
            )
        )
        _expect_denied(
            lambda: cursor.execute(
                "DELETE FROM ownership_manifest WHERE env_id = %s", (environment_id,)
            )
        )
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE tombstone SET resources = '{}'::jsonb WHERE id = %s", (tombstone_id,)
            )
        )
        _expect_denied(
            lambda: cursor.execute("DELETE FROM tombstone WHERE id = %s", (tombstone_id,))
        )


def test_runtime_cannot_truncate_the_audit_tables(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """TRUNCATE is refused for the runtime role on all three tables."""

    project_id = seed.create_project(owner_connection, "audit truncate project")
    environment_id = seed.create_environment(owner_connection, project_id)
    with runtime_connection.cursor() as cursor:
        seed.audit_event(runtime_connection, environment_id=environment_id)
        seed.ownership_manifest(runtime_connection, environment_id=environment_id)
        seed.tombstone(runtime_connection, environment_id=environment_id)
        for statement in (
            "TRUNCATE audit_event",
            "TRUNCATE ownership_manifest",
            "TRUNCATE tombstone",
        ):
            _expect_denied(lambda statement=statement: cursor.execute(statement))


def test_the_owner_is_refused_as_well_by_the_guard_triggers(
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The guard triggers refuse the same operations for the table owner."""

    project_id = seed.create_project(owner_connection, "owner guard project")
    environment_id = seed.create_environment(owner_connection, project_id)
    with owner_connection.cursor() as cursor:
        event_id = seed.audit_event(owner_connection, environment_id=environment_id)
        seed.ownership_manifest(owner_connection, environment_id=environment_id)
        tombstone_id = seed.tombstone(owner_connection, environment_id=environment_id)
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE audit_event SET outcome = 'tampered' WHERE id = %s", (event_id,)
            )
        )
        _expect_denied(
            lambda: cursor.execute(
                "DELETE FROM ownership_manifest WHERE env_id = %s", (environment_id,)
            )
        )
        _expect_denied(
            lambda: cursor.execute(
                "DELETE FROM tombstone WHERE id = %s", (tombstone_id,)
            )
        )
        _expect_denied(lambda: cursor.execute("TRUNCATE audit_event"))


def test_the_append_only_privileges_are_absent_for_the_runtime_role(
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The privilege probe agrees with the behavioural tests."""

    with owner_connection.cursor() as cursor:
        for table in ("audit_event", "ownership_manifest", "tombstone"):
            cursor.execute(
                "SELECT has_table_privilege('authsvc_runtime', %s, 'UPDATE'), "
                "has_table_privilege('authsvc_runtime', %s, 'DELETE'), "
                "has_table_privilege('authsvc_runtime', %s, 'TRUNCATE'), "
                "has_table_privilege('authsvc_runtime', %s, 'INSERT'), "
                "has_table_privilege('authsvc_runtime', %s, 'SELECT')",
                (table, table, table, table, table),
            )
            update, delete, truncate, insert, select = cursor.fetchone()
            assert update is False, table
            assert delete is False, table
            assert truncate is False, table
            assert insert is True, table
            assert select is True, table
