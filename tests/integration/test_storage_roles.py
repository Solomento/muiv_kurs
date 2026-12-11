"""Role separation of the storage schema, proven against a real PostgreSQL 18 cluster.

Every negative case here runs as ``authsvc_runtime``: the role that the
application actually uses.  The owner role is never used to make a negative
case pass.  The provisioning cases run as the cluster administrator and prove
that provisioning itself refuses unexpected memberships, normalises attributes
and never leaks a credential or a verifier into the server log.
"""

from __future__ import annotations

import secrets
from typing import Any

import psycopg
import pytest

from authsvc.storage.roles_sql import (
    RoleProvisioningError,
    collect_role_privileges,
    provision_roles,
)

from . import seed

pytestmark = pytest.mark.integration_db

INSUFFICIENT_PRIVILEGE = "42501"


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)


def _expect_denied(callable_: Any) -> str:
    with pytest.raises(psycopg.Error) as failure:
        callable_()
    state = _sqlstate(failure.value)
    assert state == INSUFFICIENT_PRIVILEGE, f"expected SQLSTATE 42501, got {state}"
    return state


def test_runtime_performs_normal_dml_on_mutable_tables(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """The runtime role performs the ordinary DML of the application."""

    user_id = seed.create_user(runtime_connection, "runtime-dml")
    project_id = seed.create_project(runtime_connection, "runtime project")

    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT username FROM app_user WHERE id = %s", (user_id,))
        assert cursor.fetchone()[0] == "runtime-dml"
        cursor.execute("SELECT name FROM project WHERE id = %s", (project_id,))
        assert cursor.fetchone()[0] == "runtime project"

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "UPDATE app_user SET is_disabled = true, updated_at = now() WHERE id = %s",
            (user_id,),
        )
        assert cursor.rowcount == 1


def test_runtime_cannot_create_tables(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """DDL is refused for the runtime role."""

    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("CREATE TABLE runtime_ddl_probe (id integer)")
        )


def test_runtime_cannot_create_a_temporary_table(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """The temporary-table right is revoked from PUBLIC and from the runtime role."""

    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute("CREATE TEMP TABLE runtime_temp_probe (id integer)")
        )


def test_runtime_cannot_assume_the_owner_role(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """The runtime role holds no membership in the owner role."""

    with runtime_connection.cursor() as cursor:
        _expect_denied(lambda: cursor.execute("SET ROLE authsvc_owner"))
        cursor.execute(
            "SELECT pg_has_role('authsvc_runtime', 'authsvc_owner', 'MEMBER')"
        )
        assert cursor.fetchone()[0] is False


def test_public_defaults_are_revoked(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """PUBLIC keeps neither TEMP on the database nor CREATE on the schema."""

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT has_database_privilege('public', current_database(), 'TEMP'), "
            "has_database_privilege('public', current_database(), 'CREATE')"
        )
        public_temp, public_create = cursor.fetchone()
        assert public_temp is False
        assert public_create is False
        cursor.execute(
            "SELECT has_schema_privilege('public', 'public', 'CREATE'), "
            "has_schema_privilege('authsvc_runtime', 'public', 'CREATE')"
        )
        public_schema_create, runtime_schema_create = cursor.fetchone()
        assert public_schema_create is False
        assert runtime_schema_create is False
        cursor.execute(
            "SELECT has_database_privilege('authsvc_runtime', current_database(), 'TEMP')"
        )
        assert cursor.fetchone()[0] is False


def test_sequence_usage_is_granted_but_update_is_not(
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """The runtime role may consume the audit sequence but never change it."""

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            "SELECT has_sequence_privilege("
            "'authsvc_runtime', 'public.audit_event_id_seq', 'USAGE'), "
            "has_sequence_privilege("
            "'authsvc_runtime', 'public.audit_event_id_seq', 'UPDATE'), "
            "has_sequence_privilege("
            "'authsvc_runtime', 'public.audit_event_id_seq', 'SELECT')"
        )
        usage, update, select = cursor.fetchone()
        assert usage is True
        assert update is False
        assert select is False


def test_runtime_cannot_change_a_write_once_column(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The column allowlist keeps the identity columns write-once."""

    user_id = seed.create_user(owner_connection, "write-once-user")
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE app_user SET username = 'renamed' WHERE id = %s", (user_id,)
            )
        )


def test_runtime_cannot_delete_from_an_append_only_table(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Only the assignment table accepts a runtime delete."""

    user_id = seed.create_user(owner_connection, "delete-probe-user")
    with runtime_connection.cursor() as cursor:
        _expect_denied(lambda: cursor.execute("DELETE FROM app_user WHERE id = %s", (user_id,)))


def test_runtime_cannot_update_the_plan_steps(
    runtime_connection: psycopg.Connection[Any],
    owner_connection: psycopg.Connection[Any],
) -> None:
    """plan.steps is outside the runtime update allowlist."""

    user_id = seed.create_user(owner_connection, "plan-steps-author")
    project_id = seed.create_project(owner_connection, "plan steps project")
    environment_id = seed.create_environment(owner_connection, project_id)
    plan_id = seed.create_plan(
        owner_connection, environment_id=environment_id, author_id=user_id
    )
    with runtime_connection.cursor() as cursor:
        _expect_denied(
            lambda: cursor.execute(
                "UPDATE plan SET steps = '[{\"seq\": 1}]'::jsonb WHERE id = %s", (plan_id,)
            )
        )


def test_role_privilege_probe_reports_the_contract(
    owner_connection: psycopg.Connection[Any],
) -> None:
    """The probe records the granted privileges and the refused memberships."""

    report = collect_role_privileges(owner_connection)
    assert report["runtime_is_owner_member"] is False
    assert report["runtime_has_database_temp"] is False
    assert report["runtime_has_database_create"] is False
    assert report["runtime_has_schema_create"] is False
    assert report["runtime_has_schema_usage"] is True
    assert report["runtime_has_sequence_usage"] is True
    assert report["runtime_has_sequence_update"] is False
    assert report["runtime_has_sequence_select"] is False
    assert "audit_event:SELECT" in report["table_grants"]
    assert "audit_event:INSERT" in report["table_grants"]
    assert "audit_event:UPDATE" not in report["table_grants"]
    assert "audit_event:DELETE" not in report["table_grants"]
    assert "app_user:DELETE" not in report["table_grants"]
    assert "app_user:UPDATE" not in report["table_grants"]
    assert "app_user:password_scrypt" in report["column_update_grants"]
    assert "app_user:username" not in report["column_update_grants"]
    assert "plan:steps" not in report["column_update_grants"]
    assert "plan:state" in report["column_update_grants"]
    assert "assignment:DELETE" in report["table_grants"]
    assert "role:SELECT" in report["table_grants"]
    assert "role:UPDATE" not in report["table_grants"]


def test_runtime_role_attributes_are_restricted(
    owner_connection: psycopg.Connection[Any],
) -> None:
    """Both application roles are unprivileged login roles without CREATEROLE."""

    with owner_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolinherit, rolcanlogin
            FROM pg_roles
            WHERE rolname IN ('authsvc_owner', 'authsvc_runtime')
            ORDER BY rolname
            """
        )
        rows = cursor.fetchall()
    assert len(rows) == 2
    for row in rows:
        name, superuser, create_role, create_db, inherit, can_login = row
        assert superuser is False, name
        assert create_role is False, name
        assert create_db is False, name
        assert inherit is False, name
        assert can_login is True, name


def test_the_two_roles_do_not_share_a_credential(
    admin_connection: psycopg.Connection[Any],
) -> None:
    """The owner and the runtime role carry different stored verifiers."""

    with admin_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT rolname, rolpassword
            FROM pg_authid
            WHERE rolname IN ('authsvc_owner', 'authsvc_runtime')
            ORDER BY rolname
            """
        )
        rows = cursor.fetchall()
    assert len(rows) == 2
    verifiers = {row[0]: row[1] for row in rows}
    assert verifiers["authsvc_owner"] != verifiers["authsvc_runtime"]
    assert all(verifier for verifier in verifiers.values())


def test_the_runtime_password_does_not_authenticate_the_owner(
    database: Any,
) -> None:
    """The two roles really carry different passwords, not just different salts.

    A SCRAM verifier comparison alone would pass for two verifiers that were
    salted differently from the same password, so the proof is a real
    cross-password authentication attempt that must fail.
    """

    runtime_password = database.runtime_dsn.split(":", 2)[2].split("@", 1)[0]
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(
            host="127.0.0.1",
            port=database.port,
            dbname=database.database,
            user="authsvc_owner",
            password=runtime_password,
            connect_timeout=10,
        )


def test_provisioning_refuses_a_role_with_an_unexpected_membership(
    database: Any,
) -> None:
    """A pre-existing membership is refused, never silently revoked."""

    with database.connect_admin() as admin:
        with admin.cursor() as cursor:
            cursor.execute(
                "CREATE ROLE probe_bad_member LOGIN REPLICATION NOINHERIT"
            )
            cursor.execute("GRANT pg_write_all_data TO probe_bad_member")
        try:
            with pytest.raises(RoleProvisioningError):
                provision_roles(
                    admin,
                    owner_password=secrets.token_hex(16),
                    runtime_password=secrets.token_hex(16),
                    owner_role="probe_bad_owner",
                    runtime_role="probe_bad_member",
                )
            with admin.cursor() as cursor:
                # the membership and the attribute are untouched by the refusal
                cursor.execute(
                    "SELECT pg_has_role('probe_bad_member', 'pg_write_all_data', 'MEMBER')"
                )
                assert cursor.fetchone()[0] is True
                cursor.execute(
                    "SELECT rolreplication FROM pg_roles WHERE rolname = 'probe_bad_member'"
                )
                assert cursor.fetchone()[0] is True
                # the owner role of the refused provisioning was never created
                cursor.execute(
                    "SELECT count(*) FROM pg_roles WHERE rolname = 'probe_bad_owner'"
                )
                assert cursor.fetchone()[0] == 0
        finally:
            with admin.cursor() as cursor:
                cursor.execute("REVOKE pg_write_all_data FROM probe_bad_member")
                cursor.execute("DROP ROLE probe_bad_member")


def test_provisioning_normalises_pre_existing_role_attributes(
    database: Any,
) -> None:
    """An existing role ends with the exact unprivileged attribute set."""

    with database.connect_admin() as admin:
        with admin.cursor() as cursor:
            cursor.execute(
                "CREATE ROLE probe_attr LOGIN REPLICATION BYPASSRLS NOINHERIT"
            )
        try:
            provision_roles(
                admin,
                owner_password=secrets.token_hex(16),
                runtime_password=secrets.token_hex(16),
                owner_role="probe_attr_owner",
                runtime_role="probe_attr",
            )
            with admin.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT rolsuper, rolcreaterole, rolcreatedb, rolinherit, rolcanlogin,
                           rolreplication, rolbypassrls
                    FROM pg_roles WHERE rolname = 'probe_attr'
                    """
                )
                assert cursor.fetchone() == (False, False, False, False, True, False, False)
                cursor.execute(
                    "SELECT rolconfig FROM pg_roles WHERE rolname = 'probe_attr'"
                )
                assert "pg_catalog, public" in str(cursor.fetchone()[0])
        finally:
            with admin.cursor() as cursor:
                cursor.execute("DROP ROLE probe_attr")
                cursor.execute("DROP ROLE probe_attr_owner")


def test_provisioning_sets_the_statement_log_guard(
    database: Any,
) -> None:
    """The provisioning session never logs a failing credential statement.

    ``log_min_error_statement`` is raised to ``panic`` for the provisioning
    session before any password statement is sent, so even a failing
    ``ALTER ROLE ... PASSWORD`` cannot reach the server log.  The failing
    statement below carries a synthetic marker that is not a credential of
    the fixture.
    """

    marker = f"probe-{secrets.token_hex(12)}"
    with database.connect_admin() as admin:
        with admin.cursor() as cursor:
            cursor.execute("SET log_min_error_statement = 'error'")
        provision_roles(
            admin,
            owner_password=secrets.token_hex(16),
            runtime_password=secrets.token_hex(16),
            owner_role="probe_guard_owner",
            runtime_role="probe_guard_runtime",
        )
        with admin.cursor() as cursor:
            cursor.execute("SHOW log_min_error_statement")
            assert cursor.fetchone()[0] == "panic"
            # a failing credential-bearing statement stays out of the log
            with pytest.raises(psycopg.Error):
                cursor.execute(
                    "ALTER ROLE no_such_probe_role PASSWORD %s", (marker,)
                )
            cursor.execute("SET log_min_error_statement = 'error'")
            cursor.execute("DROP ROLE probe_guard_runtime")
            cursor.execute("DROP ROLE probe_guard_owner")
    assert marker not in database.server_log()


def test_runtime_cannot_run_the_migrations(
    database: Any,
    scratch_database: str,
) -> None:
    """The runtime DSN cannot create the schema, even on an empty database."""

    from authsvc.storage.migration import MigrationError, upgrade_to_head

    with database.connect_admin() as admin, admin.cursor() as cursor:
        cursor.execute(f'GRANT CONNECT ON DATABASE "{scratch_database}" TO authsvc_runtime')

    with pytest.raises(MigrationError):
        upgrade_to_head(database.runtime_settings(scratch_database))

    with database.connect_owner(scratch_database) as owner, owner.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name <> 'alembic_version'"
        )
        assert cursor.fetchone()[0] == 0
