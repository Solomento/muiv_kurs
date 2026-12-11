"""The migration round trip on a private database of the disposable cluster.

The suite proves that revision 0002 can be applied, undone and applied again
on a database of its own, that the downgrade restores exactly the verified
PostgreSQL 18 default ``PUBLIC`` ACL and never widens it, that a pre-existing
restrictive ACL makes the upgrade refuse before any mutation, that a colliding
pre-existing guard function is never overwritten, and that unrelated objects
and ACLs survive the whole round trip untouched.
"""

from __future__ import annotations

import secrets
from typing import Any

import pytest
from psycopg import sql
from sqlalchemy import create_engine

from authsvc.storage.base import Base
from authsvc.storage.migration import (
    MigrationError,
    alembic_config,
    upgrade_to_head,
)

from .schema_oracle import compare_snapshots, snapshot_schema

pytestmark = pytest.mark.integration_db


def _runtime_table_grants(database: Any, name: str) -> set[tuple[str, str]]:
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
            "WHERE grantee = 'authsvc_runtime' AND table_schema = 'public'"
        )
        return set(cursor.fetchall())


def _public_privileges(database: Any, name: str) -> dict[str, bool]:
    """Return the exact PUBLIC privilege set on the database and the schema."""

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT'), "
            "has_database_privilege('public', current_database(), 'CREATE'), "
            "has_database_privilege('public', current_database(), 'TEMP'), "
            "has_schema_privilege('public', 'public', 'USAGE'), "
            "has_schema_privilege('public', 'public', 'CREATE')"
        )
        connect, db_create, db_temp, schema_usage, schema_create = cursor.fetchone()
        cursor.execute(
            "SELECT has_database_privilege('authsvc_runtime', current_database(), 'CONNECT'), "
            "has_database_privilege('authsvc_runtime', current_database(), 'CREATE'), "
            "has_database_privilege('authsvc_runtime', current_database(), 'TEMP'), "
            "has_schema_privilege('authsvc_runtime', 'public', 'CREATE')"
        )
        runtime_connect, runtime_db_create, runtime_temp, runtime_schema_create = (
            cursor.fetchone()
        )
    return {
        "public_database_connect": connect,
        "public_database_create": db_create,
        "public_database_temp": db_temp,
        "public_schema_usage": schema_usage,
        "public_schema_create": schema_create,
        "runtime_connect": runtime_connect,
        "runtime_database_create": runtime_db_create,
        "runtime_temp": runtime_temp,
        "runtime_schema_create": runtime_schema_create,
    }


def test_the_revision_can_be_applied_undone_and_applied_again(
    database: Any,
    scratch_databases: Any,
) -> None:
    """upgrade head -> downgrade grants to 0001 -> upgrade head on a private database."""

    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)
    upgrade_to_head(settings)
    config = alembic_config(settings)

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0004"
        cursor.execute("SELECT count(*) FROM app_user")
        cursor.fetchone()
        # an object that no revision of this project owns, with a pre-existing
        # PUBLIC grant and a pre-existing runtime grant that must survive
        cursor.execute(
            "CREATE TABLE unrelated_probe (id integer PRIMARY KEY, note text)"
        )
        cursor.execute("INSERT INTO unrelated_probe (id, note) VALUES (1, 'keep me')")
        cursor.execute("GRANT SELECT ON unrelated_probe TO PUBLIC")
        cursor.execute("GRANT SELECT ON unrelated_probe TO authsvc_runtime")
        cursor.execute(
            "CREATE FUNCTION unrelated_fn() RETURNS integer "
            "LANGUAGE sql AS $$ SELECT 41 $$"
        )
        cursor.execute("GRANT EXECUTE ON FUNCTION unrelated_fn() TO PUBLIC")

    command.downgrade(config, "0001")
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"
        cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname = 'trg_plan_guard'")
        assert cursor.fetchone()[0] == 0
        cursor.execute(
            "SELECT count(*) FROM pg_proc WHERE proname = 'authsvc_guard_plan'"
        )
        assert cursor.fetchone()[0] == 0
        cursor.execute("SELECT note FROM unrelated_probe WHERE id = 1")
        assert cursor.fetchone()[0] == "keep me"
        # the unrelated object, its PUBLIC grant and its runtime grant survive
        cursor.execute("SELECT unrelated_fn()")
        assert cursor.fetchone()[0] == 41
        cursor.execute("SELECT has_table_privilege('public', 'unrelated_probe', 'SELECT')")
        assert cursor.fetchone()[0] is True
        cursor.execute(
            "SELECT has_table_privilege('authsvc_runtime', 'unrelated_probe', 'SELECT')"
        )
        assert cursor.fetchone()[0] is True
        cursor.execute(
            "SELECT has_function_privilege('public', 'unrelated_fn()', 'EXECUTE')"
        )
        assert cursor.fetchone()[0] is True
        cursor.execute("SELECT count(*) FROM app_user")
        cursor.fetchone()

    upgrade_to_head(settings)
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0004"
        cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname = 'trg_plan_guard'")
        assert cursor.fetchone()[0] == 1
        cursor.execute("SELECT note FROM unrelated_probe WHERE id = 1")
        assert cursor.fetchone()[0] == "keep me"
        cursor.execute(
            "SELECT has_table_privilege('authsvc_runtime', 'unrelated_probe', 'SELECT')"
        )
        assert cursor.fetchone()[0] is True


def _acl_grantee_names(database: Any, name: str) -> dict[str, list[str]]:
    """Return the stored ACL grantee role names of the database and the schema."""

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT coalesce(array_agg(DISTINCT coalesce(r.rolname, 'PUBLIC') "
            "ORDER BY coalesce(r.rolname, 'PUBLIC')), '{}') "
            "FROM aclexplode((SELECT datacl FROM pg_database "
            "WHERE datname = current_database())) acl "
            "LEFT JOIN pg_roles r ON r.oid = acl.grantee"
        )
        database_grantees = list(cursor.fetchone()[0])
        cursor.execute(
            "SELECT coalesce(array_agg(DISTINCT coalesce(r.rolname, 'PUBLIC') "
            "ORDER BY coalesce(r.rolname, 'PUBLIC')), '{}') "
            "FROM aclexplode((SELECT nspacl FROM pg_namespace "
            "WHERE nspname = 'public')) acl "
            "LEFT JOIN pg_roles r ON r.oid = acl.grantee"
        )
        schema_grantees = list(cursor.fetchone()[0])
    return {
        "database": database_grantees,
        "schema": schema_grantees,
    }


def test_the_downgrade_restores_exactly_the_public_defaults(
    database: Any,
    scratch_databases: Any,
) -> None:
    """After the round trip the effective rights equal the pre-upgrade rights.

    The runtime role necessarily inherits ``TEMPORARY`` from the restored
    ``PUBLIC`` database default after the downgrade - it held exactly that
    inherited ``TEMP`` before the upgrade as well, so the honest contract is
    the full pre-upgrade-versus-post-downgrade comparison below: identical
    effective rights for ``PUBLIC`` and for the runtime role, and a stored ACL
    that again carries only the default grantees - no explicit grant of this
    revision, no explicit owner entry, no effective ``CREATE`` anywhere.
    """

    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)

    pre_upgrade_rights = _public_privileges(database, name)
    pre_upgrade_grantees = _acl_grantee_names(database, name)
    assert pre_upgrade_rights["runtime_connect"] is True
    assert pre_upgrade_rights["runtime_temp"] is True
    assert pre_upgrade_rights["runtime_database_create"] is False
    assert pre_upgrade_rights["public_database_create"] is False
    assert pre_upgrade_rights["public_schema_create"] is False
    assert pre_upgrade_grantees["database"] == []
    assert pre_upgrade_grantees["schema"] == ["PUBLIC", "pg_database_owner"]

    upgrade_to_head(settings)
    at_head = _public_privileges(database, name)
    assert at_head["runtime_temp"] is False
    assert at_head["public_database_temp"] is False

    command.downgrade(alembic_config(settings), "0001")

    assert _public_privileges(database, name) == pre_upgrade_rights
    after = _acl_grantee_names(database, name)
    # the schema ACL is exactly the default grantee set again
    assert after["schema"] == ["PUBLIC", "pg_database_owner"]
    # the database ACL carries the default grantees only: the restored PUBLIC
    # entry and the materialised default of the database owner (which the
    # precondition accepts); no explicit runtime grant remains
    assert after["database"] == ["PUBLIC", "authsvc_owner"]
    # no table grant of the revision survives the downgrade
    assert _runtime_table_grants(database, name) == set()


def test_the_downgrade_restores_exactly_the_default_public_acl_entries(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The runtime role has no TEMP of its own after the downgrade.

    ``PUBLIC`` regains the default ``TEMPORARY`` of the database, but the
    runtime role itself holds no explicit grant after the downgrade; the
    effective TEMP it gains is exactly the PUBLIC default and nothing more.
    """

    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)
    upgrade_to_head(settings)
    command.downgrade(alembic_config(settings), "0001")
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM aclexplode("
            "(SELECT datacl FROM pg_database WHERE datname = current_database())) "
            "WHERE grantee = 0 AND privilege_type = 'CREATE'"
        )
        assert cursor.fetchone()[0] == 0
        cursor.execute(
            "SELECT array_agg(privilege_type ORDER BY privilege_type) FROM aclexplode("
            "(SELECT datacl FROM pg_database WHERE datname = current_database())) "
            "WHERE grantee = 0"
        )
        assert list(cursor.fetchone()[0]) == ["CONNECT", "TEMPORARY"]
        cursor.execute(
            "SELECT count(*) FROM aclexplode("
            "(SELECT datacl FROM pg_database WHERE datname = current_database())) "
            "WHERE grantee = (SELECT oid FROM pg_roles WHERE rolname = 'authsvc_runtime')"
        )
        assert cursor.fetchone()[0] == 0


def test_the_upgrade_refuses_a_pre_existing_restrictive_database_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A restrictive pre-state is refused before any mutation of the revision."""

    name = scratch_databases()
    with database.connect_admin() as admin, admin.cursor() as cursor:
        cursor.execute(f'REVOKE CONNECT ON DATABASE "{name}" FROM PUBLIC')
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')"
        )
        assert cursor.fetchone()[0] is False

    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        # revision 0001 ran, revision 0002 refused, and nothing else changed:
        # the restrictive ACL is untouched and no runtime grant was applied
        cursor.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')"
        )
        assert cursor.fetchone()[0] is False
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"
    assert _runtime_table_grants(database, name) == set()


def test_the_upgrade_refuses_a_pre_existing_restrictive_schema_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A restrictive public-schema pre-state is refused the same way."""

    name = scratch_databases()
    # the mutation targets the scratch database, never the postgres database
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        cursor.execute("SELECT has_schema_privilege('public', 'public', 'USAGE')")
        assert cursor.fetchone()[0] is False

    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT has_schema_privilege('public', 'public', 'USAGE')")
        assert cursor.fetchone()[0] is False
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"


def test_a_colliding_pre_existing_function_is_never_overwritten(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A name collision fails the upgrade and leaves the foreign object alone."""

    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)
    config = alembic_config(settings)
    command.upgrade(config, "0001")
    decoy_body = "SELECT 'foreign-body'::text"
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute(
            "CREATE FUNCTION authsvc_guard_plan() RETURNS text "
            f"LANGUAGE sql AS $$ {decoy_body} $$"
        )

    with pytest.raises(MigrationError):
        upgrade_to_head(settings)

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        # the rollback left the conflicting object unchanged and the revision
        # applied no grant and no guard
        cursor.execute(
            "SELECT pg_get_functiondef('authsvc_guard_plan()'::regprocedure)"
        )
        assert decoy_body in cursor.fetchone()[0]
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"
        cursor.execute("SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'trg_%'")
        assert cursor.fetchone()[0] == 0
    assert _runtime_table_grants(database, name) == set()

    # after the collision is resolved by hand the upgrade succeeds
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("DROP FUNCTION authsvc_guard_plan()")
    upgrade_to_head(settings)
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0004"


def test_the_round_trip_survives_braces_and_quotes_in_the_database_name(
    database: Any,
) -> None:
    """A database name with braces and quotes is quoted safely everywhere."""

    from alembic import command

    name = f"authsvc_{'{brace}'}_\"quoted\"_{secrets.token_hex(3)}"
    with database.connect_admin() as admin, admin.cursor() as cursor:
        cursor.execute(
            sql.SQL("CREATE DATABASE {} OWNER authsvc_owner").format(
                sql.Identifier(name)
            )
        )
    try:
        settings = database.owner_settings(name)
        upgrade_to_head(settings)
        config = alembic_config(settings)
        command.downgrade(config, "0001")
        with database.connect_owner(name) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT version_num FROM alembic_version")
            assert cursor.fetchone()[0] == "0001"
        upgrade_to_head(settings)
        with database.connect_owner(name) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT version_num FROM alembic_version")
            assert cursor.fetchone()[0] == "0004"
            after = _public_privileges(database, name)
            assert after["public_database_create"] is False
            assert after["public_schema_create"] is False
    finally:
        with database.connect_admin() as admin, admin.cursor() as cursor:
            cursor.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                (name,),
            )
            cursor.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))


def test_the_migrated_schema_of_the_private_database_matches_the_oracle(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The round trip ends in the same schema as the reference."""

    from alembic import command

    name = scratch_databases()
    reference_name = scratch_databases()
    settings = database.owner_settings(name)
    upgrade_to_head(settings)
    command.downgrade(alembic_config(settings), "0001")
    upgrade_to_head(settings)

    engine = create_engine(database.owner_dsn_for(reference_name), future=True)
    try:
        Base.metadata.create_all(engine)
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            raw.autocommit = True
            reference = snapshot_schema(raw)
    finally:
        engine.dispose()

    with database.connect_owner(name) as connection:
        migrated = snapshot_schema(connection)
    assert compare_snapshots(migrated, reference) == []
