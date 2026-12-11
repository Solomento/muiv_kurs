"""The verified pre-state of revision 0002, proven on a real cluster.

The upgrade of the revision may only run against a database whose privileges
are exactly the accepted default state.  This suite proves

* the default pre-state is accepted and the ordinary rights of the owner
  survive the upgrade (``CONNECT``, ``CREATE`` and ``TEMPORARY`` on the
  database, ``USAGE`` and ``CREATE`` on the schema ``public`` through the
  membership in ``pg_database_owner``);
* the materialised form of the default is accepted as well, because the
  stored ACL is normalised and a ``NULL`` ``datacl`` means the default ACL of
  the owner;
* an explicitly restrictive owner ACL, a broadened ``PUBLIC`` ACL, a foreign
  grantee and a grant option are refused *before* the first mutation of the
  revision;
* the round trip restores the normalised default ACL and the effective rights
  of the owner and of ``PUBLIC`` exactly.
"""

from __future__ import annotations

from typing import Any

import pytest
from psycopg import sql

from authsvc.storage.migration import MigrationError, alembic_config, upgrade_to_head

pytestmark = pytest.mark.integration_db

_ACL_QUERY = """
SELECT coalesce(grantee.rolname, 'PUBLIC'),
       coalesce(grantor.rolname, 'PUBLIC'),
       entry.privilege_type,
       entry.is_grantable
FROM (
    SELECT coalesce(
        (SELECT datacl FROM pg_database WHERE datname = current_database()),
        acldefault('d'::"char", (
            SELECT datdba FROM pg_database WHERE datname = current_database()))
    ) AS acl
) AS source,
LATERAL aclexplode(source.acl) AS entry
LEFT JOIN pg_roles grantee ON grantee.oid = entry.grantee
LEFT JOIN pg_roles grantor ON grantor.oid = entry.grantor
"""

_SCHEMA_ACL_QUERY = """
SELECT coalesce(grantee.rolname, 'PUBLIC'),
       coalesce(grantor.rolname, 'PUBLIC'),
       entry.privilege_type,
       entry.is_grantable
FROM (
    SELECT coalesce(
        (SELECT nspacl FROM pg_namespace WHERE nspname = 'public'),
        acldefault('n'::"char", (
            SELECT nspowner FROM pg_namespace WHERE nspname = 'public'))
    ) AS acl
) AS source,
LATERAL aclexplode(source.acl) AS entry
LEFT JOIN pg_roles grantee ON grantee.oid = entry.grantee
LEFT JOIN pg_roles grantor ON grantor.oid = entry.grantor
"""


def _database_acl(connection: Any) -> set[tuple[str, str, str, bool]]:
    with connection.cursor() as cursor:
        cursor.execute(_ACL_QUERY)
        return {
            (str(grantee), str(grantor), str(privilege), bool(grantable))
            for grantee, grantor, privilege, grantable in cursor.fetchall()
        }


def _schema_acl(connection: Any) -> set[tuple[str, str, str, bool]]:
    with connection.cursor() as cursor:
        cursor.execute(_SCHEMA_ACL_QUERY)
        return {
            (str(grantee), str(grantor), str(privilege), bool(grantable))
            for grantee, grantor, privilege, grantable in cursor.fetchall()
        }


def _effective_rights(connection: Any) -> dict[str, bool]:
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT'), "
            "has_database_privilege('public', current_database(), 'CREATE'), "
            "has_database_privilege('public', current_database(), 'TEMP'), "
            "has_schema_privilege('public', 'public', 'USAGE'), "
            "has_schema_privilege('public', 'public', 'CREATE'), "
            "has_database_privilege('authsvc_owner', current_database(), 'CONNECT'), "
            "has_database_privilege('authsvc_owner', current_database(), 'CREATE'), "
            "has_database_privilege('authsvc_owner', current_database(), 'TEMP'), "
            "has_schema_privilege('authsvc_owner', 'public', 'USAGE'), "
            "has_schema_privilege('authsvc_owner', 'public', 'CREATE')"
        )
        rows = cursor.fetchone()
    return {
        "public_database_connect": rows[0],
        "public_database_create": rows[1],
        "public_database_temp": rows[2],
        "public_schema_usage": rows[3],
        "public_schema_create": rows[4],
        "owner_database_connect": rows[5],
        "owner_database_create": rows[6],
        "owner_database_temp": rows[7],
        "owner_schema_usage": rows[8],
        "owner_schema_create": rows[9],
    }


def _owner_rights_survive(connection: Any) -> None:
    rights = _effective_rights(connection)
    assert rights["owner_database_connect"] is True
    assert rights["owner_database_create"] is True
    assert rights["owner_database_temp"] is True
    assert rights["owner_schema_usage"] is True
    assert rights["owner_schema_create"] is True


def test_the_default_pre_state_is_accepted_and_the_owner_rights_survive(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The untouched default is accepted and keeps every ordinary owner right."""

    name = scratch_databases()
    upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection:
        _owner_rights_survive(connection)
        # the owner keeps its ordinary rights in the stored ACL as well, and
        # PUBLIC holds neither the database nor the schema right any more
        acl = _database_acl(connection)
        assert ("authsvc_owner", "authsvc_owner", "CONNECT", False) in acl
        assert ("authsvc_owner", "authsvc_owner", "CREATE", False) in acl
        assert ("authsvc_owner", "authsvc_owner", "TEMPORARY", False) in acl
        assert not any(entry[0] == "PUBLIC" for entry in acl)
        schema_acl = _schema_acl(connection)
        assert not any(entry[0] == "PUBLIC" for entry in schema_acl)


def test_the_materialised_default_is_accepted_as_the_same_state(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A ``NULL`` ``datacl`` and its materialised form are one state.

    The precondition compares the *normalised* ACL, so a database whose
    default was written out explicitly is accepted exactly like the untouched
    default.
    """

    name = scratch_databases()
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name))
        )
        cursor.execute(
            sql.SQL("GRANT CONNECT, TEMPORARY ON DATABASE {} TO PUBLIC").format(
                sql.Identifier(name)
            )
        )
        cursor.execute("SELECT datacl FROM pg_database WHERE datname = %s", (name,))
        assert cursor.fetchone()[0] is not None
    upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection:
        _owner_rights_survive(connection)


def test_the_upgrade_refuses_an_explicitly_restrictive_owner_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """An owner-only ACL is refused instead of being silently replaced.

    A pre-existing ``REVOKE CONNECT`` from the owner is not the default.  The
    upgrade refuses it before it mutates anything; it never replaces the
    revoked right with an explicit grant of its own.
    """

    name = scratch_databases()
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute(
            sql.SQL("REVOKE CONNECT ON DATABASE {} FROM authsvc_owner").format(
                sql.Identifier(name)
            )
        )
        cursor.execute(
            "SELECT count(*) FROM aclexplode("
            "(SELECT datacl FROM pg_database WHERE datname = %s)) "
            "WHERE grantee = (SELECT oid FROM pg_roles WHERE rolname = 'authsvc_owner') "
            "AND privilege_type = 'CONNECT'",
            (name,),
        )
        assert cursor.fetchone()[0] == 0

    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))

    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        # nothing was mutated: the revoked right is still revoked and the
        # revision did not apply
        cursor.execute(
            "SELECT count(*) FROM aclexplode("
            "(SELECT datacl FROM pg_database WHERE datname = current_database())) "
            "WHERE grantee = (SELECT oid FROM pg_roles WHERE rolname = 'authsvc_owner') "
            "AND privilege_type = 'CONNECT'"
        )
        assert cursor.fetchone()[0] == 0
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"


def test_the_upgrade_refuses_a_broadened_public_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A ``CREATE`` for ``PUBLIC`` on the schema is refused."""

    name = scratch_databases()
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute("GRANT CREATE ON SCHEMA public TO PUBLIC")
    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"


def test_the_upgrade_refuses_a_foreign_grantee(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A grantee that is neither the owner nor ``PUBLIC`` is refused."""

    name = scratch_databases()
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO authsvc_runtime").format(
                sql.Identifier(name)
            )
        )
    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"


def test_the_upgrade_refuses_a_grant_option_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A privilege held with the grant option is not the accepted default."""

    name = scratch_databases()
    with database.connect_admin(name) as admin, admin.cursor() as cursor:
        cursor.execute(
            sql.SQL(
                "GRANT CONNECT ON DATABASE {} TO authsvc_owner WITH GRANT OPTION"
            ).format(sql.Identifier(name))
        )
    with pytest.raises(MigrationError):
        upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT version_num FROM alembic_version")
        assert cursor.fetchone()[0] == "0001"


def test_the_round_trip_restores_the_normalised_default_and_the_effective_rights(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The normalised ACL and the effective rights match.

    The normalised ACL of the database and of the schema before the upgrade
    equals the normalised ACL after the downgrade, and the effective rights of
    ``PUBLIC`` and of the owner are the same before and after.
    """

    from alembic import command

    name = scratch_databases()
    with database.connect_owner(name) as connection:
        before_acl = _database_acl(connection)
        before_schema_acl = _schema_acl(connection)
        before_rights = _effective_rights(connection)

    upgrade_to_head(database.owner_settings(name))
    command.downgrade(alembic_config(database.owner_settings(name)), "0001")

    with database.connect_owner(name) as connection:
        assert _database_acl(connection) == before_acl
        assert _schema_acl(connection) == before_schema_acl
        after_rights = _effective_rights(connection)
    assert after_rights == before_rights
    assert before_rights["owner_database_connect"] is True
    assert before_rights["owner_database_create"] is True
    assert before_rights["owner_database_temp"] is True
