"""The protection oracle against a real PostgreSQL 18 cluster.

The relational schema oracle compares tables, columns, constraints and
indexes - objects the declarative metadata can express.  Revision 0002 also
installs protections the metadata has no representation of: guard functions,
triggers and privileges.  This suite compares those separately, proves that a
database taken through the full round trip carries exactly the protections of
a directly migrated one, and proves that the oracle really detects a dropped
trigger, a rewritten guard body, a disabled trigger, an extra grant and a
broadened PUBLIC privilege - each damaged in a private database and restored
again.
"""

from __future__ import annotations

from typing import Any

import pytest

from authsvc.storage.migration import alembic_config, upgrade_to_head

from .schema_oracle import compare_protections, snapshot_protections

pytestmark = pytest.mark.integration_db


def _migrated_protections(database: Any, name: str) -> dict[str, Any]:
    upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection:
        return snapshot_protections(connection)


def test_the_direct_and_the_round_tripped_protections_are_equal(
    database: Any,
    scratch_databases: Any,
) -> None:
    """0002 -> 0001 -> 0002 leaves exactly the protections of a direct 0002."""

    from alembic import command

    direct = _migrated_protections(database, scratch_databases())

    roundtrip_name = scratch_databases()
    settings = database.owner_settings(roundtrip_name)
    upgrade_to_head(settings)
    command.downgrade(alembic_config(settings), "0001")
    upgrade_to_head(settings)
    with database.connect_owner(roundtrip_name) as connection:
        roundtripped = snapshot_protections(connection)

    differences = compare_protections(roundtripped, direct)
    assert differences == [], differences

    # the snapshot really carries the installed guards, not an empty catalogue
    assert "authsvc_guard_plan" in roundtripped["functions"]
    assert "trg_run_insert_guard" in roundtripped["triggers"]
    assert roundtripped["triggers"]["trg_environment_guard"]["enabled"] == "O"
    assert roundtripped["default_acl"] == []
    assert "PUBLIC:authsvc_owner:CONNECT:NOGRANT" not in roundtripped["database_acl"]
    assert (
        "authsvc_runtime:authsvc_owner:INSERT:NOGRANT"
        in roundtripped["table_grants"]["audit_event"]
    )
    assert "PUBLIC:pg_database_owner:USAGE:NOGRANT" not in roundtripped["schema_acl"]
    # the column level grants are captured with their table and column
    assert "app_user.password_scrypt" in roundtripped["column_grants"]
    assert (
        "authsvc_runtime:authsvc_owner:UPDATE:NOGRANT"
        in roundtripped["column_grants"]["app_user.password_scrypt"]
    )
    # the identity, the owner and the EXECUTE ACL of the guards are captured
    assert "authsvc_guard_plan()" in roundtripped["function_acl"]
    assert roundtripped["function_acl"]["authsvc_guard_plan()"]["owner"] == (
        "authsvc_owner"
    )
    assert (
        "PUBLIC:authsvc_owner:EXECUTE:NOGRANT"
        in roundtripped["function_acl"]["authsvc_guard_plan()"]["acl"]
    )


def test_the_oracle_detects_a_dropped_guard_trigger(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A dropped trigger is reported and the repair restores equality."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("DROP TRIGGER trg_environment_guard ON environment")
        damaged = snapshot_protections(connection)
        assert any(
            "protections.triggers" in line and "trg_environment_guard" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "CREATE TRIGGER trg_environment_guard BEFORE UPDATE ON environment "
                "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_environment()"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_rewritten_guard_function_body(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A guard function that keeps its name but changes its body is drift."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "CREATE OR REPLACE FUNCTION authsvc_refuse_append_only() "
                "RETURNS trigger LANGUAGE plpgsql AS $function$\n"
                "BEGIN\n    RETURN NEW;\nEND;\n$function$\n"
            )
        damaged = snapshot_protections(connection)
        assert any(
            "protections.functions" in line and "authsvc_refuse_append_only" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "CREATE OR REPLACE FUNCTION authsvc_refuse_append_only() "
                "RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\n"
                "AS $function$\nBEGIN\n    RAISE EXCEPTION USING\n"
                "        MESSAGE = 'relation ' || TG_TABLE_NAME || "
                "' is append-only: ' || TG_OP\n            || ' is refused',\n"
                "        ERRCODE = '42501';\nEND;\n$function$\n"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_disabled_guard_trigger(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A disabled trigger keeps its definition but loses its protection."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE run DISABLE TRIGGER trg_run_insert_guard")
        damaged = snapshot_protections(connection)
        assert any(
            "protections.triggers" in line and "trg_run_insert_guard" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE run ENABLE TRIGGER trg_run_insert_guard")
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_an_extra_grant(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A privilege the contract does not grant is reported as drift."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("GRANT DELETE ON app_user TO authsvc_runtime")
        damaged = snapshot_protections(connection)
        assert any(
            "protections.table_grants" in line for line in compare_protections(
                damaged, damaged_reference
            )
        )
        with connection.cursor() as cursor:
            cursor.execute("REVOKE DELETE ON app_user FROM authsvc_runtime")
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_broadened_public_privilege(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A CREATE granted to PUBLIC on the schema is reported as drift."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("GRANT CREATE ON SCHEMA public TO PUBLIC")
        damaged = snapshot_protections(connection)
        assert any(
            "protections.schema_acl" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_new_default_acl_recipient(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A default-privilege grant to a new recipient is reported as drift."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner IN SCHEMA public "
                "GRANT SELECT ON TABLES TO authsvc_runtime"
            )
        damaged = snapshot_protections(connection)
        assert damaged["default_acl"] != damaged_reference["default_acl"]
        assert any(
            "protections.default_acl" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner IN SCHEMA public "
                "REVOKE SELECT ON TABLES FROM authsvc_runtime"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_changed_grant_option(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The same privilege held WITH GRANT OPTION is a different snapshot."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner IN SCHEMA public "
                "GRANT SELECT ON TABLES TO authsvc_runtime"
            )
        without_option = snapshot_protections(connection)
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner IN SCHEMA public "
                "GRANT SELECT ON TABLES TO authsvc_runtime WITH GRANT OPTION"
            )
        with_option = snapshot_protections(connection)
        assert without_option["default_acl"] != with_option["default_acl"]
        assert any(
            "protections.default_acl" in line
            for line in compare_protections(with_option, without_option)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner IN SCHEMA public "
                "REVOKE SELECT ON TABLES FROM authsvc_runtime"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_global_default_acl_entry(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A default-privilege grant without a schema (namespace 0) is drift too."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    damaged_reference = _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner "
                "GRANT SELECT ON TABLES TO PUBLIC"
            )
        damaged = snapshot_protections(connection)
        assert any(
            entry.startswith("GLOBAL:PUBLIC:")
            for entry in damaged["default_acl"]
        )
        assert any(
            "protections.default_acl" in line
            for line in compare_protections(damaged, damaged_reference)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE authsvc_owner "
                "REVOKE SELECT ON TABLES FROM PUBLIC"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_an_extra_column_grant(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A column grant that the contract does not grant is reported as drift."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "GRANT UPDATE (username) ON app_user TO authsvc_runtime"
            )
        damaged = snapshot_protections(connection)
        assert any(
            "protections.column_grants" in line
            for line in compare_protections(damaged, reference)
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "REVOKE UPDATE (username) ON app_user FROM authsvc_runtime"
            )
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_grant_option_on_a_table(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A table privilege held WITH GRANT OPTION is a different snapshot."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    _migrated_protections(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "GRANT SELECT ON app_user TO authsvc_runtime WITH GRANT OPTION"
            )
        damaged = snapshot_protections(connection)
        assert any(
            "protections.table_grants" in line
            for line in compare_protections(damaged, reference)
        )
        with connection.cursor() as cursor:
            cursor.execute("REVOKE GRANT OPTION FOR SELECT ON app_user FROM authsvc_runtime")
        repaired = snapshot_protections(connection)
    assert compare_protections(repaired, reference) == []


def test_the_oracle_detects_a_grant_to_an_unrelated_private_role(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A grantee outside the contract is visible in the snapshot."""

    reference = _migrated_protections(database, scratch_databases())
    scratch = scratch_databases()
    _migrated_protections(database, scratch)
    with database.connect_admin() as admin, admin.cursor() as cursor:
        cursor.execute("CREATE ROLE probe_private_role NOLOGIN")
    try:
        with database.connect_owner(scratch) as connection:
            with connection.cursor() as cursor:
                cursor.execute("GRANT SELECT ON app_user TO probe_private_role")
            damaged = snapshot_protections(connection)
            assert any(
                "protections.table_grants" in line
                for line in compare_protections(damaged, reference)
            )
            assert any(
                "probe_private_role" in entry
                for entry in damaged["table_grants"]["app_user"]
            )
            with connection.cursor() as cursor:
                cursor.execute("REVOKE SELECT ON app_user FROM probe_private_role")
            repaired = snapshot_protections(connection)
        assert compare_protections(repaired, reference) == []
    finally:
        with database.connect_admin() as admin, admin.cursor() as cursor:
            cursor.execute("DROP ROLE probe_private_role")


def test_the_downgrade_leaves_no_runtime_column_grant(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The downgrade removes the column grants of the runtime role."""

    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)
    upgrade_to_head(settings)
    command.downgrade(alembic_config(settings), "0001")
    with database.connect_owner(name) as connection:
        protections = snapshot_protections(connection)
    assert protections["column_grants"] == {}
    assert not any(
        "authsvc_runtime" in entry
        for entries in protections["table_grants"].values()
        for entry in entries
    )
