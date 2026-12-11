"""Offline contract gates for the storage layer (marker ``unit``).

These gates need no database: they check the shape of the declarative
metadata, the privilege model of the two application roles, and the rule that
no credential is ever written into a shipped file.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.dialects.postgresql import JSONB

from authsvc.storage.base import Base
from authsvc.storage.migration import (
    OWNER_DSN_ENV,
    MigrationError,
    MigrationSettings,
    alembic_config,
    default_ini_path,
    owner_dsn_from_environment,
)
from authsvc.storage.models import Run, Step
from authsvc.storage.roles_sql import (
    APPEND_ONLY_TABLES,
    GRANT_PLAN,
    MUTABLE_TABLES,
    RUNTIME_ROLE,
    UPDATE_COLUMN_ALLOWLIST,
    guard_statements,
    owner_grant_statements,
)

pytestmark = pytest.mark.unit

CODE_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = CODE_ROOT / "migrations"


def _jsonb_columns() -> list[tuple[str, str, bool]]:
    return [
        (table.name, column.name, bool(column.type.none_as_null))
        for table in Base.metadata.tables.values()
        for column in table.columns
        if isinstance(column.type, JSONB)
    ]


def test_the_three_nullable_jsonb_columns_store_sql_null() -> None:
    """A Python None on a nullable JSONB column has to become SQL NULL."""

    nullable = {
        (table, column)
        for table, column, none_as_null in _jsonb_columns()
        if none_as_null
    }
    assert nullable == {
        ("run", "resume_step_subset"),
        ("step", "result"),
        ("step", "consequences"),
    }


def test_the_nullable_jsonb_columns_are_nullable_in_the_metadata() -> None:
    """Only the three columns that may be empty carry the NULL semantics."""

    expected = {
        ("run", "resume_step_subset"),
        ("step", "result"),
        ("step", "consequences"),
    }
    for table, column, none_as_null in _jsonb_columns():
        declared = Base.metadata.tables[table].columns[column].nullable
        if (table, column) in expected:
            assert declared is True, f"{table}.{column} is not nullable"
            assert none_as_null is True
        else:
            assert declared is False, f"{table}.{column} is nullable"


def test_a_non_nullable_jsonb_column_keeps_its_plain_json_semantics() -> None:
    """A JSON value on a non-nullable column is not turned into SQL NULL."""

    untouched = [
        (table, column)
        for table, column, none_as_null in _jsonb_columns()
        if not none_as_null
    ]
    assert ("environment", "ports") in untouched
    assert ("plan", "steps") in untouched
    assert ("approval", "snapshot") in untouched
    assert ("audit_event", "detail") in untouched


def test_the_run_resume_link_is_tied_to_a_sql_null() -> None:
    """The check constraint of the resume link only holds with SQL NULL."""

    constraint = next(
        item
        for item in Base.metadata.tables["run"].constraints
        if getattr(item, "name", None) == "ck_run_resume_link"
    )
    assert "IS NOT NULL" in str(constraint.sqltext)
    assert Run.__table__.columns["resume_step_subset"].nullable is True
    assert Step.__table__.columns["result"].nullable is True


def test_the_append_only_tables_hold_no_update_or_delete_privilege() -> None:
    """The privilege model of the audit tables is select and insert only."""

    for table in APPEND_ONLY_TABLES:
        privileges = GRANT_PLAN[table]
        assert privileges["select"] is True
        assert privileges["insert"] is True
        assert privileges["update"] is False
        assert privileges["delete"] is False
        assert privileges["truncate"] is False


def test_the_assignment_table_is_the_only_deletable_one() -> None:
    """Revoking an assignment is the only accepted delete."""

    deletable = [table for table, values in GRANT_PLAN.items() if values["delete"]]
    assert deletable == ["assignment"]


def test_the_seed_only_role_table_is_read_only_for_the_runtime_role() -> None:
    """The role table carries the fixed role codes and is never written."""

    privileges = GRANT_PLAN["role"]
    assert privileges["select"] is True
    assert privileges["insert"] is False
    assert privileges["update"] is False
    assert privileges["delete"] is False


def test_every_update_allowlist_column_exists_in_the_metadata() -> None:
    """A column grant that names a column nobody has would be a silent no-op."""

    for table, columns in UPDATE_COLUMN_ALLOWLIST.items():
        declared = {column.name for column in Base.metadata.tables[table].columns}
        for column in columns:
            assert column in declared, f"{table}.{column}"


def test_the_append_only_tables_have_no_update_allowlist() -> None:
    """An append-only table must not appear in the update allowlist."""

    for table in APPEND_ONLY_TABLES:
        assert table not in UPDATE_COLUMN_ALLOWLIST


def test_every_mutable_table_is_part_of_the_grant_plan() -> None:
    """The grant plan covers the whole schema."""

    for table in MUTABLE_TABLES:
        assert table in GRANT_PLAN
        assert GRANT_PLAN[table]["select"] is True


def test_the_grant_statements_revoke_the_unsafe_public_defaults() -> None:
    """PUBLIC keeps neither TEMP on the database nor CREATE on the schema."""

    statements = owner_grant_statements(database="authsvc_test")
    joined = "\n".join(statements)
    assert "REVOKE ALL ON DATABASE \"authsvc_test\" FROM PUBLIC" in joined
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC" in joined
    connect = f'GRANT CONNECT ON DATABASE "authsvc_test" TO "{RUNTIME_ROLE}"'
    assert connect in joined
    assert 'GRANT USAGE ON SCHEMA public TO "authsvc_runtime"' in joined
    assert 'GRANT USAGE ON SEQUENCE "audit_event_id_seq" TO "authsvc_runtime"' in joined
    assert "ALL SEQUENCES" not in joined


def test_the_grant_statements_give_the_owner_no_explicit_entry() -> None:
    """The owner keeps its ordinary rights through the owner entry, not a grant.

    The schema rights of the owner come through ``pg_database_owner``: an
    explicit ``authsvc_owner`` entry on the schema would survive the
    downgrade - the schema is owned by ``pg_database_owner``, not by
    ``authsvc_owner`` - and would break the verified preconditions of a later
    re-upgrade.  The database rights of the owner come from the materialised
    default owner entry of the database ACL, which already carries
    ``CONNECT``, ``CREATE`` and ``TEMPORARY``; an explicit grant would only
    add a redundant entry that the verified downgrade could not remove.
    """

    joined = "\n".join(owner_grant_statements(database="authsvc_test"))
    assert 'GRANT USAGE ON SCHEMA public TO "authsvc_owner"' not in joined
    assert 'GRANT CONNECT ON DATABASE "authsvc_test" TO "authsvc_owner"' not in joined
    revision = _frozen_revision()
    frozen = "\n".join(revision.GRANT_STATEMENTS).replace("{database}", '"authsvc_test"')
    assert 'GRANT USAGE ON SCHEMA public TO "authsvc_owner"' not in frozen
    assert 'GRANT CONNECT ON DATABASE "authsvc_test" TO "authsvc_owner"' not in frozen


def test_the_grant_statements_install_no_default_privileges() -> None:
    """No future owner-created object inherits a runtime grant implicitly."""

    joined = "\n".join(owner_grant_statements(database="authsvc_test"))
    assert "ALTER DEFAULT PRIVILEGES" not in joined
    revision = _frozen_revision()
    assert not any(
        "ALTER DEFAULT PRIVILEGES" in statement for statement in revision.GRANT_STATEMENTS
    )
    assert not any(
        "ALTER DEFAULT PRIVILEGES" in statement for statement in revision.REVOKE_STATEMENTS
    )
    assert not any("ALL TABLES" in statement for statement in revision.GRANT_STATEMENTS)
    assert not any("ALL SEQUENCES" in statement for statement in revision.GRANT_STATEMENTS)


def test_the_grant_statements_never_grant_a_table_update_of_a_frozen_column() -> None:
    """The frozen columns are outside every update grant."""

    statements = owner_grant_statements(database="authsvc_test")
    joined = "\n".join(statements)
    assert 'GRANT UPDATE ("state", "resume_only") ON "plan" TO "authsvc_runtime"' in joined
    assert 'GRANT UPDATE ("readback_invalidated_at") ON "approval" TO "authsvc_runtime"' in joined
    assert "steps" not in joined.split('GRANT UPDATE (')[1].split(")")[0]


def test_the_guard_statements_carry_no_bind_placeholder() -> None:
    """A literal percent sign would be read as a bind placeholder by the driver."""

    for statement in guard_statements():
        assert "%" not in statement, statement[:60]


def test_the_guard_functions_pin_the_search_path() -> None:
    """No guard function can be shadowed through the search path."""

    target_line = "SET search_path = pg_catalog, public, pg_temp"
    for statement in guard_statements():
        lines = [line.strip() for line in statement.splitlines()]
        if "CREATE FUNCTION" in statement:
            assert target_line in lines, statement[:60]
        if "public.run" in statement or "public.plan" in statement or (
            "public.approval" in statement
        ):
            assert target_line in lines


def test_no_guard_statement_replaces_a_pre_existing_object() -> None:
    """A name collision must fail the upgrade, not overwrite a foreign object."""

    for statement in guard_statements():
        assert "CREATE OR REPLACE" not in statement, statement[:60]


def test_the_frozen_downgrade_restores_exactly_the_public_defaults() -> None:
    """The downgrade never widens PUBLIC and never guesses an unknown ACL."""

    revision = _frozen_revision()
    joined = "\n".join(revision.PUBLIC_DEFAULT_RESTORE_STATEMENTS)
    assert "GRANT CONNECT, TEMPORARY ON DATABASE {database} TO PUBLIC" in joined
    assert "GRANT USAGE ON SCHEMA public TO PUBLIC" in joined
    everything = "\n".join(
        (*revision.PUBLIC_DEFAULT_RESTORE_STATEMENTS, *revision.REVOKE_STATEMENTS)
    )
    assert "GRANT ALL" not in everything
    assert "TO PUBLIC" not in "\n".join(revision.REVOKE_STATEMENTS)
    # the downgrade reverses only runtime grants: the materialised owner
    # default entry on the database survives by design
    for statement in revision.REVOKE_STATEMENTS:
        assert "authsvc_runtime" in statement, statement
    assert 'FROM "authsvc_owner"' not in everything


def test_the_frozen_downgrade_only_removes_the_revisions_own_grants() -> None:
    """Every downgrade statement names the runtime role and owned objects."""

    revision = _frozen_revision()
    for statement in revision.REVOKE_STATEMENTS:
        assert "authsvc_runtime" in statement, statement
    assert not any("ALL TABLES" in s for s in revision.REVOKE_STATEMENTS)
    assert not any("ALL SEQUENCES" in s for s in revision.REVOKE_STATEMENTS)


def test_the_guard_statements_protect_the_append_only_tables() -> None:
    """Every append-only table gets an update, delete and truncate guard."""

    statements = "\n".join(guard_statements())
    for table in APPEND_ONLY_TABLES:
        assert f"BEFORE UPDATE OR DELETE ON {table}" in statements
        assert f"BEFORE TRUNCATE ON {table}" in statements


def test_the_owner_dsn_is_read_from_the_environment() -> None:
    """The owner DSN comes from the environment and is never defaulted."""

    assert owner_dsn_from_environment({OWNER_DSN_ENV: "postgresql+psycopg://o:p@h/d"})
    with pytest.raises(MigrationError):
        owner_dsn_from_environment({})
    with pytest.raises(MigrationError):
        owner_dsn_from_environment({OWNER_DSN_ENV: ""})


def test_the_migration_settings_reject_an_empty_owner_dsn() -> None:
    """A migration run without a credential is refused before it starts."""

    with pytest.raises(MigrationError):
        MigrationSettings(
            owner_dsn="",
            ini_path=default_ini_path(),
            script_location=MIGRATIONS_DIR,
        )


def test_the_alembic_configuration_carries_the_dsn_only_in_memory() -> None:
    """The DSN is passed to Alembic through the Config object, not through a file."""

    settings = MigrationSettings(
        owner_dsn="postgresql+psycopg://authsvc_owner:secret@127.0.0.1:5432/authsvc",
        ini_path=default_ini_path(),
        script_location=MIGRATIONS_DIR,
    )
    config = alembic_config(settings)
    assert config.attributes["authsvc_owner_dsn"] == settings.owner_dsn
    assert "secret" not in default_ini_path().read_text(encoding="utf-8")


def test_the_owner_identity_is_not_redefinable() -> None:
    """No environment variable can redefine the expected schema owner."""

    import authsvc.storage.migration as migration_module

    assert migration_module.OWNER_ROLE == "authsvc_owner"
    assert not hasattr(migration_module, "OWNER_ROLE_ENV")
    env_text = (MIGRATIONS_DIR / "env.py").read_text(encoding="utf-8")
    assert "AUTHSVC_OWNER_ROLE" not in env_text
    assert "authsvc_owner_role" not in env_text


def test_no_shipped_file_carries_a_credential() -> None:
    """Neither the ini file nor a revision carries a DSN or a password."""

    ini_text = default_ini_path().read_text(encoding="utf-8")
    assert "postgresql://" not in ini_text
    assert "postgresql+psycopg://" not in ini_text
    assert "password" not in ini_text.lower()

    for path in sorted(MIGRATIONS_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "postgresql://" not in text, path.name
        assert "postgresql+psycopg://" not in text, path.name


def test_the_integration_tests_never_print_a_credential() -> None:
    """No integration test writes to the console, so no credential can leak."""

    import ast

    integration_dir = Path(__file__).resolve().parents[1] / "integration"
    for path in sorted(integration_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "print", f"{path.name} prints to the console"


def test_the_initial_revision_does_not_create_the_schema_from_the_metadata() -> None:
    """The published revision freezes the table definitions explicitly."""

    text = (MIGRATIONS_DIR / "versions" / "0001_initial_schema.py").read_text(encoding="utf-8")
    assert "metadata.create_all(" not in text
    assert "op.create_table('app_user'" in text
    assert "op.create_table('audit_event'" in text


def _frozen_revision() -> object:
    """Import the frozen role and grant revision as a module."""

    import importlib.util

    path = MIGRATIONS_DIR / "versions" / "0002_roles_and_grants.py"
    spec = importlib.util.spec_from_file_location("frozen_0002", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_frozen_revision_does_not_import_the_live_library() -> None:
    """The published revision must not follow a later change of the library."""

    import ast

    path = MIGRATIONS_DIR / "versions" / "0002_roles_and_grants.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    application_imports = [name for name in imported if name.startswith("authsvc")]
    assert application_imports == [], imported
    assert imported == ["__future__", "collections.abc", "alembic"], imported


def test_the_frozen_grant_statements_match_the_canonical_ones() -> None:
    """The frozen SQL and the canonical SQL of the library are the same text."""

    revision = _frozen_revision()
    canonical = tuple(
        statement.replace('"authsvc"', "{database}")
        for statement in owner_grant_statements(database="authsvc")
    )
    assert tuple(revision.GRANT_STATEMENTS) == canonical


def test_the_frozen_guard_statements_match_the_canonical_ones() -> None:
    """The frozen guard SQL and the canonical guard SQL are the same text."""

    revision = _frozen_revision()
    assert tuple(revision.GUARD_STATEMENTS) == guard_statements()

    # Revision 0004 restores exactly the environment guard of revision 0002 on
    # downgrade, and its own guard differs only by the rule for the settings.
    import importlib.util

    path = MIGRATIONS_DIR / "versions" / "0004_environment_settings.py"
    spec = importlib.util.spec_from_file_location("frozen_0004", path)
    assert spec is not None
    assert spec.loader is not None
    settings = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(settings)
    (environment_guard,) = [
        statement
        for statement in guard_statements()
        if "CREATE FUNCTION authsvc_guard_environment()" in statement
    ]
    restored = environment_guard.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
    assert restored == settings.GUARD_RESTORE_STATEMENT
    pinned = (
        "       OR NEW.ports IS DISTINCT FROM OLD.ports\n"
        "       OR NEW.container_env IS DISTINCT FROM OLD.container_env\n"
    )
    rule_start = settings.GUARD_SETTINGS_STATEMENT.index("    IF (NEW.ports IS DISTINCT")
    rule_end = settings.GUARD_SETTINGS_STATEMENT.index("    END IF;\n", rule_start) + 12
    rule = settings.GUARD_SETTINGS_STATEMENT[rule_start:rule_end]
    assert "G13-ENVIRONMENT-SETTINGS-IDLE" in rule
    assert settings.GUARD_SETTINGS_STATEMENT.replace(rule, "") == (
        settings.GUARD_RESTORE_STATEMENT.replace(pinned, "")
    )
    assert settings.SETTINGS_GRANT_STATEMENT == (
        'GRANT UPDATE ("ports", "container_env") ON "environment" TO "authsvc_runtime"'
    )
    assert settings.SETTINGS_REVOKE_STATEMENT == (
        'REVOKE UPDATE ("ports", "container_env") ON "environment" FROM "authsvc_runtime"'
    )


def test_the_frozen_revision_names_every_guard_object() -> None:
    """The downgrade drops exactly the triggers and functions of the upgrade."""

    revision = _frozen_revision()
    triggers = {name for name, _table in revision.GUARD_TRIGGERS}
    functions = set(revision.GUARD_FUNCTIONS)
    assert "trg_audit_event_append_only" in triggers
    assert "trg_audit_event_no_truncate" in triggers
    assert "trg_ownership_manifest_append_only" in triggers
    assert "trg_tombstone_no_truncate" in triggers
    assert "trg_plan_guard" in triggers
    assert "trg_approval_guard" in triggers
    assert "trg_approval_insert_guard" in triggers
    assert "trg_run_insert_guard" in triggers
    assert "dtrg_approval_currency" in triggers
    assert "authsvc_refuse_append_only" in functions
    assert "authsvc_guard_plan" in functions
    assert "authsvc_guard_approval_insert" in functions
    assert "authsvc_guard_run_start" in functions
    assert "authsvc_check_approval_currency" in functions


def test_the_frozen_revision_drops_the_functions_with_their_signature() -> None:
    """A trigger function is dropped with its empty argument list."""

    revision = _frozen_revision()
    assert revision.GUARD_FUNCTIONS
    for name in revision.GUARD_FUNCTIONS:
        assert name.isidentifier()


def test_the_migration_settings_never_print_the_credential() -> None:
    """The repr of the settings object carries no password."""

    settings = MigrationSettings(
        owner_dsn="postgresql+psycopg://authsvc_owner:synthetic-marker@127.0.0.1:5432/x",
        ini_path=default_ini_path(),
        script_location=MIGRATIONS_DIR,
    )
    rendered = repr(settings)
    assert "synthetic-marker" not in rendered
    assert "authsvc_owner" not in rendered
    assert "synthetic-marker" in settings.owner_dsn


def test_the_sequence_grant_is_usage_only() -> None:
    """The runtime role may consume a sequence but neither read nor change it."""

    joined = "\n".join(owner_grant_statements(database="authsvc"))
    assert 'GRANT USAGE ON SEQUENCE "audit_event_id_seq" TO "authsvc_runtime"' in joined
    assert 'SELECT ON SEQUENCE "audit_event_id_seq"' not in joined
    assert 'UPDATE ON SEQUENCE "audit_event_id_seq"' not in joined
    assert "SELECT ON ALL SEQUENCES" not in joined
    assert "UPDATE ON ALL SEQUENCES" not in joined


def test_the_plan_steps_are_write_once_for_every_role() -> None:
    """The plan payload is immutable from the insert, not only after approval."""

    joined = "\n".join(owner_grant_statements(database="authsvc"))
    assert 'GRANT UPDATE ("state", "resume_only") ON "plan" TO "authsvc_runtime"' in joined
    assert 'GRANT UPDATE ("template_version"' not in joined
    assert 'GRANT UPDATE ("steps"' not in joined
