"""Offline contract tests for the declarative storage metadata."""

from __future__ import annotations

import inspect
import json
import re
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    SmallInteger,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.schema import AddConstraint, CreateIndex, CreateTable

from authsvc.core.ids import new_env_id
from authsvc.storage.base import Base
from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import (
    Approval,
    AppUser,
    Assignment,
    AuditEvent,
    Environment,
    OwnershipManifest,
    Plan,
    Project,
    Role,
    Run,
    SecretRef,
    Session,
    Step,
    Tombstone,
)

FIXTURE_PATH = Path(__file__).parents[1] / "fixtures" / "storage_schema_contract.json"
TABLES = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOMAIN_TABLES = {name: value for name, value in TABLES.items() if name != "alembic_version"}


def _matching_parenthesis(value: str, opening: int) -> int:
    """Return the closing parenthesis matching the supplied opening parenthesis."""
    depth = 0
    quote: str | None = None
    index = opening

    while index < len(value):
        character = value[index]
        if quote is not None:
            if character == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    index += 2
                    continue
                quote = None
            index += 1
            continue

        if character in {"'", '"'}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1

    raise ValueError("unbalanced SQL parentheses")


def _split_sql_list(value: str) -> list[str]:
    """Split a SQL list at top-level commas without losing nested expressions."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None
    index = 0

    while index < len(value):
        character = value[index]
        if quote is not None:
            current.append(character)
            if character == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    current.append(value[index + 1])
                    index += 2
                    continue
                quote = None
            index += 1
            continue

        if character in {"'", '"'}:
            quote = character
            current.append(character)
        elif character == "(":
            depth += 1
            current.append(character)
        elif character == ")":
            depth -= 1
            current.append(character)
        elif character == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(character)
        index += 1

    parts.append("".join(current).strip())
    return [part for part in parts if part]


def _normalized_sql(value: str) -> str:
    """Collapse whitespace outside SQL literals without changing SQL structure."""
    result: list[str] = []
    index = 0
    quote: str | None = None
    pending_space = False

    while index < len(value):
        character = value[index]
        if quote is not None:
            result.append(character)
            if character == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    result.append(value[index + 1])
                    index += 2
                    continue
                quote = None
            index += 1
            continue

        if character in {"'", '"'}:
            if pending_space and result:
                result.append(" ")
            pending_space = False
            quote = character
            result.append(character)
        elif character.isspace():
            pending_space = bool(result)
        else:
            if pending_space and result:
                result.append(" ")
            pending_space = False
            result.append(character)
        index += 1

    return "".join(result)


def _strip_balanced_outer_parentheses(value: str) -> str:
    """Remove one pair only when it encloses the complete SQL expression."""
    if len(value) < 2 or not value.startswith("(") or not value.endswith(")"):
        return value
    if _matching_parenthesis(value, 0) == len(value) - 1:
        return value[1:-1]
    return value


def _check_expressions_match(actual: str, expected: str) -> bool:
    """Compare exact expressions, allowing one redundant whole-expression wrapper."""
    actual_normalized = _normalized_sql(actual)
    expected_normalized = _normalized_sql(expected)
    if actual_normalized == expected_normalized:
        return True
    return _strip_balanced_outer_parentheses(
        actual_normalized
    ) == _strip_balanced_outer_parentheses(expected_normalized)


def _constraint_parts(raw: str) -> tuple[str, str, str]:
    name, remainder = raw.split(" ", 1)
    opening = remainder.index("(")
    closing = _matching_parenthesis(remainder, opening)
    return name, remainder[:opening].strip(), remainder[opening + 1 : closing]


def _index_parts(raw: str) -> tuple[str, bool, list[str], str | None]:
    name, remainder = raw.split(" ", 1)
    unique = remainder.startswith("UNIQUE ")
    if unique:
        remainder = remainder.removeprefix("UNIQUE ").lstrip()

    opening = remainder.index("(")
    closing = _matching_parenthesis(remainder, opening)
    columns = _split_sql_list(remainder[opening + 1 : closing])
    tail = remainder[closing + 1 :].strip()
    predicate = tail.removeprefix("WHERE ").strip() if tail.startswith("WHERE ") else None
    return name, unique, columns, predicate


def _expression_text(expression: Any) -> str:
    if isinstance(expression, Column):
        return expression.name
    return str(expression)


def _expected_server_default(value: Any) -> str:
    """Render the source YAML/JSON scalar as its normative PostgreSQL default."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


@pytest.mark.unit
def test_fixture_contains_full_schema_and_exact_declarative_domain() -> None:
    """The immutable source has 15 tables; Alembic alone is not declarative."""
    assert list(TABLES) == [
        "app_user",
        "role",
        "assignment",
        "session",
        "project",
        "environment",
        "ownership_manifest",
        "tombstone",
        "plan",
        "approval",
        "run",
        "step",
        "audit_event",
        "secret_ref",
        "alembic_version",
    ]
    assert len(TABLES) == 15
    assert TABLES["alembic_version"]["mapped_in_orm"] is False
    assert len(DOMAIN_TABLES) == 14
    assert set(Base.metadata.tables) == set(DOMAIN_TABLES)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_exact_table_and_column_sets(table_name: str, expected: dict[str, Any]) -> None:
    """Each domain table has exactly the source columns in source order."""
    table = Base.metadata.tables[table_name]
    expected_names = [column["n"] for column in expected["columns"]]
    assert [column.name for column in table.columns] == expected_names


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "column"),
    [
        (table_name, column)
        for table_name, expected in sorted(DOMAIN_TABLES.items())
        for column in expected["columns"]
    ],
)
def test_postgresql_types_and_nullability(table_name: str, column: dict[str, Any]) -> None:
    """Columns retain their normative PostgreSQL type and nullability."""
    actual = Base.metadata.tables[table_name].columns[column["n"]]
    expected_type = column["t"]

    type_cases: dict[str, tuple[type[Any], ...]] = {
        "uuid": (PG_UUID,),
        "text": (Text,),
        "boolean": (Boolean,),
        "timestamptz": (DateTime,),
        "smallint": (SmallInteger,),
        "integer": (Integer,),
        "jsonb": (JSONB,),
        "bigint": (BigInteger,),
        "bigserial": (BigInteger,),
    }
    assert isinstance(actual.type, type_cases[expected_type])
    if expected_type == "timestamptz":
        assert actual.type.timezone is True
    if expected_type == "bigserial":
        assert actual.autoincrement is True
    assert actual.nullable is column["null"]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_primary_key_columns_and_explicit_ownership_name(
    table_name: str, expected: dict[str, Any]
) -> None:
    """Primary-key order follows the source, including the composite manifest key."""
    table = Base.metadata.tables[table_name]
    columns = expected["columns"]
    explicitly_ordered = [column for column in columns if "pk_part" in column]
    if explicitly_ordered:
        expected_pk = [
            column["n"] for column in sorted(explicitly_ordered, key=lambda item: item["pk_part"])
        ]
    else:
        expected_pk = [column["n"] for column in columns if column.get("pk")]

    assert [column.name for column in table.primary_key.columns] == expected_pk
    if table_name == "ownership_manifest":
        assert table.primary_key.name == "pk_ownership_manifest"
        pk_constraint = next(
            constraint
            for constraint in expected["constraints"]
            if constraint.startswith("pk_ownership_manifest ")
        )
        name, modifier, columns_text = _constraint_parts(pk_constraint)
        assert name == "pk_ownership_manifest"
        assert modifier == "PRIMARY KEY"
        assert _split_sql_list(columns_text) == ["env_id", "captured_at"]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "column"),
    [
        (table_name, column)
        for table_name, expected in sorted(DOMAIN_TABLES.items())
        for column in expected["columns"]
        if "fk" in column
    ],
)
def test_foreign_key_targets_names_and_on_delete(table_name: str, column: dict[str, Any]) -> None:
    """Every foreign key retains its target and deletion action."""
    match = re.fullmatch(r"([a-z_]+)\(([a-z_]+)\) ON DELETE (CASCADE|RESTRICT)", column["fk"])
    assert match is not None
    target_table, target_column, delete_action = match.groups()

    actual = Base.metadata.tables[table_name].columns[column["n"]]
    foreign_keys = actual.foreign_keys
    assert len(foreign_keys) == 1
    foreign_key = next(iter(foreign_keys))
    assert foreign_key.target_fullname == f"{target_table}.{target_column}"
    assert foreign_key.ondelete == delete_action
    assert foreign_key.name == f"fk_{table_name}_{target_table}"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_named_check_constraints_have_exact_expressions(
    table_name: str, expected: dict[str, Any]
) -> None:
    """Named checks retain the exact expression and predicate structure."""
    table = Base.metadata.tables[table_name]
    actual = {
        constraint.name: constraint
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }
    expected_checks = {
        name: expression
        for raw in expected["constraints"]
        if raw.startswith("ck_")
        for name, modifier, expression in [_constraint_parts(raw)]
        if modifier == "CHECK"
    }

    assert set(actual) == set(expected_checks)
    for name, expression in expected_checks.items():
        assert _check_expressions_match(str(actual[name].sqltext), expression), (
            f"Exact check expression differs for {name}."
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_unique_constraint_names_columns_and_nulls_not_distinct(
    table_name: str, expected: dict[str, Any]
) -> None:
    """Unique constraints retain names, order, and PostgreSQL null semantics."""
    table = Base.metadata.tables[table_name]
    actual = {
        constraint.name: constraint
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    expected_unique: dict[str, tuple[list[str], bool]] = {}

    for raw in expected["constraints"]:
        if not raw.startswith("uq_"):
            continue
        name, modifier, columns_text = _constraint_parts(raw)
        expected_unique[name] = (
            _split_sql_list(columns_text),
            modifier == "UNIQUE NULLS NOT DISTINCT",
        )

    assert set(actual) == set(expected_unique)
    for name, (columns, nulls_not_distinct) in expected_unique.items():
        constraint = actual[name]
        assert list(constraint.columns.keys()) == columns
        actual_nulls_not_distinct = constraint.dialect_options["postgresql"].get(
            "nulls_not_distinct", False
        )
        if nulls_not_distinct:
            assert actual_nulls_not_distinct is True
        else:
            assert actual_nulls_not_distinct in (None, False)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_index_names_columns_order_uniqueness_and_predicates(
    table_name: str, expected: dict[str, Any]
) -> None:
    """Indexes retain names, ordered expressions, uniqueness, and predicates."""
    table = Base.metadata.tables[table_name]
    actual = {index.name: index for index in table.indexes}
    expected_indexes = {
        name: (unique, columns, predicate)
        for name, unique, columns, predicate in (
            _index_parts(raw) for raw in expected.get("indexes", [])
        )
    }

    assert set(actual) == set(expected_indexes)
    for name, (unique, columns, predicate) in expected_indexes.items():
        index = actual[name]
        assert isinstance(index, Index)
        assert index.unique is unique
        assert [_expression_text(expression) for expression in index.expressions] == columns
        actual_predicate = index.dialect_options["postgresql"].get("where")
        if predicate is None:
            assert actual_predicate is None
        else:
            assert actual_predicate is not None
            assert _normalized_sql(str(actual_predicate)) == _normalized_sql(predicate)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("table_name", "expected"),
    sorted(DOMAIN_TABLES.items()),
)
def test_server_defaults_are_exact_and_absent_elsewhere(
    table_name: str, expected: dict[str, Any]
) -> None:
    """Server defaults occur exactly where specified and nowhere else."""
    table = Base.metadata.tables[table_name]
    for column in expected["columns"]:
        actual = table.columns[column["n"]]
        if "default" in column:
            assert actual.server_default is not None
            assert str(actual.server_default.arg) == _expected_server_default(column["default"])
        else:
            assert actual.server_default is None


@pytest.mark.unit
def test_exactly_ten_server_defaults_with_nine_others_and_jsonb_detail() -> None:
    """The audit JSONB default is SQL, while nine unrelated defaults remain exact."""
    defaults = [
        (table_name, column["n"], column["default"])
        for table_name, expected in DOMAIN_TABLES.items()
        for column in expected["columns"]
        if "default" in column
    ]
    assert len(defaults) == 10
    assert len([item for item in defaults if item[0] != "audit_event"]) == 9

    detail = AuditEvent.__table__.columns["detail"]
    assert isinstance(detail.type, JSONB)
    assert detail.server_default is not None
    assert str(detail.server_default.arg) == "'{}'::jsonb"
    assert str(detail.server_default.arg) != "'{}'"


@pytest.mark.unit
def test_role_id_is_plain_smallint_without_serial_sequence_or_default() -> None:
    """Role IDs are manually assigned plain SMALLINT values."""
    role_id = Role.__table__.columns["id"]
    assert isinstance(role_id.type, SmallInteger)
    assert role_id.primary_key is True
    assert role_id.autoincrement is False
    assert role_id.default is None
    assert role_id.server_default is None

    dialect = postgresql.dialect()
    ddl = str(CreateTable(Role.__table__).compile(dialect=dialect))
    assert "id SMALLINT NOT NULL" in ddl
    assert "SERIAL" not in ddl.upper()
    assert "NEXTVAL" not in ddl.upper()
    assert "DEFAULT" not in ddl.upper()


@pytest.mark.unit
def test_audit_event_id_is_bigserial() -> None:
    """Audit events use BIGSERIAL identifiers."""
    audit_id = AuditEvent.__table__.columns["id"]
    assert isinstance(audit_id.type, BigInteger)
    assert audit_id.primary_key is True
    assert audit_id.autoincrement is True

    dialect = postgresql.dialect()
    ddl = str(CreateTable(AuditEvent.__table__).compile(dialect=dialect))
    assert "id BIGSERIAL NOT NULL" in ddl


@pytest.mark.unit
def test_four_partial_unique_indexes_are_indexes_not_unique_constraints() -> None:
    """The four partial uniqueness rules are PostgreSQL unique indexes."""
    expected_names = {
        _index_parts(raw)[0]
        for expected in DOMAIN_TABLES.values()
        for raw in expected.get("indexes", [])
        if raw.startswith("ux_")
    }
    assert expected_names == {
        "ux_plan_approved_per_env",
        "ux_run_active_per_env",
        "ux_run_initial_per_approval",
        "ux_run_initial_per_plan",
    }

    actual = {
        index.name: index
        for table in Base.metadata.tables.values()
        for index in table.indexes
        if index.name in expected_names
    }
    assert set(actual) == expected_names
    for index in actual.values():
        assert isinstance(index, Index)
        assert index.unique is True
        assert index.dialect_options["postgresql"].get("where") is not None

    unique_constraint_names = {
        constraint.name
        for table in Base.metadata.tables.values()
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert expected_names.isdisjoint(unique_constraint_names)


@pytest.mark.unit
def test_descending_and_descending_nulls_first_index_ordering() -> None:
    """Explicit ordering expressions are not lost or normalized away."""
    manifest = OwnershipManifest.__table__.indexes
    manifest_index = next(
        index for index in manifest if index.name == "ix_ownership_manifest_env_time"
    )
    assert [_expression_text(item) for item in manifest_index.expressions] == [
        "env_id",
        "captured_at DESC",
    ]

    run_indexes = Run.__table__.indexes
    submitter = next(index for index in run_indexes if index.name == "ix_run_submitter")
    assert [_expression_text(item) for item in submitter.expressions] == [
        "submitted_by_user_id",
        "started_at DESC NULLS FIRST",
    ]


@pytest.mark.unit
def test_uuid_defaults_are_bound_to_the_correct_factories_and_generate_v4() -> None:
    """SQLAlchemy's context-aware default wrapper delegates to the correct factory."""
    storage_models = [
        AppUser,
        Assignment,
        Session,
        Project,
        Tombstone,
        Plan,
        Approval,
        Run,
        Step,
        SecretRef,
    ]
    for model in storage_models:
        default = model.__table__.columns["id"].default
        assert default is not None
        assert default.is_callable is True
        wrapped = default.arg
        assert callable(wrapped)

        closure = inspect.getclosurevars(wrapped)
        visible = set(closure.nonlocals.values()) | set(closure.globals.values())
        assert new_storage_id in visible

        generated = wrapped(None)
        assert isinstance(generated, UUID)
        assert generated.version == 4

    environment_default = Environment.__table__.columns["id"].default
    assert environment_default is not None
    assert environment_default.is_callable is True
    environment_closure = inspect.getclosurevars(environment_default.arg)
    environment_visible = set(environment_closure.nonlocals.values()) | set(
        environment_closure.globals.values()
    )
    assert new_env_id in environment_visible
    generated_environment_id = environment_default.arg(None)
    assert isinstance(generated_environment_id, UUID)
    assert generated_environment_id.version == 4

    assert OwnershipManifest.__table__.columns["env_id"].default is None


@pytest.mark.unit
def test_forbidden_plaintext_secret_columns_are_absent_everywhere() -> None:
    """No table may reintroduce a forbidden plaintext secret-value column."""
    forbidden = set(DOMAIN_TABLES["secret_ref"]["forbidden_columns"])
    actual = {column.name for table in Base.metadata.tables.values() for column in table.columns}
    assert forbidden.isdisjoint(actual)


@pytest.mark.unit
def test_contract_parsers_preserve_nested_predicate_parentheses() -> None:
    """A WHERE predicate's closing parenthesis cannot close the index column list."""
    name, unique, columns, predicate = _index_parts(
        "ux_run_active_per_env UNIQUE (environment_id) WHERE state IN ('running','reconciling')"
    )
    assert name == "ux_run_active_per_env"
    assert unique is True
    assert columns == ["environment_id"]
    assert predicate == "state IN ('running','reconciling')"

    check_name, modifier, expression = _constraint_parts(
        "ck_run_started_consistency CHECK "
        "((state IN ('running','reconciling') AND started_at IS NOT NULL) "
        "OR (state = 'queued' AND started_at IS NULL))"
    )
    assert check_name == "ck_run_started_consistency"
    assert modifier == "CHECK"
    assert expression == (
        "(state IN ('running','reconciling') AND started_at IS NOT NULL) "
        "OR (state = 'queued' AND started_at IS NULL)"
    )


@pytest.mark.unit
def test_balanced_outer_expression_comparison_preserves_predicate_structure() -> None:
    """Only a redundant wrapper around the complete expression is ignored."""
    expected = "(a AND b) OR (c AND d)"
    assert _check_expressions_match(f"({expected})", expected)
    assert not _check_expressions_match("(a AND b) AND (c AND d)", expected)
    assert not _check_expressions_match("(a AND b) OR (c AND e)", expected)
    assert not _check_expressions_match("(a AND b) OR (c AND d) OR (e AND f)", expected)


@pytest.mark.unit
def test_sql_normalization_is_whitespace_only_and_mutation_sensitive() -> None:
    """Whitespace may vary, but structural parentheses and predicates may not."""
    assert _normalized_sql("a   =  1") == "a = 1"
    assert _normalized_sql("(a) OR (b)") != _normalized_sql("((a) OR (b))")
    assert _normalized_sql("x IN ('a','b')") != _normalized_sql("x IN ('a','c')")


@pytest.mark.unit
def test_every_table_and_index_compiles_with_the_postgresql_dialect_offline() -> None:
    """All declarative PostgreSQL DDL compiles without an engine or database."""
    dialect = postgresql.dialect()
    for table_name, table in Base.metadata.tables.items():
        table_ddl = str(CreateTable(table).compile(dialect=dialect))
        assert table_name in table_ddl
        for index in table.indexes:
            index_ddl = str(CreateIndex(index).compile(dialect=dialect))
            assert index.name in index_ddl


@pytest.mark.unit
def test_environment_run_foreign_key_is_emitted_as_alter_constraint() -> None:
    """The cyclic environment-to-run foreign key is emitted after table creation."""
    environment = Environment.__table__
    constraint = next(
        item
        for item in environment.constraints
        if isinstance(item, ForeignKeyConstraint) and item.name == "fk_environment_run"
    )
    assert constraint.use_alter is True

    dialect = postgresql.dialect()
    create_ddl = str(CreateTable(environment).compile(dialect=dialect))
    assert "fk_environment_run" not in create_ddl
    assert "REFERENCES run" not in create_ddl

    alter_ddl = str(AddConstraint(constraint).compile(dialect=dialect))
    assert "ADD CONSTRAINT fk_environment_run" in alter_ddl
    assert "REFERENCES run (id)" in alter_ddl
    assert "ON DELETE RESTRICT" in alter_ddl
