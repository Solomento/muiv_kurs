"""The schema oracle against a real PostgreSQL 18 cluster.

The oracle compares two schemas object by object: the schema the frozen
migration produced and the schema the declarative metadata produces.  It also
proves that the oracle really detects drift: the schema is damaged on purpose
in a private database, the difference is reported, and the damage is repaired
again.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import create_engine

from authsvc.storage.base import Base
from authsvc.storage.migration import upgrade_to_head

from .schema_oracle import compare_snapshots, snapshot_schema

pytestmark = pytest.mark.integration_db


def _reference_snapshot(database: Any, name: str) -> dict[str, Any]:
    """Build the reference schema from the declarative metadata."""

    engine = create_engine(database.owner_dsn_for(name), future=True)
    try:
        Base.metadata.create_all(engine)
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            raw.autocommit = True
            return snapshot_schema(raw)
    finally:
        engine.dispose()


def _migrated_snapshot(database: Any, name: str) -> dict[str, Any]:
    """Migrate a private database with the frozen revision and snapshot it."""

    upgrade_to_head(database.owner_settings(name))
    with database.connect_owner(name) as connection:
        return snapshot_schema(connection)


def test_the_migrated_schema_equals_the_metadata_schema(
    database: Any,
    scratch_databases: Any,
) -> None:
    """Every table, column, key, check and index is compared one by one."""

    reference = _reference_snapshot(database, scratch_databases())
    migrated = _migrated_snapshot(database, scratch_databases())
    differences = compare_snapshots(migrated, reference)
    assert differences == [], differences
    assert len(reference) == 14
    assert "audit_event" in migrated
    assert migrated["audit_event"]["primary_key"] == ["id"]
    assert migrated["run"]["foreign_keys"]["fk_run_environment"]["on_delete"] == "RESTRICT"
    assert "ck_plan_steps" in migrated["plan"]["checks"]


def test_the_oracle_detects_a_dropped_check_constraint(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A removed check constraint is reported for the table that lost it."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE app_user DROP CONSTRAINT ck_app_user_times")
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any(
            "app_user.checks" in line and "ck_app_user_times" in line
            for line in differences
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER TABLE app_user ADD CONSTRAINT ck_app_user_times "
                "CHECK (updated_at >= created_at)"
            )
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []


def test_the_oracle_detects_a_changed_check_expression(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A check constraint that keeps its name but changes its expression is drift."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE step DROP CONSTRAINT ck_step_seq")
            cursor.execute("ALTER TABLE step ADD CONSTRAINT ck_step_seq CHECK (seq > 0)")
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any("step.checks" in line and "ck_step_seq" in line for line in differences)
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE step DROP CONSTRAINT ck_step_seq")
            cursor.execute("ALTER TABLE step ADD CONSTRAINT ck_step_seq CHECK (seq >= 0)")
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []


def test_the_oracle_detects_a_changed_column_type(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A column that changes its type is drift even when its name stays."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE project ALTER COLUMN description TYPE varchar(50)")
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any("project.columns" in line and "description" in line for line in differences)
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE project ALTER COLUMN description TYPE text")
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []


def test_the_oracle_detects_a_dropped_index(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A missing index is reported for the table that lost it."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("DROP INDEX ix_project_name")
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any("project.indexes" in line and "ix_project_name" in line for line in differences)
        with connection.cursor() as cursor:
            cursor.execute("CREATE INDEX ix_project_name ON project (name)")
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []


def test_the_oracle_detects_a_changed_partial_index_predicate(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The predicate of a partial unique index belongs to the comparison."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("DROP INDEX ux_plan_approved_per_env")
            cursor.execute(
                "CREATE UNIQUE INDEX ux_plan_approved_per_env ON plan (environment_id) "
                "WHERE state = 'validated'"
            )
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any(
            "plan.indexes" in line and "ux_plan_approved_per_env" in line
            for line in differences
        )
        with connection.cursor() as cursor:
            cursor.execute("DROP INDEX ux_plan_approved_per_env")
            cursor.execute(
                "CREATE UNIQUE INDEX ux_plan_approved_per_env ON plan (environment_id) "
                "WHERE state = 'approved'"
            )
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []


def test_the_oracle_detects_a_changed_foreign_key_action(
    database: Any,
    scratch_databases: Any,
) -> None:
    """The delete action of a foreign key belongs to the comparison."""

    scratch = scratch_databases()
    reference = _reference_snapshot(database, scratch_databases())
    _migrated_snapshot(database, scratch)
    with database.connect_owner(scratch) as connection:
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE session DROP CONSTRAINT fk_session_app_user")
            cursor.execute(
                "ALTER TABLE session ADD CONSTRAINT fk_session_app_user "
                "FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE RESTRICT"
            )
        damaged = snapshot_schema(connection)
        differences = compare_snapshots(damaged, reference)
        assert any(
            "session.foreign_keys" in line and "fk_session_app_user" in line
            for line in differences
        )
        with connection.cursor() as cursor:
            cursor.execute("ALTER TABLE session DROP CONSTRAINT fk_session_app_user")
            cursor.execute(
                "ALTER TABLE session ADD CONSTRAINT fk_session_app_user "
                "FOREIGN KEY (user_id) REFERENCES app_user (id) ON DELETE CASCADE"
            )
        repaired = snapshot_schema(connection)
    assert compare_snapshots(repaired, reference) == []
