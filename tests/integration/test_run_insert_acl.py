from __future__ import annotations

import uuid
from typing import Any

import psycopg
import pytest

from authsvc.storage.migration import alembic_config, upgrade_to_head

from . import seed
from .schema_oracle import compare_protections, snapshot_protections

pytestmark = pytest.mark.integration_db

INSUFFICIENT_PRIVILEGE = "42501"

# Immutable list of the columns the runtime role may insert into run
ALLOWED_INSERT_COLUMNS: frozenset[str] = frozenset({
    "id",
    "plan_id",
    "approval_id",
    "is_resume",
    "resume_of_run_id",
    "snapshot_sha256",
    "resume_step_subset",
    "submitted_by_user_id",
    "environment_id",
})

EXCLUDED_INSERT_COLUMNS: frozenset[str] = frozenset({
    "state",
    "outcome",
    "started_at",
    "finished_at",
    "owner_host",
    "owner_pid",
    "owner_pid_start_ticks",
    "owner_boot_id",
    "lease_expires_at",
    "heartbeat_at",
    "fencing_generation",
    "cancellation_requested",
})


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)


def _effective_insert_columns(
    connection: psycopg.Connection[Any],
    role_name: str = "authsvc_runtime",
) -> set[str]:
    query = """
    SELECT a.attname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    WHERE n.nspname = 'public'
      AND c.relname = 'run'
      AND has_column_privilege(%s, 'public.run', a.attname, 'INSERT')
    ORDER BY a.attname;
    """
    with connection.cursor() as cursor:
        cursor.execute(query, (role_name,))
        return {row[0] for row in cursor.fetchall()}


def _has_table_insert_privilege(
    connection: psycopg.Connection[Any],
    role_name: str = "authsvc_runtime",
) -> bool:
    query = "SELECT has_table_privilege(%s, 'public.run', 'INSERT')"
    with connection.cursor() as cursor:
        cursor.execute(query, (role_name,))
        row = cursor.fetchone()
        return bool(row[0]) if row else False


def _setup_approved_context(owner: psycopg.Connection[Any], label: str) -> dict[str, str]:
    author_id = seed.create_user(owner, f"{label}-author-{uuid.uuid4().hex[:8]}")
    approver_id = seed.create_user(owner, f"{label}-approver-{uuid.uuid4().hex[:8]}")
    project_id = seed.create_project(owner, f"{label} project {uuid.uuid4().hex[:8]}")
    environment_id = seed.create_environment(owner, project_id, state="ready")
    plan_id = seed.create_plan(owner, environment_id=environment_id, author_id=author_id)
    approval_id = seed.approve_plan(owner, plan_id=plan_id, approver_id=approver_id)
    with owner.cursor() as cursor:
        cursor.execute("SELECT snapshot_sha256 FROM approval WHERE id = %s", (approval_id,))
        snapshot_sha256 = cursor.fetchone()[0]
    return {
        "author_id": author_id,
        "approver_id": approver_id,
        "project_id": project_id,
        "environment_id": environment_id,
        "plan_id": plan_id,
        "approval_id": approval_id,
        "snapshot_sha256": snapshot_sha256,
    }


def test_exact_effective_insert_rights(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Exact 9 allowed columns, 0 on 12 lifecycle columns. Table-wide absent."""
    assert not _has_table_insert_privilege(owner_connection, "authsvc_runtime"), (
        "Table-wide INSERT on run must be absent for authsvc_runtime"
    )
    assert not _has_table_insert_privilege(runtime_connection, "authsvc_runtime"), (
        "Table-wide INSERT on run must be absent when probed via runtime connection"
    )

    effective_owner_probe = _effective_insert_columns(owner_connection, "authsvc_runtime")
    effective_runtime_probe = _effective_insert_columns(runtime_connection, "authsvc_runtime")

    assert effective_owner_probe == ALLOWED_INSERT_COLUMNS, (
        f"Effective INSERT columns mismatch. Diff: {effective_owner_probe ^ ALLOWED_INSERT_COLUMNS}"
    )
    assert effective_runtime_probe == ALLOWED_INSERT_COLUMNS, (
        "Effective INSERT columns mismatch from runtime. "
        f"Diff: {effective_runtime_probe ^ ALLOWED_INSERT_COLUMNS}"
    )

    diff_columns = effective_owner_probe & EXCLUDED_INSERT_COLUMNS
    assert effective_owner_probe.isdisjoint(EXCLUDED_INSERT_COLUMNS), (
        f"Excluded columns found in effective rights: {diff_columns}"
    )


def test_positive_runtime_insertion_and_stored_defaults(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
) -> None:
    """Valid insertion with allowed fields succeeds and commits defaults."""
    ctx = _setup_approved_context(owner_connection, "obs-b-valid")
    run_id = str(uuid.uuid4())

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO run (
                id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256,
                resume_step_subset, submitted_by_user_id, environment_id
            ) VALUES (%s, %s, %s, false, NULL, %s, NULL, %s, %s)
            """,
            (
                run_id,
                ctx["plan_id"],
                ctx["approval_id"],
                ctx["snapshot_sha256"],
                ctx["author_id"],
                ctx["environment_id"],
            ),
        )

    with runtime_connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT
                state, fencing_generation, cancellation_requested,
                outcome, started_at, finished_at, lease_expires_at, heartbeat_at,
                owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id,
                resume_step_subset
            FROM run WHERE id = %s
            """,
            (run_id,),
        )
        row = cursor.fetchone()
        assert row is not None, "Inserted run row was not found"

        (
            state,
            fencing_gen,
            canc_req,
            outcome,
            started_at,
            finished_at,
            lease_exp,
            hb,
            host,
            pid,
            ticks,
            boot,
            resume_steps,
        ) = row
        assert state == "queued"
        assert fencing_gen == 0
        assert canc_req is False
        assert outcome is None
        assert started_at is None
        assert finished_at is None
        assert lease_exp is None
        assert hb is None
        assert host is None
        assert pid is None
        assert ticks is None
        assert boot is None
        assert resume_steps is None


@pytest.mark.parametrize("col", sorted(EXCLUDED_INSERT_COLUMNS))
@pytest.mark.parametrize("mode", ["default", "null"])
def test_excluded_fields_refused_with_42501(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
    col: str,
    mode: str,
) -> None:
    """Each excluded column is refused with 42501 and does not persist."""
    ctx = _setup_approved_context(owner_connection, f"obs-c-{col}-{mode}")
    run_id = str(uuid.uuid4())

    val_expr = "DEFAULT" if mode == "default" else "NULL"
    insert_sql = f"""
        INSERT INTO run (
            id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256,
            resume_step_subset, submitted_by_user_id, environment_id, {col}
        ) VALUES (%s, %s, %s, false, NULL, %s, NULL, %s, %s, {val_expr})
    """
    params = (
        run_id,
        ctx["plan_id"],
        ctx["approval_id"],
        ctx["snapshot_sha256"],
        ctx["author_id"],
        ctx["environment_id"],
    )

    cursor = runtime_connection.cursor()
    with cursor, pytest.raises(psycopg.Error) as exc_info:
        cursor.execute(insert_sql, params)

    sqlstate = _sqlstate(exc_info.value)
    assert sqlstate == INSUFFICIENT_PRIVILEGE, (
        f"Expected SQLSTATE {INSUFFICIENT_PRIVILEGE} on forbidden column {col} ({mode}), "
        f"got {sqlstate}: {exc_info.value}"
    )

    with runtime_connection.cursor() as cursor:
        cursor.execute("SELECT 1 FROM run WHERE id = %s", (run_id,))
        assert cursor.fetchone() is None, (
            f"Row with id {run_id} must not persist after refused {col} insertion"
        )


@pytest.mark.parametrize(
    ("extra_columns", "extra_values"),
    [
        (
            "state, outcome, started_at, finished_at",
            "'finished', 'succeeded', now(), now()",
        ),
        ("state", "'finished'"),
        ("outcome", "'succeeded'"),
        ("started_at", "now()"),
        ("finished_at", "now()"),
    ],
)
def test_forged_terminal_insertion_refused(
    owner_connection: psycopg.Connection[Any],
    runtime_connection: psycopg.Connection[Any],
    extra_columns: str,
    extra_values: str,
) -> None:
    """Forged terminal run insertion (runtime ACL case) refused with 42501."""
    ctx = _setup_approved_context(owner_connection, "obs-c-terminal")
    run_id = str(uuid.uuid4())

    forged_sql = f"""
        INSERT INTO run (
            id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256,
            resume_step_subset, submitted_by_user_id, environment_id,
            {extra_columns}
        ) VALUES (
            %s, %s, %s, false, NULL, %s, NULL, %s, %s,
            {extra_values}
        )
    """
    params = (
        run_id,
        ctx["plan_id"],
        ctx["approval_id"],
        ctx["snapshot_sha256"],
        ctx["author_id"],
        ctx["environment_id"],
    )

    cursor = runtime_connection.cursor()
    with cursor, pytest.raises(psycopg.Error) as exc_info:
        cursor.execute(forged_sql, params)

    sqlstate = _sqlstate(exc_info.value)
    assert sqlstate == INSUFFICIENT_PRIVILEGE, (
        f"Expected SQLSTATE {INSUFFICIENT_PRIVILEGE} on forged terminal insertion, "
        f"got {sqlstate}: {exc_info.value}"
    )

    with runtime_connection.cursor() as check_cursor:
        check_cursor.execute("SELECT 1 FROM run WHERE id = %s", (run_id,))
        assert check_cursor.fetchone() is None, "Forged terminal run row must not persist"


def test_upgrade_downgrade_roundtrip_acl(
    database: Any,
    scratch_databases: Any,
) -> None:
    """0002 -> downgrade 0001 -> upgrade 0002. Exact partition preserved."""
    from alembic import command

    name = scratch_databases()
    settings = database.owner_settings(name)

    upgrade_to_head(settings)
    with database.connect_owner(name) as owner:
        direct_protections = snapshot_protections(owner)
        direct_effective = _effective_insert_columns(owner, "authsvc_runtime")
    assert direct_effective == ALLOWED_INSERT_COLUMNS

    # Downgrade to 0001 (-1 relative)
    command.downgrade(alembic_config(settings), "0001")
    with database.connect_owner(name) as owner:
        downgraded_protections = snapshot_protections(owner)
        downgraded_effective = _effective_insert_columns(owner, "authsvc_runtime")
        assert not _has_table_insert_privilege(owner, "authsvc_runtime")
        assert downgraded_effective == set(), (
            "No runtime INSERT column grants or effective rights must survive downgrade, "
            f"found: {downgraded_effective}"
        )
        assert downgraded_protections["column_grants"] == {}
        assert not any(
            "authsvc_runtime" in entry
            for entries in downgraded_protections["table_grants"].values()
            for entry in entries
        )

    # Re-upgrade to head (0002)
    upgrade_to_head(settings)
    with database.connect_owner(name) as owner:
        reupgraded_protections = snapshot_protections(owner)
        reupgraded_effective = _effective_insert_columns(owner, "authsvc_runtime")
        assert not _has_table_insert_privilege(owner, "authsvc_runtime")
        assert reupgraded_effective == ALLOWED_INSERT_COLUMNS

    differences = compare_protections(reupgraded_protections, direct_protections)
    assert differences == [], f"Round-trip protections mismatch: {differences}"


@pytest.mark.parametrize("probe_error", [False, True])
def test_positive_control_broad_grant_drift_and_restoration(
    database: Any,
    scratch_databases: Any,
    probe_error: bool,
) -> None:
    """Temporary broad run INSERT grant detected with full rollback restoration."""
    name = scratch_databases()
    settings = database.owner_settings(name)
    upgrade_to_head(settings)

    class _ProbeError(RuntimeError):
        pass

    with database.connect_owner(name) as owner:
        baseline_protections = snapshot_protections(owner)
        baseline_effective = _effective_insert_columns(owner, "authsvc_runtime")
        assert baseline_effective == ALLOWED_INSERT_COLUMNS
        assert not _has_table_insert_privilege(owner, "authsvc_runtime")

        def _run_probe() -> None:
            with owner.transaction():
                with owner.cursor() as cursor:
                    cursor.execute("GRANT INSERT ON public.run TO authsvc_runtime")

                drifted_table_insert = _has_table_insert_privilege(owner, "authsvc_runtime")
                assert drifted_table_insert is True, "Broad table grant must be effective"

                drifted_effective = _effective_insert_columns(owner, "authsvc_runtime")
                all_run_columns = ALLOWED_INSERT_COLUMNS | EXCLUDED_INSERT_COLUMNS
                assert all_run_columns.issubset(drifted_effective), (
                    "Broad table grant must make all run columns effectively writable"
                )

                drifted_protections = snapshot_protections(owner)
                diffs = compare_protections(drifted_protections, baseline_protections)
                assert any("protections.table_grants" in line for line in diffs), (
                    f"Oracle must detect broad table grant drift. Diffs: {diffs}"
                )
                if probe_error:
                    raise _ProbeError("intentional probe failure")
                raise psycopg.Rollback

        if probe_error:
            with pytest.raises(_ProbeError):
                _run_probe()
        else:
            _run_probe()

        restored_protections = snapshot_protections(owner)
        restored_effective = _effective_insert_columns(owner, "authsvc_runtime")
        assert not _has_table_insert_privilege(owner, "authsvc_runtime")
        assert restored_effective == ALLOWED_INSERT_COLUMNS

        differences = compare_protections(restored_protections, baseline_protections)
        assert differences == [], (
            f"State was not perfectly restored after positive control: {differences}"
        )
