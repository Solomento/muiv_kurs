"""Backup, restore, sanitized SQL export, and catalog/data verification.

Separates administrative maintenance (pg_dump/pg_restore with sha256 manifest
and isolated scratch database provisioning) from runtime portable sanitized SQL
export (runtime engine only, sensitive credentials never fetched or exposed).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import tempfile
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql
from sqlalchemy import Engine, make_url

from authsvc.core.errors import AuthSvcError

__all__ = [
    "DOMAIN_TABLES",
    "PG_BIN_DIR",
    "BackupManifest",
    "DatabaseBackupManager",
    "ExportManifest",
    "RestoreVerificationReport",
    "SchemaDataComparisonResult",
]

PG_BIN_DIR = Path("/usr/lib/postgresql/18/bin")


# All 14 domain tables in topological order respecting foreign keys
def order_runs_for_restore(rows: list) -> list:
    """Insert each resume ancestor before its child for the immediate self-FK."""
    pending = {row[0]: row for row in rows}
    emitted = set()
    result = []
    while pending:
        ready = [row for row in pending.values() if row[4] is None or row[4] in emitted]
        if not ready:
            raise AuthSvcError("Invalid or missing run resume dependency in export")
        for row in sorted(ready, key=lambda item: str(item[0])):
            result.append(row)
            emitted.add(row[0])
            del pending[row[0]]
    return result


DOMAIN_TABLES: tuple[str, ...] = (
    "role",
    "app_user",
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
    "assignment",
)


def _connect_psycopg(dsn: str, dbname: str | None = None) -> psycopg.Connection[Any]:
    """Establish a direct psycopg connection safely without interpolating passwords."""
    url = make_url(dsn)
    return psycopg.connect(
        host=url.host or "localhost",
        port=url.port or 5432,
        dbname=dbname if dbname is not None else (url.database or "postgres"),
        user=url.username or "postgres",
        password=url.password or "",
        autocommit=True,
        connect_timeout=10,
    )


@dataclass(frozen=True, slots=True)
class BackupManifest:
    """Metadata manifest of an administrative custom-format backup."""

    database_name: str
    archive_file: str
    archive_sha256: str
    archive_bytes: int
    created_at: str
    format: str
    tables: tuple[str, ...]
    snapshot_id: str | None = None
    table_row_counts: dict[str, int] = field(default_factory=dict)
    table_fingerprints: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "database_name": self.database_name,
                "archive_file": self.archive_file,
                "archive_sha256": self.archive_sha256,
                "archive_bytes": self.archive_bytes,
                "created_at": self.created_at,
                "format": self.format,
                "tables": list(self.tables),
                "snapshot_id": self.snapshot_id,
                "table_row_counts": self.table_row_counts,
                "table_fingerprints": self.table_fingerprints,
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, data: str) -> BackupManifest:
        payload = json.loads(data)
        return cls(
            database_name=payload["database_name"],
            archive_file=payload["archive_file"],
            archive_sha256=payload["archive_sha256"],
            archive_bytes=payload["archive_bytes"],
            created_at=payload["created_at"],
            format=payload["format"],
            tables=tuple(payload.get("tables", [])),
            snapshot_id=payload.get("snapshot_id"),
            table_row_counts=payload.get("table_row_counts", {}),
            table_fingerprints=payload.get("table_fingerprints", {}),
        )


@dataclass(frozen=True, slots=True)
class ExportManifest:
    """Metadata manifest of a runtime sanitized SQL export."""

    export_file: str
    export_sha256: str
    export_bytes: int
    created_at: str
    sanitized: bool
    table_row_counts: dict[str, int]
    table_fingerprints: dict[str, str]
    reconciliation_required: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "export_file": self.export_file,
                "export_sha256": self.export_sha256,
                "export_bytes": self.export_bytes,
                "created_at": self.created_at,
                "sanitized": self.sanitized,
                "table_row_counts": self.table_row_counts,
                "table_fingerprints": self.table_fingerprints,
                "reconciliation_required": self.reconciliation_required,
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, data: str) -> ExportManifest:
        payload = json.loads(data)
        return cls(
            export_file=payload["export_file"],
            export_sha256=payload["export_sha256"],
            export_bytes=payload["export_bytes"],
            created_at=payload["created_at"],
            sanitized=payload.get("sanitized", True),
            table_row_counts=payload.get("table_row_counts", {}),
            table_fingerprints=payload.get("table_fingerprints", {}),
            reconciliation_required=payload.get("reconciliation_required", ""),
        )


@dataclass(frozen=True, slots=True)
class RestoreVerificationReport:
    """Outcome of a verified scratch database restore."""

    scratch_database: str
    restored_from: str
    verified_sha256: str
    restored_at: str
    exit_code: int
    reconciliation_required: str


@dataclass(frozen=True, slots=True)
class SchemaDataComparisonResult:
    """Catalog-level structural and deterministic row-level equivalence result."""

    equivalent: bool
    sanitized_mode: bool
    discrepancies: tuple[str, ...]
    table_row_counts: dict[str, int]


class DatabaseBackupManager:
    """Manager for administrative backup/restore and runtime sanitized SQL export."""

    def __init__(self, *, pg_bin_dir: Path | None = None) -> None:
        self._pg_bin = pg_bin_dir if pg_bin_dir is not None else PG_BIN_DIR

    def _pg_cmd(self, binary: str) -> str:
        full = self._pg_bin / binary
        if full.is_file() and os.access(full, os.X_OK):
            return str(full)
        return binary

    @staticmethod
    def _write_pgpass(entries: list[tuple[str, int, str, str, str]]) -> Path:
        """Write a temporary pgpass file with mode 0600 and proper escaping."""
        for h, _, d, u, p in entries:
            for val, name in ((h, "host"), (d, "db"), (u, "user"), (p, "password")):
                if "\r" in val or "\n" in val:
                    raise AuthSvcError(f"pgpass {name} field cannot contain newlines")

        path = None
        try:
            with tempfile.NamedTemporaryFile("w", delete=False, prefix="pgpass_") as temp_file:
                path = Path(temp_file.name)
                path.chmod(0o600)
                for host, port, db, user, password in entries:

                    def _esc(val: str) -> str:
                        return val.replace("\\", "\\\\").replace(":", "\\:")

                    temp_file.write(
                        f"{_esc(host)}:{port}:{_esc(db)}:{_esc(user)}:{_esc(password)}\n"
                    )
                temp_file.flush()
        except BaseException:
            if path is not None:
                with suppress(BaseException):
                    path.unlink(missing_ok=True)
            raise
        return path

    def create_admin_backup(
        self,
        *,
        output_file: Path,
        database_name: str,
        owner_dsn: str,
        owner_role: str = "authsvc_owner",
    ) -> BackupManifest:
        """Create an administrative custom-format pg_dump archive and sha256 manifest."""
        output_file = output_file.resolve()
        if output_file.exists():
            raise AuthSvcError(f"Output backup file already exists: {output_file.name}")
        manifest_path = output_file.with_name(f"{output_file.name}.manifest.json")
        if manifest_path.exists():
            raise AuthSvcError(f"Output manifest file already exists: {manifest_path.name}")

        url = make_url(owner_dsn)
        host = url.host or "localhost"
        port = int(url.port) if url.port is not None else 5432
        user = url.username or owner_role
        password = url.password or ""
        dsn_db = url.database or database_name

        if dsn_db != database_name:
            raise AuthSvcError(
                f"Target database name '{database_name}' does not match DSN '{dsn_db}'"
            )

        output_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_output = output_file.with_name(f".tmp.{secrets.token_hex(8)}.{output_file.name}")
        tmp_manifest = manifest_path.with_name(f".tmp.{secrets.token_hex(8)}.{manifest_path.name}")

        table_counts: dict[str, int] = {}
        table_fps: dict[str, str] = {}
        snapshot_id: str | None = None

        with _connect_psycopg(owner_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT current_user, session_user, current_database(), "
                "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)"
            )
            c_user, s_user, c_db, is_super = cur.fetchone()
            if c_user != owner_role or s_user != owner_role or is_super:
                raise AuthSvcError("Administrative backup requires the non-superuser owner role")
            if c_db != database_name:
                raise AuthSvcError(f"Connected to database '{c_db}', expected '{database_name}'")

            cur.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur.execute("SELECT pg_export_snapshot()")
            snapshot_id = cur.fetchone()[0]

            for tbl in DOMAIN_TABLES:
                cur.execute(sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier(tbl)))
                cnt = cur.fetchone()[0]
                table_counts[tbl] = cnt
                cur.execute(
                    sql.SQL(
                        "SELECT md5(COALESCE(string_agg(t::text, ',' ORDER BY t::text), '')) "
                        "FROM {} AS t"
                    ).format(sql.Identifier(tbl))
                )
                table_fps[tbl] = cur.fetchone()[0]

            pgpass_path = self._write_pgpass([(host, port, database_name, user, password)])
            try:
                env = {
                    "PATH": f"{self._pg_bin}:{os.environ.get('PATH', '')}",
                    "PGPASSFILE": str(pgpass_path),
                }
                argv = [
                    self._pg_cmd("pg_dump"),
                    "-h",
                    host,
                    "-p",
                    str(port),
                    "-U",
                    user,
                    "-d",
                    database_name,
                    "--snapshot",
                    snapshot_id,
                    "-F",
                    "c",
                    "-f",
                    str(tmp_output),
                ]
                proc = subprocess.run(
                    argv,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if proc.returncode != 0:
                    raise AuthSvcError(f"pg_dump failed with exit code {proc.returncode}")
            finally:
                with suppress(BaseException):
                    pgpass_path.unlink(missing_ok=True)
            cur.execute("COMMIT")

        try:
            tmp_output.chmod(0o600)
            data = tmp_output.read_bytes()
            sha256_hash = hashlib.sha256(data).hexdigest()
            manifest = BackupManifest(
                database_name=database_name,
                archive_file=output_file.name,
                archive_sha256=sha256_hash,
                archive_bytes=len(data),
                created_at=datetime.now(UTC).isoformat(),
                format="custom",
                tables=DOMAIN_TABLES,
                snapshot_id=snapshot_id,
                table_row_counts=table_counts,
                table_fingerprints=table_fps,
            )
            tmp_manifest.write_text(manifest.to_json(), encoding="utf-8")
            tmp_output.replace(output_file)
            tmp_manifest.replace(manifest_path)
        finally:
            with suppress(BaseException):
                tmp_output.unlink(missing_ok=True)
            with suppress(BaseException):
                tmp_manifest.unlink(missing_ok=True)

        return manifest

    def restore_admin_backup(
        self,
        *,
        backup_file: Path,
        target_scratch_db: str,
        admin_dsn: str,
        owner_role: str = "authsvc_owner",
        expected_manifest: BackupManifest | None = None,
    ) -> RestoreVerificationReport:
        """Restore admin backup into a newly created scratch database after hash check."""
        backup_file = backup_file.resolve()
        if not backup_file.is_file():
            raise AuthSvcError(f"Backup file not found: {backup_file}")

        if not target_scratch_db or not target_scratch_db.isidentifier():
            raise AuthSvcError(f"Invalid target scratch database name: '{target_scratch_db}'")

        manifest = expected_manifest
        if manifest is None:
            sidecar = backup_file.with_name(f"{backup_file.name}.manifest.json")
            if not sidecar.is_file():
                raise AuthSvcError(
                    "Expected manifest or valid sidecar manifest is required for restore"
                )
            try:
                manifest = BackupManifest.from_json(sidecar.read_text(encoding="utf-8"))
            except Exception as exc:
                raise AuthSvcError(f"Malformed sidecar manifest: {exc}") from exc

        actual_bytes = backup_file.read_bytes()
        actual_hash = hashlib.sha256(actual_bytes).hexdigest()
        if manifest.archive_sha256 != actual_hash:
            raise AuthSvcError(
                f"Checksum mismatch: expected {manifest.archive_sha256}, got {actual_hash}"
            )
        if manifest.database_name == target_scratch_db:
            raise AuthSvcError("Target scratch database cannot equal source database name")

        admin_url = make_url(admin_dsn)
        admin_host = admin_url.host or "localhost"
        admin_port = int(admin_url.port) if admin_url.port is not None else 5432
        admin_user = admin_url.username or "authsvc_bootstrap"
        admin_password = admin_url.password or ""

        with _connect_psycopg(admin_dsn, dbname="postgres") as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM pg_database WHERE datname = %s",
                (target_scratch_db,),
            )
            if cur.fetchone() is not None:
                raise AuthSvcError(f"Target scratch database '{target_scratch_db}' already exists")

        scratch_created = False
        try:
            with _connect_psycopg(admin_dsn, dbname="postgres") as conn, conn.cursor() as cur:
                cur.execute(
                    sql.SQL("CREATE DATABASE {} OWNER {}").format(
                        sql.Identifier(target_scratch_db),
                        sql.Identifier(owner_role),
                    )
                )
            scratch_created = True

            pgpass_path = self._write_pgpass(
                [
                    (admin_host, admin_port, target_scratch_db, admin_user, admin_password),
                ]
            )
            try:
                env = {
                    "PATH": f"{self._pg_bin}:{os.environ.get('PATH', '')}",
                    "PGPASSFILE": str(pgpass_path),
                }
                argv = [
                    self._pg_cmd("pg_restore"),
                    "-h",
                    admin_host,
                    "-p",
                    str(admin_port),
                    "-U",
                    admin_user,
                    "-d",
                    target_scratch_db,
                    "--single-transaction",
                    "--exit-on-error",
                    str(backup_file),
                ]
                proc = subprocess.run(
                    argv,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                if proc.returncode != 0:
                    raise AuthSvcError(f"pg_restore failed with exit code {proc.returncode}")
            finally:
                with suppress(BaseException):
                    pgpass_path.unlink(missing_ok=True)
        except BaseException:
            if scratch_created:
                with (
                    suppress(BaseException),
                    _connect_psycopg(admin_dsn, dbname="postgres") as conn,
                    conn.cursor() as cur,
                ):
                    cur.execute(
                        sql.SQL(
                            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                            "WHERE datname = %s AND pid <> pg_backend_pid()"
                        ),
                        (target_scratch_db,),
                    )
                    cur.execute(
                        sql.SQL("DROP DATABASE IF EXISTS {}").format(
                            sql.Identifier(target_scratch_db)
                        )
                    )
            raise

        return RestoreVerificationReport(
            scratch_database=target_scratch_db,
            restored_from=backup_file.name,
            verified_sha256=actual_hash,
            restored_at=datetime.now(UTC).isoformat(),
            exit_code=0,
            reconciliation_required=(
                "G4 Docker-resource external reconciliation required; "
                "external resources not automatically adopted"
            ),
        )

    def export_sanitized_sql(
        self,
        *,
        output_file: Path,
        runtime_engine: Engine,
        runtime_role: str = "authsvc_runtime",
    ) -> ExportManifest:
        """Export portable sanitized SQL using ONLY runtime engine privileges.

        Sensitive fields password_scrypt and session.token_hash are NEVER fetched.
        All domain tables are exported in a single REPEATABLE READ snapshot.
        """
        output_file = output_file.resolve()
        if output_file.exists():
            raise AuthSvcError(f"Output export file already exists: {output_file.name}")
        manifest_path = output_file.with_name(f"{output_file.name}.manifest.json")
        if manifest_path.exists():
            raise AuthSvcError(f"Output manifest file already exists: {manifest_path.name}")

        output_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_output = output_file.with_name(f".tmp.{secrets.token_hex(8)}.{output_file.name}")
        tmp_manifest = manifest_path.with_name(f".tmp.{secrets.token_hex(8)}.{manifest_path.name}")

        lines: list[str] = [
            "-- AuthSvc Portable Sanitized SQL Export",
            f"-- Exported at: {datetime.now(UTC).isoformat()}",
            "-- Role: authsvc_runtime (sanitized)",
            "-- Prerequisite: Target must be a fresh database initialized with migrations applied",
            "BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED;",
            "SET CONSTRAINTS ALL DEFERRED;",
            "",
        ]

        row_counts: dict[str, int] = {}
        table_fps: dict[str, str] = {}
        env_active_runs: list[tuple[UUID, UUID]] = []

        def _quote_val(v: Any) -> str:
            if v is None:
                return "NULL"
            if isinstance(v, bool):
                return "TRUE" if v else "FALSE"
            if isinstance(v, (int, float)):
                return str(v)
            if isinstance(v, UUID):
                return f"'{v}'::uuid"
            if isinstance(v, datetime):
                return f"'{v.isoformat()}'::timestamptz"
            if isinstance(v, (dict, list)):
                escaped = json.dumps(v).replace("'", "''")
                return f"'{escaped}'::jsonb"
            escaped = str(v).replace("'", "''")
            return f"'{escaped}'"

        with runtime_engine.connect() as conn:
            trans = conn.begin()
            conn.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            current_user = conn.exec_driver_sql("SELECT current_user").scalar()
            if current_user != runtime_role:
                raise AuthSvcError("Export requires the runtime database role")
            try:
                # 1. role (DO NOTHING on conflict to respect immutable role trigger)
                role_rows = conn.exec_driver_sql("SELECT id, code FROM role ORDER BY id").fetchall()
                row_counts["role"] = len(role_rows)
                table_fps["role"] = hashlib.sha256(str(role_rows).encode()).hexdigest()
                for r in role_rows:
                    lines.append(
                        f"INSERT INTO role (id, code) VALUES "
                        f"({_quote_val(r[0])}, {_quote_val(r[1])}) "
                        f"ON CONFLICT (id) DO NOTHING;"
                    )
                lines.append("")

                # 2. app_user (sanitized password_scrypt, is_disabled=True)
                user_rows = conn.exec_driver_sql(
                    "SELECT id, username, 'scrypt$sanitized$disabled' AS password_scrypt, "
                    "true AS is_disabled, created_at, updated_at "
                    "FROM app_user ORDER BY created_at, id"
                ).fetchall()
                row_counts["app_user"] = len(user_rows)
                table_fps["app_user"] = hashlib.sha256(str(user_rows).encode()).hexdigest()
                cols_user = "id, username, password_scrypt, is_disabled, created_at, updated_at"
                for r in user_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO app_user ({cols_user}) VALUES ({vals});")
                lines.append("")

                # 3. project
                proj_rows = conn.exec_driver_sql(
                    "SELECT id, name, description, created_at, archived_at "
                    "FROM project ORDER BY created_at, id"
                ).fetchall()
                row_counts["project"] = len(proj_rows)
                table_fps["project"] = hashlib.sha256(str(proj_rows).encode()).hexdigest()
                cols_proj = "id, name, description, created_at, archived_at"
                for r in proj_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO project ({cols_proj}) VALUES ({vals});")
                lines.append("")

                # 4. environment (active_run_id deferred to avoid cyclic non-deferrable FK)
                env_rows = conn.exec_driver_sql(
                    "SELECT id, installation_id, project_id, iam_version, pg_major, iam_digest, "
                    "pg_digest, amd64_manifest_digests, stand_dir, compose_project_name, ports, "
                    "container_env, state, quarantined, fencing_generation, active_run_id, "
                    "daemon_id, daemon_root_dir, docker_context, daemon_rootless, created_at, "
                    "removed_at FROM environment ORDER BY created_at, id"
                ).fetchall()
                row_counts["environment"] = len(env_rows)
                table_fps["environment"] = hashlib.sha256(str(env_rows).encode()).hexdigest()
                cols_env = (
                    "id, installation_id, project_id, iam_version, pg_major, iam_digest, "
                    "pg_digest, amd64_manifest_digests, stand_dir, compose_project_name, ports, "
                    "container_env, state, quarantined, fencing_generation, active_run_id, "
                    "daemon_id, daemon_root_dir, docker_context, daemon_rootless, created_at, "
                    "removed_at"
                )
                for r in env_rows:
                    r_list = list(r)
                    if r_list[15] is not None:  # active_run_id
                        env_active_runs.append((r_list[0], r_list[15]))
                        r_list[15] = None  # Insert as NULL first
                    vals = ", ".join(_quote_val(v) for v in r_list)
                    lines.append(f"INSERT INTO environment ({cols_env}) VALUES ({vals});")
                lines.append("")

                # 5. ownership_manifest
                om_rows = conn.exec_driver_sql(
                    "SELECT env_id, captured_at, compose_project, daemon_id, daemon_root_dir, "
                    "docker_context, daemon_rootless, resources "
                    "FROM ownership_manifest ORDER BY captured_at, env_id"
                ).fetchall()
                row_counts["ownership_manifest"] = len(om_rows)
                table_fps["ownership_manifest"] = hashlib.sha256(str(om_rows).encode()).hexdigest()
                cols_om = (
                    "env_id, captured_at, compose_project, daemon_id, daemon_root_dir, "
                    "docker_context, daemon_rootless, resources"
                )
                for r in om_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO ownership_manifest ({cols_om}) VALUES ({vals});")
                lines.append("")

                # 6. tombstone
                tomb_rows = conn.exec_driver_sql(
                    "SELECT id, environment_id, installation_id, resources, volumes_kept, "
                    "origin, created_at FROM tombstone ORDER BY created_at, id"
                ).fetchall()
                row_counts["tombstone"] = len(tomb_rows)
                table_fps["tombstone"] = hashlib.sha256(str(tomb_rows).encode()).hexdigest()
                cols_tomb = (
                    "id, environment_id, installation_id, resources, volumes_kept, "
                    "origin, created_at"
                )
                for r in tomb_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO tombstone ({cols_tomb}) VALUES ({vals});")
                lines.append("")

                # 7. plan
                plan_rows = conn.exec_driver_sql(
                    "SELECT id, environment_id, author_id, template_version, steps, state, "
                    "resume_only, created_at FROM plan ORDER BY created_at, id"
                ).fetchall()
                row_counts["plan"] = len(plan_rows)
                table_fps["plan"] = hashlib.sha256(str(plan_rows).encode()).hexdigest()
                cols_plan = (
                    "id, environment_id, author_id, template_version, steps, state, "
                    "resume_only, created_at"
                )
                for r in plan_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO plan ({cols_plan}) VALUES ({vals});")
                lines.append("")

                # 8. approval
                appr_rows = conn.exec_driver_sql(
                    "SELECT id, plan_id, approver_id, snapshot, snapshot_sha256, "
                    "state_fingerprint, decided_at, readback_invalidated_at "
                    "FROM approval ORDER BY decided_at, id"
                ).fetchall()
                row_counts["approval"] = len(appr_rows)
                table_fps["approval"] = hashlib.sha256(str(appr_rows).encode()).hexdigest()
                cols_appr = (
                    "id, plan_id, approver_id, snapshot, snapshot_sha256, "
                    "state_fingerprint, decided_at, readback_invalidated_at"
                )
                for r in appr_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO approval ({cols_appr}) VALUES ({vals});")
                lines.append("")

                # 9. run
                run_rows = conn.exec_driver_sql(
                    "SELECT id, plan_id, approval_id, is_resume, resume_of_run_id, "
                    "snapshot_sha256, resume_step_subset, submitted_by_user_id, environment_id, "
                    "state, outcome, lease_expires_at, heartbeat_at, fencing_generation, "
                    "owner_host, owner_pid, owner_pid_start_ticks, owner_boot_id, "
                    "cancellation_requested, started_at, finished_at FROM run ORDER BY id"
                ).fetchall()
                row_counts["run"] = len(run_rows)
                table_fps["run"] = hashlib.sha256(str(run_rows).encode()).hexdigest()
                cols_run = (
                    "id, plan_id, approval_id, is_resume, resume_of_run_id, snapshot_sha256, "
                    "resume_step_subset, submitted_by_user_id, environment_id, state, outcome, "
                    "lease_expires_at, heartbeat_at, fencing_generation, owner_host, owner_pid, "
                    "owner_pid_start_ticks, owner_boot_id, cancellation_requested, started_at, "
                    "finished_at"
                )
                for r in order_runs_for_restore(run_rows):
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO run ({cols_run}) VALUES ({vals});")
                lines.append("")

                # 10. Re-link cyclic environment active_run_id after run insertion
                for env_id, active_run_id in env_active_runs:
                    lines.append(
                        f"UPDATE environment SET active_run_id = '{active_run_id}'::uuid "
                        f"WHERE id = '{env_id}'::uuid;"
                    )
                if env_active_runs:
                    lines.append("")

                # 11. step
                step_rows = conn.exec_driver_sql(
                    "SELECT id, run_id, seq, adapter_action, args_frozen, state, result, "
                    "consequences, started_at, finished_at FROM step ORDER BY run_id, seq, id"
                ).fetchall()
                row_counts["step"] = len(step_rows)
                table_fps["step"] = hashlib.sha256(str(step_rows).encode()).hexdigest()
                cols_step = (
                    "id, run_id, seq, adapter_action, args_frozen, state, result, "
                    "consequences, started_at, finished_at"
                )
                for r in step_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO step ({cols_step}) VALUES ({vals});")
                lines.append("")

                # 12. audit_event
                audit_rows = conn.exec_driver_sql(
                    "SELECT id, occurred_at, actor_user_id, actor_role, action_code, "
                    "target_type, target_id, project_id, environment_id, outcome, detail "
                    "FROM audit_event ORDER BY id"
                ).fetchall()
                row_counts["audit_event"] = len(audit_rows)
                table_fps["audit_event"] = hashlib.sha256(str(audit_rows).encode()).hexdigest()
                cols_audit = (
                    "id, occurred_at, actor_user_id, actor_role, action_code, target_type, "
                    "target_id, project_id, environment_id, outcome, detail"
                )
                for r in audit_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO audit_event ({cols_audit}) VALUES ({vals});")
                lines.append("")

                # 13. secret_ref
                secret_rows = conn.exec_driver_sql(
                    'SELECT id, environment_id, name, "class", version, active_version, state '
                    "FROM secret_ref ORDER BY environment_id, name, version, id"
                ).fetchall()
                row_counts["secret_ref"] = len(secret_rows)
                table_fps["secret_ref"] = hashlib.sha256(str(secret_rows).encode()).hexdigest()
                cols_secret = 'id, environment_id, name, "class", version, active_version, state'
                for r in secret_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO secret_ref ({cols_secret}) VALUES ({vals});")
                lines.append("")

                # 14. assignment
                assign_rows = conn.exec_driver_sql(
                    "SELECT id, user_id, role_id, scope_type, project_id, environment_id, "
                    "created_at FROM assignment ORDER BY created_at, id"
                ).fetchall()
                row_counts["assignment"] = len(assign_rows)
                table_fps["assignment"] = hashlib.sha256(str(assign_rows).encode()).hexdigest()
                cols_assign = (
                    "id, user_id, role_id, scope_type, project_id, environment_id, created_at"
                )
                for r in assign_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO assignment ({cols_assign}) VALUES ({vals});")
                lines.append("")

                # 15. session (sanitized synthetic token_hash, revoked_at set)
                sess_rows = conn.exec_driver_sql(
                    "SELECT id, 'revoked_token_hash_' || md5(id::text) AS token_hash, user_id, "
                    "issued_at, expires_at, COALESCE(revoked_at, issued_at) AS revoked_at, "
                    "last_seen_at FROM session ORDER BY issued_at, id"
                ).fetchall()
                row_counts["session"] = len(sess_rows)
                table_fps["session"] = hashlib.sha256(str(sess_rows).encode()).hexdigest()
                cols_sess = (
                    "id, token_hash, user_id, issued_at, expires_at, revoked_at, last_seen_at"
                )
                for r in sess_rows:
                    vals = ", ".join(_quote_val(v) for v in r)
                    lines.append(f"INSERT INTO session ({cols_sess}) VALUES ({vals});")
                lines.append("")

                # Safe sequence synchronization derived from imported data
                lines.append(
                    "SELECT setval('audit_event_id_seq', "
                    "COALESCE((SELECT MAX(id) FROM audit_event), 1), "
                    "(SELECT MAX(id) IS NOT NULL FROM audit_event));"
                )
                lines.append("")
                lines.append("COMMIT;")
                lines.append("")
            finally:
                trans.rollback()

        content = "\n".join(lines)
        content_bytes = content.encode("utf-8")
        manifest = ExportManifest(
            export_file=output_file.name,
            export_sha256=hashlib.sha256(content_bytes).hexdigest(),
            export_bytes=len(content_bytes),
            created_at=datetime.now(UTC).isoformat(),
            sanitized=True,
            table_row_counts=row_counts,
            table_fingerprints=table_fps,
            reconciliation_required=(
                "G4 Docker-resource external reconciliation required; "
                "external resources not automatically adopted"
            ),
        )

        try:
            tmp_output.write_text(content, encoding="utf-8")
            tmp_manifest.write_text(manifest.to_json(), encoding="utf-8")
            tmp_output.replace(output_file)
            tmp_manifest.replace(manifest_path)
        finally:
            with suppress(BaseException):
                tmp_output.unlink(missing_ok=True)
            with suppress(BaseException):
                tmp_manifest.unlink(missing_ok=True)

        return manifest

    def restore_sanitized_sql(
        self,
        *,
        export_file: Path,
        target_scratch_db: str,
        admin_dsn: str,
        owner_dsn: str,
        owner_role: str = "authsvc_owner",
        expected_manifest: ExportManifest | None = None,
    ) -> RestoreVerificationReport:
        """Restore sanitized SQL into a freshly migrated maintenance database."""
        export_file = export_file.resolve()
        if not export_file.is_file():
            raise AuthSvcError(f"Export file not found: {export_file}")

        if not target_scratch_db or not target_scratch_db.isidentifier():
            raise AuthSvcError(f"Invalid target scratch database name: '{target_scratch_db}'")

        manifest = expected_manifest
        if manifest is None:
            sidecar = export_file.with_name(f"{export_file.name}.manifest.json")
            if not sidecar.is_file():
                raise AuthSvcError(
                    "Expected manifest or valid sidecar manifest is required for restore"
                )
            try:
                manifest = ExportManifest.from_json(sidecar.read_text(encoding="utf-8"))
            except Exception as exc:
                raise AuthSvcError(f"Malformed sidecar manifest: {exc}") from exc

        actual_bytes = export_file.read_bytes()
        actual_hash = hashlib.sha256(actual_bytes).hexdigest()
        if manifest.export_sha256 != actual_hash:
            raise AuthSvcError(
                f"Checksum mismatch: expected {manifest.export_sha256}, got {actual_hash}"
            )

        with _connect_psycopg(admin_dsn, dbname="postgres") as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM pg_database WHERE datname = %s",
                (target_scratch_db,),
            )
            if cur.fetchone() is not None:
                raise AuthSvcError(f"Target scratch database '{target_scratch_db}' already exists")

        scratch_created = False
        try:
            with _connect_psycopg(admin_dsn, dbname="postgres") as conn, conn.cursor() as cur:
                cur.execute(
                    sql.SQL("CREATE DATABASE {} OWNER {}").format(
                        sql.Identifier(target_scratch_db),
                        sql.Identifier(owner_role),
                    )
                )
            scratch_created = True

            # Apply migrations to head via Alembic settings
            from authsvc.storage.migration import (
                MigrationSettings,
                default_ini_path,
                upgrade_to_head,
            )

            owner_url = make_url(owner_dsn).set(database=target_scratch_db)
            settings = MigrationSettings(
                owner_dsn=owner_url.render_as_string(hide_password=False),
                ini_path=default_ini_path(),
                script_location=Path(__file__).resolve().parents[3] / "migrations",
            )
            upgrade_to_head(settings)

            # Load sanitized SQL with triggers temporarily disabled on target scratch tables
            content = export_file.read_text(encoding="utf-8")
            with (
                _connect_psycopg(owner_dsn, dbname=target_scratch_db) as conn,
                conn.cursor() as cur,
            ):
                for tbl in DOMAIN_TABLES:
                    cur.execute(
                        sql.SQL("ALTER TABLE {} DISABLE TRIGGER USER;").format(sql.Identifier(tbl))
                    )
                cur.execute(content)
                for tbl in DOMAIN_TABLES:
                    cur.execute(
                        sql.SQL("ALTER TABLE {} ENABLE TRIGGER USER;").format(sql.Identifier(tbl))
                    )
                cur.execute(
                    "SELECT tgname FROM pg_trigger WHERE tgenabled = 'D' AND NOT tgisinternal"
                )
                disabled = cur.fetchall()
                if disabled:
                    raise AuthSvcError(f"Triggers remained disabled after restore: {disabled}")
        except BaseException:
            if scratch_created:
                with (
                    suppress(BaseException),
                    _connect_psycopg(admin_dsn, dbname="postgres") as conn,
                    conn.cursor() as cur,
                ):
                    cur.execute(
                        sql.SQL(
                            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                            "WHERE datname = %s AND pid <> pg_backend_pid()"
                        ),
                        (target_scratch_db,),
                    )
                    cur.execute(
                        sql.SQL("DROP DATABASE IF EXISTS {}").format(
                            sql.Identifier(target_scratch_db)
                        )
                    )
            raise

        return RestoreVerificationReport(
            scratch_database=target_scratch_db,
            restored_from=export_file.name,
            verified_sha256=actual_hash,
            restored_at=datetime.now(UTC).isoformat(),
            exit_code=0,
            reconciliation_required=(
                "G4 Docker-resource external reconciliation required; "
                "external resources not automatically adopted"
            ),
        )

    def verify_scratch_restore(
        self,
        *,
        scratch_engine: Engine,
        baseline_engine: Engine,
        sanitized: bool = False,
    ) -> SchemaDataComparisonResult:
        """Catalog-level structural and deterministic row-level equivalence verification."""
        discrepancies: list[str] = []
        table_counts: dict[str, int] = {}

        with scratch_engine.connect() as s_conn, baseline_engine.connect() as b_conn:
            # 1. Compare tables
            def _get_tables(conn: Any) -> set[str]:
                q = (
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
                )
                return {r[0] for r in conn.exec_driver_sql(q).fetchall()}

            s_tables = _get_tables(s_conn)
            b_tables = _get_tables(b_conn)
            if s_tables != b_tables:
                discrepancies.append(f"Table mismatch: scratch={s_tables}, baseline={b_tables}")

            # 2. Compare columns per table
            def _get_cols(conn: Any, tbl: str) -> dict[str, tuple[str, str, str | None]]:
                q = (
                    "SELECT column_name, data_type, is_nullable, column_default "
                    "FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = %s ORDER BY column_name"
                )
                rows = conn.exec_driver_sql(q, (tbl,)).fetchall()
                return {r[0]: (r[1], r[2], r[3]) for r in rows}

            for tbl in sorted(b_tables.intersection(s_tables)):
                s_cols = _get_cols(s_conn, tbl)
                b_cols = _get_cols(b_conn, tbl)
                if s_cols != b_cols:
                    discrepancies.append(
                        f"Column mismatch on {tbl}: scratch={s_cols}, baseline={b_cols}"
                    )

            # 3. Complete constraint inspection (type, body/definition, check, FK actions)
            def _get_constraints(conn: Any, tbl: str) -> dict[str, tuple[str, str]]:
                q = (
                    "SELECT c.conname, c.contype, pg_get_constraintdef(c.oid, true) "
                    "FROM pg_constraint c "
                    "JOIN pg_class t ON t.oid = c.conrelid "
                    "JOIN pg_namespace n ON n.oid = t.relnamespace "
                    "WHERE n.nspname = 'public' AND t.relname = %s ORDER BY c.conname"
                )
                rows = conn.exec_driver_sql(q, (tbl,)).fetchall()
                return {r[0]: (r[1], r[2]) for r in rows}

            for tbl in sorted(b_tables.intersection(s_tables)):
                s_cons = _get_constraints(s_conn, tbl)
                b_cons = _get_constraints(b_conn, tbl)
                if s_cons != b_cons:
                    discrepancies.append(
                        f"Constraint mismatch on {tbl}: scratch={s_cons}, baseline={b_cons}"
                    )

            # 4. Compare complete index definitions
            def _get_indexes(conn: Any, tbl: str) -> dict[str, str]:
                q = (
                    "SELECT indexname, indexdef FROM pg_indexes "
                    "WHERE schemaname = 'public' AND tablename = %s ORDER BY indexname"
                )
                rows = conn.exec_driver_sql(q, (tbl,)).fetchall()
                return {r[0]: r[1] for r in rows}

            for tbl in sorted(b_tables.intersection(s_tables)):
                s_idx = _get_indexes(s_conn, tbl)
                b_idx = _get_indexes(b_conn, tbl)
                if s_idx != b_idx:
                    discrepancies.append(
                        f"Index mismatch on {tbl}: scratch={s_idx}, baseline={b_idx}"
                    )

            # 5. Compare triggers (enabled state, definition, function body)
            def _get_triggers(conn: Any, tbl: str) -> dict[str, tuple[str, str, str]]:
                q = (
                    "SELECT t.tgname, t.tgenabled, pg_get_triggerdef(t.oid, true), p.prosrc "
                    "FROM pg_trigger t "
                    "JOIN pg_class c ON c.oid = t.tgrelid "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "JOIN pg_proc p ON p.oid = t.tgfoid "
                    "WHERE n.nspname = 'public' AND c.relname = %s AND NOT t.tgisinternal "
                    "ORDER BY t.tgname"
                )
                rows = conn.exec_driver_sql(q, (tbl,)).fetchall()
                return {r[0]: (r[1], r[2], r[3]) for r in rows}

            for tbl in sorted(b_tables.intersection(s_tables)):
                s_trg = _get_triggers(s_conn, tbl)
                b_trg = _get_triggers(b_conn, tbl)
                if s_trg != b_trg:
                    discrepancies.append(
                        f"Trigger mismatch on {tbl}: scratch={s_trg}, baseline={b_trg}"
                    )

            # Compare complete row multisets, including the migration marker and
            # additional public tables in a full administrative archive.
            for tbl in sorted(b_tables.intersection(s_tables)):
                quoted = '"' + tbl.replace('"', '""') + '"'
                query = f"SELECT to_jsonb(t) FROM {quoted} AS t ORDER BY to_jsonb(t)::text"
                baseline = [row[0] for row in b_conn.exec_driver_sql(query).fetchall()]
                restored = [row[0] for row in s_conn.exec_driver_sql(query).fetchall()]
                table_counts[tbl] = len(restored)
                if len(baseline) != len(restored):
                    discrepancies.append(
                        f"Row count mismatch on {tbl}: "
                        f"scratch={len(restored)}, baseline={len(baseline)}"
                    )
                    continue
                if sanitized and tbl == "app_user":
                    for row in baseline:
                        row["password_scrypt"] = "scrypt$sanitized$disabled"
                        row["is_disabled"] = True
                elif sanitized and tbl == "session":
                    for row in baseline:
                        row["token_hash"] = (
                            "revoked_token_hash_" + hashlib.md5(str(row["id"]).encode()).hexdigest()
                        )
                        row["revoked_at"] = row["revoked_at"] or row["issued_at"]

                def canonical(rows):
                    return sorted(json.dumps(row, sort_keys=True) for row in rows)

                if canonical(baseline) != canonical(restored):
                    discrepancies.append(f"Row data content mismatch on {tbl}")

        return SchemaDataComparisonResult(
            equivalent=len(discrepancies) == 0,
            sanitized_mode=sanitized,
            discrepancies=tuple(discrepancies),
            table_row_counts=table_counts,
        )
