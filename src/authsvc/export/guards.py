"""Export field allowlist and literal spreadsheet text guards."""

from __future__ import annotations

import json
from pathlib import Path

from authsvc.core.errors import ConfigError
from authsvc.secrets.redact import require_nonsecret_payload

FIELDS = {
    "projects": ("id", "name", "description", "created_at", "archived_at"),
    "environments": (
        "id",
        "project_id",
        "iam_version",
        "pg_major",
        "state",
        "quarantined",
        "removed_at",
    ),
    "plans": ("id", "environment_id", "state", "resume_only", "template_version", "created_at"),
    "runs": ("id", "plan_id", "state", "outcome", "started_at", "finished_at"),
    "steps": ("id", "run_id", "seq", "adapter_action", "state", "started_at", "finished_at"),
    "audit": (
        "id",
        "occurred_at",
        "actor_role",
        "action_code",
        "target_type",
        "target_id",
        "project_id",
        "environment_id",
        "outcome",
    ),
}


def literal_text(value: str) -> str:
    return "'" + value if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) else value


def verify_allowlist() -> None:
    try:
        path = Path(__file__).resolve().parents[3] / "config" / "exports-allowlist"
        configured = json.loads(path.read_text(encoding="utf-8"))
        if configured != {section: list(fields) for section, fields in FIELDS.items()}:
            raise ValueError
    except OSError, ValueError, TypeError:
        raise ConfigError(
            "Export allowlist is missing or differs from the application contract."
        ) from None


def validate_report(report) -> None:
    from authsvc.export.report_data import _SQL_PROVENANCE, StoredReport

    verify_allowlist()
    if not isinstance(report, StoredReport) or report._provenance is not _SQL_PROVENANCE:
        raise ConfigError("Reports require scoped SQL-stored source records.")
    if set(report.sections) - FIELDS.keys():
        raise ConfigError("Report contains an unknown section.")
    for section, rows in report.sections.items():
        for row in rows:
            if set(row) - set(FIELDS[section]):
                raise ConfigError("Report contains a field outside its export allowlist.")
            require_nonsecret_payload(row)
