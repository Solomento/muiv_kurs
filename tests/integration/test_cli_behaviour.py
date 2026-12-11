"""The behaviour of the migration command on the console.

The command must report a controlled error, never a raw traceback and never a
credential.  The test checks captured output for a per-test marker without
printing the marker itself.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.integration_db

CODE_ROOT = Path(__file__).resolve().parents[2]
MIGRATE_TOOL = CODE_ROOT / "tools" / "migrate.py"
PYTHON = sys.executable


def _run_tool(
    action: str,
    dsn: str | None,
    *,
    extra_environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment.pop("PYTHONPATH", None)
    if dsn is None:
        environment.pop("AUTHSVC_OWNER_DSN", None)
    else:
        environment["AUTHSVC_OWNER_DSN"] = dsn
    if extra_environment:
        environment.update(extra_environment)
    return subprocess.run(
        [PYTHON, str(MIGRATE_TOOL), action],
        cwd=CODE_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _assert_no_credential(result: subprocess.CompletedProcess[str], dsn: str) -> None:
    assert "Traceback" not in result.stderr
    assert "Traceback" not in result.stdout
    assert dsn not in result.stdout
    assert dsn not in result.stderr
    password = dsn.split(":", 2)[2].split("@", 1)[0]
    assert password not in result.stdout
    assert password not in result.stderr


def test_the_command_runs_with_a_clean_python_path(
    database: Any,
) -> None:
    """The documented command works without PYTHONPATH."""

    result = _run_tool("current", database.owner_dsn)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0004"


def test_the_command_refuses_the_runtime_dsn_for_every_action(
    database: Any,
) -> None:
    """The runtime DSN is refused by the owner identity check itself."""

    runtime_dsn = database.runtime_dsn
    for action in ("current", "check", "upgrade"):
        result = _run_tool(action, runtime_dsn)
        assert result.returncode != 0, action
        _assert_no_credential(result, runtime_dsn)


def test_the_command_refuses_the_bootstrap_superuser_dsn(
    database: Any,
) -> None:
    """The superuser of the disposable cluster is not the schema owner."""

    result = _run_tool("current", database.admin_dsn)
    assert result.returncode != 0
    _assert_no_credential(result, database.admin_dsn)
    assert result.stdout.strip() != "0004"


def test_the_owner_identity_cannot_be_redefined_by_the_environment(
    database: Any,
) -> None:
    """AUTHSVC_OWNER_ROLE no longer overrides the expected owner identity."""

    result = _run_tool(
        "current",
        database.admin_dsn,
        extra_environment={"AUTHSVC_OWNER_ROLE": "authsvc_bootstrap"},
    )
    assert result.returncode != 0
    _assert_no_credential(result, database.admin_dsn)


def test_the_command_reports_a_missing_credential_without_a_traceback() -> None:
    """Without a DSN the command refuses with a controlled message."""

    result = _run_tool("upgrade", None)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert "AUTHSVC_OWNER_DSN" in result.stderr


def test_the_server_log_carries_no_credential(
    database: Any,
) -> None:
    """A full migration check leaves no credential in the server log."""

    url = database.owner_dsn
    password = url.split(":", 2)[2].split("@", 1)[0]
    result = _run_tool("check", url)
    assert result.returncode == 0, result.stderr
    assert password not in result.stdout
    assert password not in result.stderr
    # the real proof: the log of the private cluster itself
    assert password not in database.server_log()


def test_the_check_command_reports_schema_drift_with_a_distinct_exit_code(
    database: Any,
    scratch_databases: Any,
) -> None:
    """A drifted database is reported as drift, not as a generic failure."""

    name = scratch_databases()
    result = _run_tool("upgrade", database.owner_dsn_for(name))
    assert result.returncode == 0, result.stderr
    with database.connect_owner(name) as connection, connection.cursor() as cursor:
        cursor.execute("ALTER TABLE app_user ADD COLUMN drift_probe integer")
    drifted = _run_tool("check", database.owner_dsn_for(name))
    assert drifted.returncode == 3
    assert "drifted" in drifted.stderr
    assert "Traceback" not in drifted.stderr
