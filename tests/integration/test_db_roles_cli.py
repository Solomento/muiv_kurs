"""The controlled failure boundaries of ``tools/db_roles.py``.

Every command failure is reported as a fixed message with a non-zero exit
code: never a raw traceback, never the DSN, never a credential.  The probes
run as subprocesses with a clean ``PYTHONPATH``, exactly like the documented
usage, and use synthetic DSNs with an in-memory marker that must never reach
the output.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration_db

CODE_ROOT = Path(__file__).resolve().parents[2]
DB_ROLES_TOOL = CODE_ROOT / "tools" / "db_roles.py"
PYTHON = sys.executable


def _run_tool(
    action: str,
    *,
    environment_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment.pop("PYTHONPATH", None)
    environment.pop("AUTHSVC_ADMIN_DSN", None)
    environment.pop("AUTHSVC_OWNER_DSN", None)
    if environment_extra:
        environment.update(environment_extra)
    return subprocess.run(
        [PYTHON, str(DB_ROLES_TOOL), action],
        cwd=CODE_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _assert_controlled(
    result: subprocess.CompletedProcess[str], marker: str
) -> None:
    assert "Traceback" not in result.stderr
    assert "Traceback" not in result.stdout
    assert marker not in result.stderr
    assert marker not in result.stdout


def test_the_probe_reports_a_malformed_dsn_without_a_traceback() -> None:
    """A malformed DSN produces a controlled message and no marker."""

    marker = "synthetic-probe-marker"
    result = _run_tool(
        "probe",
        environment_extra={"AUTHSVC_OWNER_DSN": f"postgresql://u:{marker}@%%%"},
    )
    assert result.returncode == 1
    _assert_controlled(result, marker)


def test_the_probe_reports_an_unreachable_cluster_without_a_traceback() -> None:
    """A well-formed but unreachable DSN produces a controlled message."""

    marker = "synthetic-unreachable-marker"
    result = _run_tool(
        "probe",
        environment_extra={
            "AUTHSVC_OWNER_DSN": f"postgresql://u:{marker}@127.0.0.1:1/authsvc"
        },
    )
    assert result.returncode == 1
    _assert_controlled(result, marker)


def test_the_probe_reports_a_missing_dsn_without_a_traceback() -> None:
    result = _run_tool("probe")
    assert result.returncode == 2
    assert "AUTHSVC_OWNER_DSN" in result.stderr
    assert "Traceback" not in result.stderr


def test_the_grant_apply_action_no_longer_exists() -> None:
    """The parallel writer of the revision's grants is gone."""

    result = _run_tool("apply-grants")
    assert result.returncode == 2
    assert "invalid choice" in result.stderr


def test_the_provision_reports_a_malformed_dsn_without_a_traceback(
    tmp_path: Path,
) -> None:
    """A malformed admin DSN never echoes the synthetic credential marker."""

    marker = "synthetic-provision-marker"
    owner_file = tmp_path / "owner-secret"
    owner_file.write_text("synthetic-owner-password", encoding="utf-8")
    owner_file.chmod(0o600)
    runtime_file = tmp_path / "runtime-secret"
    runtime_file.write_text("synthetic-runtime-password", encoding="utf-8")
    runtime_file.chmod(0o600)
    result = _run_tool(
        "provision",
        environment_extra={
            "AUTHSVC_ADMIN_DSN": f"postgresql://u:{marker}@:::$",
            "AUTHSVC_OWNER_PASSWORD_FILE": str(owner_file),
            "AUTHSVC_RUNTIME_PASSWORD_FILE": str(runtime_file),
        },
    )
    assert result.returncode != 0
    _assert_controlled(result, marker)
    _assert_controlled(result, "synthetic-owner-password")
    _assert_controlled(result, "synthetic-runtime-password")


def test_the_provision_refuses_a_world_readable_credential_file(
    tmp_path: Path,
) -> None:
    """A credential file with the wrong mode is a controlled failure."""

    owner_file = tmp_path / "owner-secret"
    owner_file.write_text("synthetic-owner-password", encoding="utf-8")
    owner_file.chmod(0o644)
    result = _run_tool(
        "provision",
        environment_extra={
            "AUTHSVC_ADMIN_DSN": "postgresql://u:irrelevant@127.0.0.1:1/postgres",
            "AUTHSVC_OWNER_PASSWORD_FILE": str(owner_file),
        },
    )
    assert result.returncode == 2
    assert "must not be readable" in result.stderr
    assert "Traceback" not in result.stderr
    assert stat.S_IMODE(owner_file.stat().st_mode) == 0o644


def test_the_provision_reports_a_missing_credential_file(
    tmp_path: Path,
) -> None:
    """A missing credential file is a controlled failure."""

    result = _run_tool(
        "provision",
        environment_extra={
            "AUTHSVC_ADMIN_DSN": "postgresql://u:irrelevant@127.0.0.1:1/postgres",
            "AUTHSVC_OWNER_PASSWORD_FILE": str(tmp_path / "absent-secret"),
            "AUTHSVC_RUNTIME_PASSWORD": "synthetic-runtime-password",
        },
    )
    assert result.returncode == 2
    assert "cannot be read" in result.stderr
    assert "Traceback" not in result.stderr


def test_the_provision_reports_a_missing_admin_dsn() -> None:
    result = _run_tool(
        "provision",
        environment_extra={"AUTHSVC_OWNER_PASSWORD": "a", "AUTHSVC_RUNTIME_PASSWORD": "b"},
    )
    assert result.returncode == 2
    assert "AUTHSVC_ADMIN_DSN" in result.stderr
    assert "Traceback" not in result.stderr
