"""Behavioural tests for the deployment controller CLI (tools/control_service.py).

These tests drive the real command line in a subprocess: they are not mirrored
copies of the implementation. No database, no Keycloak, no network and no
external service is used; the storage-model checks need SQLAlchemy only as an
importable library, and the tests that depend on it are skipped when it is
absent.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

CODE_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = CODE_ROOT / "src"
CLI_ENTRY = CODE_ROOT / "run_control_service.py"

for _entry in (str(CODE_ROOT), str(SRC_ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

IAM_VERSION = "26.8.0"
PG_MAJOR = 16
IAM_INDEX_DIGEST = "sha256:" + "1" * 64
IAM_MANIFEST_DIGEST = "sha256:" + "3" * 64
PG_INDEX_DIGEST = "sha256:" + "2" * 64
PG_MANIFEST_DIGEST = "sha256:" + "4" * 64

VALID_PINS = {
    "iam": {
        IAM_VERSION: {
            "index_digest": IAM_INDEX_DIGEST,
            "linux_amd64_manifest_digest": IAM_MANIFEST_DIGEST,
        }
    },
    "postgres": {
        str(PG_MAJOR): {
            "index_digest": PG_INDEX_DIGEST,
            "linux_amd64_manifest_digest": PG_MANIFEST_DIGEST,
        }
    },
}

VALID_CONFIG = {
    "iam_version": IAM_VERSION,
    "iam_digest": IAM_INDEX_DIGEST,
    "pg_major": PG_MAJOR,
    "pg_digest": PG_INDEX_DIGEST,
    "ports": {"keycloak_http": 8080, "postgres": 5432},
}


def _env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    env["PYTHONNOUSERSITE"] = "1"
    return env


def run_cli(
    *args: str,
    python_flags: tuple[str, ...] = (),
    entry: Path | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    """Run the CLI in a subprocess with a clean import path."""
    return subprocess.run(
        [sys.executable, *python_flags, str(entry or CLI_ENTRY), *args],
        env=_env(),
        cwd=str(cwd or CODE_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


@pytest.fixture
def pins_file(tmp_path: Path) -> Path:
    path = tmp_path / "accepted-pins.json"
    path.write_text(json.dumps(VALID_PINS, indent=2), encoding="utf-8")
    return path


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    path = tmp_path / "stand-config.json"
    path.write_text(json.dumps(VALID_CONFIG, indent=2), encoding="utf-8")
    return path


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# --- validate: the trusted registry is mandatory and separate -----------------


def test_validate_without_registry_argument_uses_the_fixed_registry(tmp_path: Path) -> None:
    registry = CODE_ROOT / "config" / "accepted-pins.json"
    shipped = json.loads(registry.read_text(encoding="utf-8"))
    iam_version, iam_pin = next(iter(shipped["iam"].items()))
    pg_major, pg_pin = next(iter(shipped["postgres"].items()))
    config = _write(
        tmp_path,
        "stand-config.json",
        json.dumps(
            {
                **VALID_CONFIG,
                "iam_version": iam_version,
                "iam_digest": iam_pin["index_digest"],
                "pg_major": int(pg_major),
                "pg_digest": pg_pin["index_digest"],
            }
        ),
    )
    result = run_cli("validate", str(config))
    assert result.returncode == 0, result.stderr
    assert "SUCCESS" in result.stdout
    assert str(Path("config") / "accepted-pins.json") in result.stdout


def test_validate_with_missing_registry_file_fails(tmp_path: Path, config_file: Path) -> None:
    result = run_cli("validate", str(config_file), "--pins", str(tmp_path / "absent-pins.json"))
    assert result.returncode == 4
    assert "accepted-pins registry error" in result.stderr
    assert "Traceback" not in result.stderr


MALFORMED_REGISTRIES: dict[str, str] = {
    "not_json": "this is not json",
    "duplicate_top_level_key": '{"iam": {}, "iam": {}}',
    "duplicate_pin_key": (
        '{"iam": {"26.8.0": {"index_digest": "' + IAM_INDEX_DIGEST + '", '
        '"linux_amd64_manifest_digest": "' + IAM_MANIFEST_DIGEST + '", '
        '"linux_amd64_manifest_digest": "' + IAM_MANIFEST_DIGEST + '"}}, '
        '"postgres": {"16": {"index_digest": "' + PG_INDEX_DIGEST + '", '
        '"linux_amd64_manifest_digest": "' + PG_MANIFEST_DIGEST + '"}}}'
    ),
    "unknown_section": json.dumps({**VALID_PINS, "extra": {}}),
    "metadata_not_an_object": json.dumps({**VALID_PINS, "metadata": "checked"}),
    "pin_info_field_not_a_string": json.dumps(
        {
            "iam": {IAM_VERSION: {**VALID_PINS["iam"][IAM_VERSION], "repository": 7}},
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "missing_section": json.dumps({"iam": VALID_PINS["iam"]}),
    "unknown_pin_field": json.dumps(
        {
            "iam": {IAM_VERSION: {**VALID_PINS["iam"][IAM_VERSION], "extra_field": "x"}},
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "missing_pin_field": json.dumps(
        {
            "iam": {IAM_VERSION: {"index_digest": IAM_INDEX_DIGEST}},
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "bad_digest": json.dumps(
        {
            "iam": {
                IAM_VERSION: {
                    "index_digest": "sha256:not-hex",
                    "linux_amd64_manifest_digest": IAM_MANIFEST_DIGEST,
                }
            },
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "non_string_digest": json.dumps(
        {
            "iam": {
                IAM_VERSION: {
                    "index_digest": 17,
                    "linux_amd64_manifest_digest": IAM_MANIFEST_DIGEST,
                }
            },
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "bad_iam_key": json.dumps(
        {
            "iam": {
                "26.8": {
                    "index_digest": IAM_INDEX_DIGEST,
                    "linux_amd64_manifest_digest": IAM_MANIFEST_DIGEST,
                }
            },
            "postgres": VALID_PINS["postgres"],
        }
    ),
    "bad_postgres_key": json.dumps(
        {
            "iam": VALID_PINS["iam"],
            "postgres": {
                "sixteen": {
                    "index_digest": PG_INDEX_DIGEST,
                    "linux_amd64_manifest_digest": PG_MANIFEST_DIGEST,
                }
            },
        }
    ),
    "non_object_root": "[]",
    "nan_constant": (
        '{"iam": {"26.8.0": {"index_digest": NaN, '
        '"linux_amd64_manifest_digest": "' + IAM_MANIFEST_DIGEST + '"}}, '
        '"postgres": {"16": {"index_digest": "' + PG_INDEX_DIGEST + '", '
        '"linux_amd64_manifest_digest": "' + PG_MANIFEST_DIGEST + '"}}}'
    ),
    "repeated_digest": json.dumps(
        {
            "iam": {
                IAM_VERSION: {
                    "index_digest": IAM_INDEX_DIGEST,
                    "linux_amd64_manifest_digest": IAM_MANIFEST_DIGEST,
                }
            },
            "postgres": {
                str(PG_MAJOR): {
                    "index_digest": IAM_INDEX_DIGEST,
                    "linux_amd64_manifest_digest": PG_MANIFEST_DIGEST,
                }
            },
        }
    ),
    "identical_index_and_manifest": json.dumps(
        {
            "iam": {
                IAM_VERSION: {
                    "index_digest": IAM_INDEX_DIGEST,
                    "linux_amd64_manifest_digest": IAM_INDEX_DIGEST,
                }
            },
            "postgres": VALID_PINS["postgres"],
        }
    ),
}


@pytest.mark.parametrize("name", sorted(MALFORMED_REGISTRIES))
def test_validate_with_malformed_registry_fails(
    tmp_path: Path, config_file: Path, name: str
) -> None:
    registry = _write(tmp_path, f"pins-{name}.json", MALFORMED_REGISTRIES[name])
    result = run_cli("validate", str(config_file), "--pins", str(registry))
    assert result.returncode == 4, result.stderr
    assert "accepted-pins registry error" in result.stderr
    assert "Traceback" not in result.stderr


def test_validate_accepts_a_valid_separate_registry(config_file: Path, pins_file: Path) -> None:
    result = run_cli("validate", str(config_file), "--pins", str(pins_file))
    assert result.returncode == 0, result.stderr
    assert "SUCCESS" in result.stdout
    assert IAM_VERSION in result.stdout


def test_validate_accepts_a_registry_with_descriptive_fields(
    tmp_path: Path, config_file: Path
) -> None:
    registry = _write(
        tmp_path,
        "pins-with-metadata.json",
        json.dumps(
            {
                "metadata": {"retrieved_at": "2026-11-05"},
                "iam": {
                    IAM_VERSION: {
                        "repository": "quay.io/keycloak/keycloak",
                        "version": IAM_VERSION,
                        **VALID_PINS["iam"][IAM_VERSION],
                        "source_url": "https://quay.io/v2/keycloak/keycloak/manifests/26.8.0",
                    }
                },
                "postgres": VALID_PINS["postgres"],
            }
        ),
    )
    result = run_cli("validate", str(config_file), "--pins", str(registry))
    assert result.returncode == 0, result.stderr
    assert "SUCCESS" in result.stdout


def test_validate_rejects_a_config_that_carries_its_own_pins(
    tmp_path: Path, pins_file: Path
) -> None:
    document = dict(VALID_CONFIG)
    document["accepted_pins"] = VALID_PINS
    config = _write(tmp_path, "override-config.json", json.dumps(document))
    result = run_cli("validate", str(config), "--pins", str(pins_file))
    assert result.returncode == 2
    assert "CFG-2001" in result.stderr
    assert "accepted_pins" in result.stderr


def test_validate_rejects_a_digest_that_the_registry_does_not_accept(
    tmp_path: Path, pins_file: Path
) -> None:
    document = dict(VALID_CONFIG)
    document["iam_digest"] = "sha256:" + "9" * 64
    config = _write(tmp_path, "unpinned-config.json", json.dumps(document))
    result = run_cli("validate", str(config), "--pins", str(pins_file))
    assert result.returncode == 2
    assert "CFG-2011" in result.stderr


def test_validate_reports_a_missing_configuration_file(tmp_path: Path, pins_file: Path) -> None:
    result = run_cli("validate", str(tmp_path / "absent.json"), "--pins", str(pins_file))
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


def test_validate_reports_a_malformed_configuration_file(
    tmp_path: Path, pins_file: Path
) -> None:
    config = _write(tmp_path, "broken-config.json", "{not json")
    result = run_cli("validate", str(config), "--pins", str(pins_file))
    assert result.returncode == 3
    assert "Traceback" not in result.stderr


# --- the negative paths stay effective under python -O ------------------------


def test_invalid_configuration_is_rejected_under_optimized_python(
    tmp_path: Path, pins_file: Path
) -> None:
    document = dict(VALID_CONFIG)
    document["iam_digest"] = "sha256:" + "9" * 64
    config = _write(tmp_path, "optimized-config.json", json.dumps(document))
    result = run_cli(
        "validate", str(config), "--pins", str(pins_file), python_flags=("-O",)
    )
    assert result.returncode == 2
    assert "CFG-2011" in result.stderr


def test_demo_detects_an_injected_wrong_password_under_optimized_python(
    tmp_path: Path,
) -> None:
    receipt = tmp_path / "receipt.json"
    result = run_cli(
        "demo", "--self-test-negative", "--output", str(receipt), python_flags=("-O",)
    )
    assert result.returncode == 6
    assert "[fail]" in result.stdout
    assert "Traceback" not in result.stderr
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert payload["result"] == "fail"
    failed = [check for check in payload["checks"] if check["status"] == "fail"]
    assert failed
    assert any(check["name"] == "scrypt_round_trip" for check in failed)


# --- demo: a synthetic smoke, honestly scoped ---------------------------------


def test_demo_writes_a_synthetic_smoke_receipt(tmp_path: Path) -> None:
    pytest.importorskip("sqlalchemy")
    receipt = tmp_path / "receipt.json"
    result = run_cli("demo", "--output", str(receipt))
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert payload["evidence_kind"] == "synthetic_smoke"
    assert payload["database_started"] is False
    assert payload["keycloak_started"] is False
    assert payload["deployment_performed"] is False
    assert payload["result"] == "pass"
    assert payload["checks"]
    for check in payload["checks"]:
        assert check["scope"]
        assert check["status"] in {"pass", "fail", "unavailable"}


def test_demo_states_the_real_roles_and_the_assignment_scopes(tmp_path: Path) -> None:
    pytest.importorskip("sqlalchemy")
    receipt = tmp_path / "receipt.json"
    result = run_cli("demo", "--output", str(receipt))
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert set(payload["roles"]) == {"administrator", "operator", "observer"}
    assert set(payload["assignment_scopes"]) == {"all", "project", "environment"}
    assert "administrator, operator, observer" in result.stdout
    assert "auditor" not in result.stdout
    assert "auditor" not in json.dumps(payload)


def test_demo_output_discloses_no_secret_material(tmp_path: Path) -> None:
    receipt = tmp_path / "receipt.json"
    result = run_cli("demo", "--output", str(receipt))
    body = result.stdout + result.stderr + receipt.read_text(encoding="utf-8")
    assert "scrypt$v=1" not in body
    assert "$s=" not in body
    assert "$h=" not in body
    assert "AdminSecurePass" not in body


def test_scrypt_control_hides_an_injected_password_marker() -> None:
    marker = "MarkerSecret0123456789abcdef"
    script = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(SRC_ROOT)!r})\n"
        f"sys.path.insert(0, {str(CODE_ROOT)!r})\n"
        "from tools.control_service import run_scrypt_controls\n"
        f"print(json.dumps(run_scrypt_controls(password={marker!r})))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        env=_env(),
        cwd=str(CODE_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert marker not in completed.stdout
    payload = json.loads(completed.stdout)
    assert payload["status"] == "pass"
    assert payload["outcomes"] == {"correct_password": "MATCH", "wrong_password": "NO_MATCH"}
    assert payload["secret_material_disclosed"] is False


def test_scrypt_control_uses_a_real_password_pair() -> None:
    from tools.control_service import run_scrypt_controls

    control = run_scrypt_controls()
    assert control["status"] == "pass"
    assert control["outcomes"]["correct_password"] == "MATCH"
    assert control["outcomes"]["wrong_password"] == "NO_MATCH"


def test_demo_default_receipt_lands_in_the_project_layout(tmp_path: Path) -> None:
    pytest.importorskip("sqlalchemy")
    project = tmp_path / "PROJECT"
    code_dir = project / "main" / "Код"
    code_dir.mkdir(parents=True)
    shutil.copytree(CODE_ROOT / "tools", code_dir / "tools")
    shutil.copytree(SRC_ROOT, code_dir / "src")
    shutil.copy2(CLI_ENTRY, code_dir / "run_control_service.py")
    result = run_cli("demo", entry=code_dir / "run_control_service.py", cwd=code_dir)
    assert result.returncode == 0, result.stdout + result.stderr
    receipt = project / "service" / "evidence" / "demo_execution_receipt.json"
    assert receipt.is_file()
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert payload["evidence_kind"] == "synthetic_smoke"
    assert not (tmp_path / "service").exists()


# --- bounded reads: an oversized input is never read into memory ---------------


class _RecordingHandle:
    """Wrap a file object and record every read request."""

    def __init__(self, handle: object, reads: list[tuple[str, int | None, int]], path: str) -> None:
        self._handle = handle
        self._reads = reads
        self._path = path

    def read(self, size: int = -1) -> bytes:
        data = self._handle.read(size)
        self._reads.append((self._path, size, len(data)))
        return data

    def __enter__(self) -> _RecordingHandle:
        self._handle.__enter__()
        return self

    def __exit__(self, *info: object) -> object:
        return self._handle.__exit__(*info)

    def __getattr__(self, name: str) -> object:
        return getattr(self._handle, name)


def _record_reads(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int | None, int]]:
    reads: list[tuple[str, int | None, int]] = []
    original_open = Path.open

    def recording_open(self: Path, *args: object, **kwargs: object) -> _RecordingHandle:
        return _RecordingHandle(original_open(self, *args, **kwargs), reads, str(self))

    monkeypatch.setattr(Path, "open", recording_open)
    return reads


def _bytes_read(reads: list[tuple[str, int | None, int]], path: Path) -> int:
    return sum(count for name, _size, count in reads if name == str(path))


def _largest_request(reads: list[tuple[str, int | None, int]], path: Path) -> int:
    sizes = [size for name, size, _count in reads if name == str(path) and size is not None]
    return max(sizes, default=0)


def test_an_oversized_configuration_is_not_read_into_memory(
    tmp_path: Path, pins_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools.control_service import main

    from authsvc.model.stand_config import MAX_CONFIG_BYTES

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"{" + b" " * (4 * 1024 * 1024) + b"}")
    reads = _record_reads(monkeypatch)
    exit_code = main(["validate", str(oversized), "--pins", str(pins_file)])
    assert exit_code == 3
    assert _bytes_read(reads, oversized) > 0
    assert _largest_request(reads, oversized) <= MAX_CONFIG_BYTES + 1
    assert _bytes_read(reads, oversized) <= MAX_CONFIG_BYTES + 1


def test_an_oversized_registry_is_not_read_into_memory(
    tmp_path: Path, config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools.control_service import main

    oversized = tmp_path / "oversized-pins.json"
    oversized.write_bytes(b"{" + b" " * (1024 * 1024) + b"}")
    reads = _record_reads(monkeypatch)
    exit_code = main(["validate", str(config_file), "--pins", str(oversized)])
    assert exit_code == 4
    assert _bytes_read(reads, oversized) > 0
    assert _largest_request(reads, oversized) <= 64 * 1024 + 1
    assert _bytes_read(reads, oversized) <= 64 * 1024 + 1


# --- the CLI reports its failures instead of crashing ------------------------


def test_demo_reports_an_unwritable_receipt_path(tmp_path: Path) -> None:
    result = run_cli("demo", "--output", str(tmp_path))
    assert result.returncode == 5
    assert "Traceback" not in result.stderr
    assert "FAILED" in result.stderr


def test_demo_reports_an_unavailable_receipt_directory(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    result = run_cli("demo", "--output", str(blocker / "sub" / "receipt.json"))
    assert result.returncode == 5
    assert "Traceback" not in result.stderr
    assert "FAILED" in result.stderr


# --- the role check verifies the expression form, not only the names ----------


def test_in_list_expression_check_rejects_inverted_or_voided_expressions() -> None:
    from tools.control_service import check_in_list_expression

    roles = ("administrator", "operator", "observer")
    assert check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer')", "code", roles
    )
    assert check_in_list_expression(
        "code IN ('observer', 'administrator', 'operator')", "code", roles
    )
    assert not check_in_list_expression(
        "code NOT IN ('administrator', 'operator', 'observer')", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer') OR true", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer', 'auditor')", "code", roles
    )
    assert not check_in_list_expression("code = 'administrator'", "code", roles)
    assert not check_in_list_expression(
        "scope_type IN ('all', 'project', 'environment')", "code", roles
    )


def test_in_list_expression_check_requires_a_comma_separated_list() -> None:
    from tools.control_service import check_in_list_expression

    roles = ("administrator", "operator", "observer")
    assert check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer')", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator' 'operator' 'observer')", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator'\n'operator'\n'observer')", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator',, 'operator', 'observer')", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer',)", "code", roles
    )
    assert not check_in_list_expression(
        "code IN ('administrator', 'operator', 'observer' ,)", "code", roles
    )
    assert not check_in_list_expression("code IN ()", "code", roles)


def test_declared_role_constraint_has_the_expected_expression_form() -> None:
    pytest.importorskip("sqlalchemy")
    from tools.control_service import check_in_list_expression

    from authsvc.storage import models as _models  # noqa: F401  (registers the metadata)
    from authsvc.storage.base import Base

    table = Base.metadata.tables["role"]
    sqltexts = [
        str(constraint.sqltext)
        for constraint in table.constraints
        if getattr(constraint, "name", None) == "ck_role_code"
    ]
    assert sqltexts
    assert check_in_list_expression(
        sqltexts[0], "code", ("administrator", "operator", "observer")
    )
