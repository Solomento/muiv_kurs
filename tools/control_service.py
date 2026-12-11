"""Command-line interface and entrypoint for the unified authentication deployment controller.

Scope of this module, stated precisely, because the previous revision of this file
claimed more than it could prove:

* ``validate`` checks an UNTRUSTED stand-configuration document against a TRUSTED
  accepted-pins registry that an administrator supplies separately - through
  ``--pins``, or through the fixed trusted path
  ``Код/config/accepted-pins.json``. There is no built-in pin set and no synthetic
  default: a missing or malformed registry is a controlled non-zero failure, never
  a silent fallback. A configuration document can never supply, replace or extend the
  accepted pins: ``accepted_pins`` is an unknown field of the closed stand-config
  schema and is rejected like any other unknown field, and the validation policy is
  unchanged (``validate_stand_config`` still owns every accept/reject decision).
* ``demo`` is a SYNTHETIC SMOKE run. It starts no database, no Keycloak and no
  container and performs no deployment. It runs four offline checks only -
  configuration validation against clearly synthetic pins, offline PostgreSQL DDL
  compilation (no server, no connection, no migration applied), an in-process scrypt
  round trip and an inspection of the role check constraint - and writes a receipt
  that states its own scope, including ``evidence_kind``, ``database_started`` and
  ``keycloak_started``. It never claims an end-to-end deployment, and it never
  prints a PASS it has not computed.
* Every check is a runtime comparison, never an ``assert``: the negative paths stay
  effective under ``python -O``.
* No secret material is disclosed: the smoke test uses a temporary random password
  in memory, and neither the password, nor the derived verifier, nor any part of the
  salt is written to stdout or to the receipt.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Any, Final

from authsvc.auth.passwords import PasswordService, VerifyOutcome
from authsvc.core.clock import SystemClock
from authsvc.model.entities import (
    DIGEST_PATTERN,
    IAM_VERSION_PATTERN,
    AcceptedImagePin,
    AcceptedPins,
)
from authsvc.model.stand_config import (
    MAX_CONFIG_BYTES,
    ConfigError,
    parse_stand_config_json,
)
from authsvc.model.validation import validate_stand_config

__all__ = [
    "EXIT_CONFIG_INVALID",
    "EXIT_CONFIG_PARSE",
    "EXIT_INPUT",
    "EXIT_OK",
    "EXIT_REGISTRY",
    "EXIT_SMOKE_ERROR",
    "EXIT_SMOKE_FAILED",
    "EXIT_SMOKE_UNAVAILABLE",
    "PinsRegistryError",
    "check_in_list_expression",
    "load_accepted_pins",
    "main",
    "run_config_controls",
    "run_role_controls",
    "run_scrypt_controls",
    "synthetic_pins",
]

# Exit codes. They are stable.
EXIT_OK: Final = 0
EXIT_INPUT: Final = 1
EXIT_CONFIG_INVALID: Final = 2
EXIT_CONFIG_PARSE: Final = 3
EXIT_REGISTRY: Final = 4
EXIT_SMOKE_ERROR: Final = 5
EXIT_SMOKE_FAILED: Final = 6
EXIT_SMOKE_UNAVAILABLE: Final = 7

#: Fixed trusted location of the accepted-pins registry. The deployment adapter owns the real
#: file; if it is missing the registry must be supplied with ``--pins``. The path is
#: intentionally NOT created here: a fabricated registry that pretends to accept
#: real images would be worse than a missing one.
DEFAULT_PINS_PATH: Final = Path(__file__).resolve().parents[1] / "config" / "accepted-pins.json"

#: Default output path for the offline smoke test.
DEFAULT_RECEIPT_PATH: Final = Path("service/evidence/demo_execution_receipt.json")

_REGISTRY_MAX_BYTES: Final = 64 * 1024
_REGISTRY_MAX_ENTRIES: Final = 64
_REGISTRY_SECTIONS: Final[tuple[str, ...]] = ("iam", "postgres")
#: Optional provenance block of the registry (how and when the pins were checked).
#: It must be a JSON object and is not used for validation, as in the deployment adapter.
_REGISTRY_INFO_SECTION: Final = "metadata"
_PIN_FIELDS: Final[tuple[str, ...]] = ("index_digest", "linux_amd64_manifest_digest")
#: Descriptive entry fields of the shipped registry (image repository, full version,
#: manifest URL). They must be non-empty strings and do not take part in validation.
_PIN_INFO_FIELDS: Final[tuple[str, ...]] = ("repository", "version", "source_url")
_PG_MAJOR_PATTERN: Final = re.compile(r"[1-9][0-9]{0,2}")

#: The role literals the storage layer actually constrains (role table CHECK
#: constraint ``ck_role_code``). The role set is a database CHECK constraint, not
#: an enum type and not an enforced RBAC mechanism.
EXPECTED_ROLE_CODES: Final[tuple[str, ...]] = ("administrator", "operator", "observer")

#: The assignment scope literals (assignment table CHECK constraint
#: ``ck_assignment_scope_type``). These are SCOPE values, not roles.
EXPECTED_ASSIGNMENT_SCOPES: Final[tuple[str, ...]] = ("all", "project", "environment")

_SYNTHETIC_IAM_VERSION: Final = "26.8.0"
_SYNTHETIC_PG_MAJOR: Final = 16
_SYNTHETIC_IAM_INDEX_DIGEST: Final = "sha256:" + "1" * 64
_SYNTHETIC_IAM_MANIFEST_DIGEST: Final = "sha256:" + "3" * 64
_SYNTHETIC_PG_INDEX_DIGEST: Final = "sha256:" + "2" * 64
_SYNTHETIC_PG_MANIFEST_DIGEST: Final = "sha256:" + "4" * 64
_TAMPERED_DIGEST: Final = "sha256:" + "e" * 64


class PinsRegistryError(Exception):
    """Raised when the trusted accepted-pins registry cannot be loaded.

    The message never echoes registry content: it names the violated rule only.
    """


class _DuplicateRegistryKeyError(Exception):
    """Internal marker: the registry document contains a duplicate object key."""


class _NonFiniteConstantError(Exception):
    """Internal marker: the registry document contains a non-finite constant."""


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def _read_bounded(path: Path, limit: int) -> bytes:
    """Read at most ``limit + 1`` bytes of a file.

    The limit is enforced by the read itself, not by a preceding ``stat``: at
    most one byte beyond the limit is ever pulled into memory, so an oversized
    file cannot exhaust memory and a file that grows between the check and the
    read is still caught.
    """
    with path.open("rb") as handle:
        return handle.read(limit + 1)


def _registry_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build an object, refusing to overwrite a duplicate key silently."""
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _DuplicateRegistryKeyError(key)
        seen.add(key)
    return dict(pairs)


def _reject_constant(name: str) -> object:
    raise _NonFiniteConstantError(name)


def _pin_from_entry(section: str, key: object, value: object) -> AcceptedImagePin:
    """Turn one registry entry into a typed pin, rejecting every wrong shape."""
    if not isinstance(key, str):
        raise PinsRegistryError(f"registry section '{section}' has a non-string key")
    if section == "iam":
        if IAM_VERSION_PATTERN.fullmatch(key) is None:
            raise PinsRegistryError(
                "registry 'iam' key must be a MAJOR.MINOR.PATCH version"
            )
        version = key
    else:
        if _PG_MAJOR_PATTERN.fullmatch(key) is None:
            raise PinsRegistryError("registry 'postgres' key must be a positive major version")
        version = key
    if not isinstance(value, dict):
        raise PinsRegistryError(f"registry entry '{section}' must be a JSON object")
    unknown = sorted(
        str(name) for name in value if name not in _PIN_FIELDS and name not in _PIN_INFO_FIELDS
    )
    if unknown:
        raise PinsRegistryError(f"registry entry '{section}' has an unknown field")
    for name in _PIN_INFO_FIELDS:
        if name in value and (not isinstance(value[name], str) or not value[name]):
            raise PinsRegistryError(
                f"registry entry '{section}' field '{name}' must be a non-empty string"
            )
    missing = [name for name in _PIN_FIELDS if name not in value]
    if missing:
        raise PinsRegistryError(f"registry entry '{section}' is missing a required digest field")
    digests: dict[str, str] = {}
    for name in _PIN_FIELDS:
        digest = value[name]
        if not isinstance(digest, str):
            raise PinsRegistryError(
                f"registry entry '{section}' field '{name}' must be a string digest"
            )
        if DIGEST_PATTERN.fullmatch(digest) is None:
            raise PinsRegistryError(
                f"registry entry '{section}' field '{name}' is not a sha256 OCI digest"
            )
        digests[name] = digest
    if digests["index_digest"] == digests["linux_amd64_manifest_digest"]:
        raise PinsRegistryError(
            f"registry entry '{section}' must not repeat one digest for two roles"
        )
    try:
        return AcceptedImagePin(
            version=version,
            index_digest=digests["index_digest"],
            linux_amd64_manifest_digest=digests["linux_amd64_manifest_digest"],
        )
    except (TypeError, ValueError) as exc:
        raise PinsRegistryError(f"registry entry '{section}' is not a usable pin") from exc


def _pins_from_document(document: object) -> AcceptedPins:
    """Build the typed trusted pin set from a parsed registry document."""
    if not isinstance(document, dict):
        raise PinsRegistryError("registry root must be a JSON object")
    allowed = (*_REGISTRY_SECTIONS, _REGISTRY_INFO_SECTION)
    if any(name not in allowed for name in document):
        raise PinsRegistryError("registry has an unknown top-level section")
    if not isinstance(document.get(_REGISTRY_INFO_SECTION, {}), dict):
        raise PinsRegistryError("registry section 'metadata' must be a JSON object")
    missing = [name for name in _REGISTRY_SECTIONS if name not in document]
    if missing:
        raise PinsRegistryError("registry is missing a required section")
    iam: dict[str, AcceptedImagePin] = {}
    postgres: dict[int, AcceptedImagePin] = {}
    for section in _REGISTRY_SECTIONS:
        entries = document[section]
        if not isinstance(entries, dict):
            raise PinsRegistryError(f"registry section '{section}' must be a JSON object")
        if len(entries) > _REGISTRY_MAX_ENTRIES:
            raise PinsRegistryError(f"registry section '{section}' has too many entries")
        for key, value in entries.items():
            pin = _pin_from_entry(section, key, value)
            if section == "iam":
                iam[key] = pin
            else:
                postgres[int(key)] = pin
    try:
        return AcceptedPins(iam=iam, postgres=postgres)
    except (TypeError, ValueError) as exc:
        raise PinsRegistryError("registry pins are not internally consistent") from exc


def load_accepted_pins(path: Path) -> AcceptedPins:
    """Load the TRUSTED accepted-pins registry from an administrator-owned file.

    The file is strict JSON: duplicate keys, non-finite constants, unknown
    sections, unknown entry fields, wrong value types and malformed digests are
    all rejected. The file is bounded in size and in the number of entries. No
    content of the file is echoed in a diagnostic.
    """
    try:
        raw = _read_bounded(path, _REGISTRY_MAX_BYTES)
    except OSError as exc:
        raise PinsRegistryError(
            f"registry file cannot be read ({type(exc).__name__})"
        ) from exc
    if len(raw) > _REGISTRY_MAX_BYTES:
        raise PinsRegistryError("registry file exceeds the size limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PinsRegistryError("registry file is not valid UTF-8") from exc
    try:
        document = json.loads(
            text,
            object_pairs_hook=_registry_pairs,
            parse_constant=_reject_constant,
        )
    except _DuplicateRegistryKeyError as exc:
        raise PinsRegistryError("registry contains a duplicate JSON key") from exc
    except _NonFiniteConstantError as exc:
        raise PinsRegistryError("registry contains a non-finite JSON constant") from exc
    except RecursionError as exc:
        raise PinsRegistryError("registry nesting is too deep") from exc
    except ValueError as exc:
        raise PinsRegistryError("registry is not well-formed JSON") from exc
    return _pins_from_document(document)


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate an untrusted stand configuration against the trusted pins."""
    config_path = Path(args.config)
    if not config_path.is_file():
        _err(f"FAILED: configuration file not found: {config_path}")
        return EXIT_INPUT
    pins_path = Path(args.pins) if args.pins else DEFAULT_PINS_PATH
    try:
        pins = load_accepted_pins(pins_path)
    except PinsRegistryError as exc:
        _err(f"FAILED: accepted-pins registry error: {exc}")
        return EXIT_REGISTRY
    try:
        raw_config = _read_bounded(config_path, MAX_CONFIG_BYTES)
    except OSError as exc:
        _err(f"FAILED: configuration file cannot be read ({type(exc).__name__})")
        return EXIT_INPUT
    if len(raw_config) > MAX_CONFIG_BYTES:
        _err("FAILED: configuration file exceeds the 256 KiB import limit")
        return EXIT_CONFIG_PARSE
    try:
        parsed = parse_stand_config_json(raw_config)
    except ConfigError as exc:
        _err(f"FAILED: configuration syntax/structure error: [{exc.code}] {exc.message}")
        return EXIT_CONFIG_PARSE
    try:
        report = validate_stand_config(parsed, accepted_pins=pins)
    except TypeError as exc:
        _err(f"FAILED: validation could not run: {exc}")
        return EXIT_CONFIG_INVALID
    if not report.is_valid or report.normalized is None:
        _err(f"FAILED: configuration validation errors in {config_path.name}:")
        for issue in report.errors:
            _err(f"  - [{issue.code.value}] {issue.field_path}: {issue.message}")
        return EXIT_CONFIG_INVALID
    normalized = report.normalized
    ports = ", ".join(f"{name}={bind.port}" for name, bind in sorted(normalized.ports.items()))
    _out(f"SUCCESS: configuration is valid (file: {config_path.name})")
    _out(f"  IAM version: {normalized.iam_version}")
    _out(f"  PostgreSQL major: {normalized.pg_major}")
    _out(f"  Ports: {ports}")
    _out(f"  Accepted-pins registry: {pins_path}")
    return EXIT_OK


def synthetic_pins() -> AcceptedPins:
    """Return a clearly synthetic pin set for the offline smoke run.

    These digests are placeholders. They are NOT accepted real images, they are
    used by the smoke run only, and ``validate`` never falls back to them.
    """
    return AcceptedPins(
        iam={
            _SYNTHETIC_IAM_VERSION: AcceptedImagePin(
                _SYNTHETIC_IAM_VERSION,
                _SYNTHETIC_IAM_INDEX_DIGEST,
                _SYNTHETIC_IAM_MANIFEST_DIGEST,
            )
        },
        postgres={
            _SYNTHETIC_PG_MAJOR: AcceptedImagePin(
                str(_SYNTHETIC_PG_MAJOR),
                _SYNTHETIC_PG_INDEX_DIGEST,
                _SYNTHETIC_PG_MANIFEST_DIGEST,
            )
        },
    )


def synthetic_config(pins: AcceptedPins, *, tampered: bool = False) -> dict[str, object]:
    """Build a synthetic stand configuration document for the smoke run."""
    iam_key = sorted(pins.iam)[0]
    pg_key = sorted(pins.postgres)[0]
    iam_digest = pins.iam[iam_key].index_digest
    if tampered:
        iam_digest = _TAMPERED_DIGEST
    return {
        "iam_version": iam_key,
        "iam_digest": iam_digest,
        "pg_major": pg_key,
        "pg_digest": pins.postgres[pg_key].index_digest,
        "ports": {"keycloak_http": 8080, "postgres": 5432},
    }


def _control(name: str, scope: str, ok: bool, detail: str) -> dict[str, Any]:
    return {
        "name": name,
        "scope": scope,
        "status": "pass" if ok else "fail",
        "detail": detail,
    }


def run_config_controls(
    pins: AcceptedPins, *, inject_failure: bool = False
) -> list[dict[str, Any]]:
    """Run the configuration-validation controls of the smoke run.

    The positive control must be accepted; the negative controls must be
    rejected - including a document that tries to carry its own ``accepted_pins``
    section. Every expectation is evaluated at run time, so ``python -O`` keeps
    the negative paths effective. ``inject_failure`` deliberately inverts two
    expectations (self-test hook): the run must then report a failure.
    """
    scope = (
        "offline validation of a synthetic document against synthetic pins; "
        "no real image is accepted and nothing is deployed"
    )
    controls: list[dict[str, Any]] = []
    positive = validate_stand_config(synthetic_config(pins), accepted_pins=pins)
    controls.append(
        _control(
            "synthetic_config_accepted",
            scope,
            positive.is_valid,
            "synthetic document accepted"
            if positive.is_valid
            else "synthetic document was rejected",
        )
    )
    tampered = validate_stand_config(
        synthetic_config(pins, tampered=True), accepted_pins=pins
    )
    tampered_expected = "accepted" if inject_failure else "rejected"
    tampered_observed = "accepted" if tampered.is_valid else "rejected"
    controls.append(
        _control(
            "unaccepted_digest_rejected",
            scope,
            tampered_observed == tampered_expected,
            f"tampered digest expected {tampered_expected}, observed {tampered_observed}",
        )
    )
    override_document = synthetic_config(pins)
    override_document["accepted_pins"] = {"iam": {}, "postgres": {}}
    override = validate_stand_config(override_document, accepted_pins=pins)
    override_expected = "accepted" if inject_failure else "rejected"
    override_observed = "accepted" if override.is_valid else "rejected"
    controls.append(
        _control(
            "accepted_pins_override_rejected",
            scope,
            override_observed == override_expected,
            (
                "document-supplied accepted_pins expected "
                f"{override_expected}, observed {override_observed}"
            ),
        )
    )
    return controls


def run_scrypt_controls(
    *,
    password: str | None = None,
    wrong_password: str | None = None,
    inject_failure: bool = False,
) -> dict[str, Any]:
    """Run the in-process scrypt round trip of the smoke run.

    The password is ephemeral and random unless a caller injects one (tests do).
    Neither the password, nor the derived verifier, nor any part of the salt is
    returned or printed. The comparison is a runtime check, not an ``assert``.
    """
    scope = (
        "in-process scrypt round trip with an ephemeral random credential; "
        "no keyring, no database, no stored credential"
    )
    service = PasswordService()
    effective_password = password if password is not None else secrets.token_urlsafe(32)
    if wrong_password is None:
        effective_wrong = (
            effective_password if inject_failure else secrets.token_urlsafe(32)
        )
    else:
        effective_wrong = wrong_password
    verifier = service.hash_password(effective_password)
    match_outcome = service.verify_password(effective_password, verifier)
    mismatch_outcome = service.verify_password(effective_wrong, verifier)
    ok = (
        match_outcome == VerifyOutcome.MATCH and mismatch_outcome == VerifyOutcome.NO_MATCH
    )
    return {
        "name": "scrypt_round_trip",
        "scope": scope,
        "status": "pass" if ok else "fail",
        "detail": (
            "scrypt round trip behaved as specified"
            if ok
            else "scrypt round trip did not behave as specified"
        ),
        "algorithm": "scrypt",
        "parameters": {"n": 131072, "r": 8, "p": 1, "dklen": 32, "salt_bytes": 16},
        "outcomes": {
            "correct_password": match_outcome.value,
            "wrong_password": mismatch_outcome.value,
        },
        "secret_material_disclosed": False,
    }


def _ordered(values: set[str] | None, canonical: tuple[str, ...]) -> list[str]:
    """Order known values canonically; unknown values follow, sorted."""
    if values is None:
        return []
    known = [name for name in canonical if name in values]
    extra = sorted(values - set(canonical))
    return [*known, *extra]


def _constraint_sqltext(table_name: str, constraint_name: str) -> str | None:
    """Return the SQL text of one named CHECK constraint, or None."""
    from authsvc.storage import models as _models  # noqa: F401  (registers the metadata)
    from authsvc.storage.base import Base

    table = Base.metadata.tables.get(table_name)
    if table is None:
        return None
    for constraint in table.constraints:
        if getattr(constraint, "name", None) != constraint_name:
            continue
        sqltext = getattr(constraint, "sqltext", None)
        if sqltext is None:
            return None
        return str(sqltext)
    return None


def check_in_list_expression(sqltext: str, column: str, literals: tuple[str, ...]) -> bool:
    """True when the expression is exactly ``column IN ('a', 'b', ...)``.

    The quoted literal set alone does not prove anything: ``NOT IN`` keeps the
    same literals while inverting the restriction, and a trailing ``OR true``
    voids it. This check therefore verifies the expression FORM: the column, the
    ``IN`` operator, and a parenthesised list whose every element is exactly
    one single-quoted literal, separated by exactly one comma. A list without
    commas, with a doubled comma or with a trailing comma is not a valid list
    and is rejected.
    """
    normalized = " ".join(sqltext.split())
    match = re.fullmatch(rf"{re.escape(column)}\s+IN\s*\(([^()]*)\)", normalized)
    if match is None:
        return False
    body = match.group(1)
    if not body.strip():
        return False
    found: list[str] = []
    for element in body.split(","):
        literal = re.fullmatch(r"'([^']*)'", element.strip())
        if literal is None:
            return False
        found.append(literal.group(1))
    return len(found) == len(literals) and set(found) == set(literals)


def run_role_controls() -> dict[str, Any]:
    """Inspect the role and assignment-scope CHECK constraints.

    The role set is a database CHECK constraint, not an enum type and not an
    enforced RBAC mechanism: nothing here proves that any request is authorized.
    The assignment scope values are scope levels, not roles.
    """
    scope = (
        "inspection of the declared CHECK constraints in the storage models; "
        "no database, no RBAC enforcement, no authorization decision"
    )
    try:
        role_sqltext = _constraint_sqltext("role", "ck_role_code")
        scope_sqltext = _constraint_sqltext("assignment", "ck_assignment_scope_type")
    except ImportError as exc:
        return {
            "name": "role_and_scope_constraints",
            "scope": scope,
            "status": "unavailable",
            "detail": f"storage models are not importable ({type(exc).__name__})",
            "roles": [],
            "assignment_scopes": [],
            "rbac_enforcement_checked": False,
        }
    role_codes = set(re.findall(r"'([^']*)'", role_sqltext)) if role_sqltext else set()
    scope_codes = set(re.findall(r"'([^']*)'", scope_sqltext)) if scope_sqltext else set()
    roles = _ordered(role_codes, EXPECTED_ROLE_CODES)
    scopes = _ordered(scope_codes, EXPECTED_ASSIGNMENT_SCOPES)
    roles_ok = role_sqltext is not None and check_in_list_expression(
        role_sqltext, "code", EXPECTED_ROLE_CODES
    )
    scopes_ok = scope_sqltext is not None and check_in_list_expression(
        scope_sqltext, "scope_type", EXPECTED_ASSIGNMENT_SCOPES
    )
    ok = roles_ok and scopes_ok
    return {
        "name": "role_and_scope_constraints",
        "scope": scope,
        "status": "pass" if ok else "fail",
        "detail": (
            "the declared CHECK expressions are IN-lists over the expected literals"
            if ok
            else "a declared CHECK expression is not an IN-list over the expected literals"
        ),
        "check_kind": "expression form and literal set of the declared CHECK constraints",
        "roles": roles,
        "role_source": "role table CHECK constraint ck_role_code",
        "assignment_scopes": scopes,
        "assignment_scope_source": "assignment table CHECK constraint ck_assignment_scope_type",
        "rbac_enforcement_checked": False,
    }


def run_ddl_controls() -> dict[str, Any]:
    """Compile every declared table into PostgreSQL DDL, offline.

    Nothing is executed: this compiles SQL text against the PostgreSQL dialect.
    No server is contacted, no connection is opened and no migration is applied.
    """
    scope = (
        "offline compilation of the declared tables into PostgreSQL DDL; "
        "no server, no connection, no migration applied"
    )
    try:
        from sqlalchemy.dialects import postgresql
        from sqlalchemy.schema import CreateTable

        from authsvc.storage import models as _models  # noqa: F401  (registers the metadata)
        from authsvc.storage.base import Base
    except ImportError as exc:
        return {
            "name": "postgres_ddl_compilation",
            "scope": scope,
            "status": "unavailable",
            "detail": f"SQLAlchemy is not importable ({type(exc).__name__})",
            "tables_count": 0,
            "tables": {},
        }
    tables: dict[str, dict[str, int]] = {}
    failed: list[str] = []
    for name in sorted(Base.metadata.tables):
        table = Base.metadata.tables[name]
        try:
            ddl = str(CreateTable(table).compile(dialect=postgresql.dialect())).strip()
        except Exception as exc:  # reported, never raised to the caller
            failed.append(f"{name}:{type(exc).__name__}")
            continue
        if not ddl:
            failed.append(f"{name}:empty")
            continue
        tables[name] = {"columns_count": len(table.columns)}
    ok = not failed and bool(tables)
    return {
        "name": "postgres_ddl_compilation",
        "scope": scope,
        "status": "pass" if ok else "fail",
        "detail": (
            "every declared table compiles to PostgreSQL DDL"
            if ok
            else "at least one declared table did not compile"
        ),
        "tables_count": len(tables),
        "tables": tables,
        "failed": failed,
    }


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the offline synthetic smoke checks and write the evidence receipt."""
    inject_failure = bool(getattr(args, "self_test_negative", False))
    _out("=" * 78)
    _out("  UNIFIED AUTHENTICATION DEPLOYMENT CONTROLLER - SYNTHETIC SMOKE")
    _out("=" * 78)
    _out("No database, no Keycloak and no container is started by this command.")
    _out("No deployment is performed and no real image is accepted.")

    try:
        checks: list[dict[str, Any]] = []
        checks.extend(run_config_controls(synthetic_pins(), inject_failure=inject_failure))
        checks.append(run_ddl_controls())
        checks.append(run_scrypt_controls(inject_failure=inject_failure))
        checks.append(run_role_controls())
    except Exception as exc:  # the run failed; it is never reported as a PASS
        _err(f"FAILED: the synthetic smoke run could not complete ({type(exc).__name__})")
        return EXIT_SMOKE_ERROR

    for check in checks:
        _out(f"  [{check['status']}] {check['name']}: {check['detail']}")
        _out(f"      scope: {check['scope']}")

    role_check = next(
        (check for check in checks if check["name"] == "role_and_scope_constraints"),
        {},
    )
    roles = list(role_check.get("roles", []))
    scopes = list(role_check.get("assignment_scopes", []))
    if roles:
        _out(f"  Roles declared by the role table constraint: {', '.join(roles)}")
    if scopes:
        _out(f"  Assignment scopes (not roles): {', '.join(scopes)}")

    failed = [check for check in checks if check["status"] == "fail"]
    unavailable = [check for check in checks if check["status"] == "unavailable"]
    if failed:
        result = "fail"
        exit_code = EXIT_SMOKE_FAILED
    elif unavailable:
        result = "incomplete"
        exit_code = EXIT_SMOKE_UNAVAILABLE
    else:
        result = "pass"
        exit_code = EXIT_OK

    project_root = Path(__file__).resolve().parents[3]
    out_file = Path(args.output) if args.output else project_root / DEFAULT_RECEIPT_PATH
    evidence: dict[str, Any] = {
        "evidence_kind": "synthetic_smoke",
        "database_started": False,
        "keycloak_started": False,
        "container_started": False,
        "deployment_performed": False,
        "project": "Corp-IAM-Stand",
        "service": "unified-authentication-deployment-controller",
        "timestamp_utc": SystemClock().now().isoformat(),
        "python_optimized": bool(sys.flags.optimize),
        "result": result,
        "checks": checks,
        "roles": roles,
        "assignment_scopes": scopes,
        "rbac_enforcement_checked": False,
        "accepted_pins_source": "synthetic placeholders, not accepted real images",
    }
    try:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        _err(
            "FAILED: the evidence receipt could not be written "
            f"({type(exc).__name__}); the smoke result was {result}"
        )
        return EXIT_SMOKE_ERROR

    _out("=" * 78)
    _out(f"Synthetic smoke result: {result}")
    _out(f"Receipt saved to: {out_file}")
    _out("=" * 78)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="authsvc",
        description="Unified Authentication Deployment Controller CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_val = subparsers.add_parser(
        "validate",
        help="Validate an untrusted stand configuration against the trusted accepted pins",
    )
    p_val.add_argument("config", help="Path to the untrusted stand config JSON file")
    p_val.add_argument(
        "--pins",
        default=None,
        help=(
            "Path to the trusted accepted-pins registry "
            f"(default: {DEFAULT_PINS_PATH}, which must exist)"
        ),
    )
    p_val.set_defaults(func=cmd_validate)

    p_demo = subparsers.add_parser(
        "demo",
        help="Run the offline synthetic smoke checks (no database, no Keycloak)",
    )
    p_demo.add_argument(
        "--output",
        default=None,
        help=(
            "Path to the evidence JSON receipt "
            f"(default: PROJECT/{DEFAULT_RECEIPT_PATH.as_posix()})"
        ),
    )
    p_demo.add_argument(
        "--self-test-negative",
        action="store_true",
        help=(
            "Self-test hook: invert two negative expectations so the run must fail. "
            "Used to prove that the checks are effective under python -O."
        ),
    )
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        _err("FAILED: interrupted")
        return EXIT_SMOKE_ERROR
    except Exception as exc:  # a user-facing CLI never shows a traceback
        _err(f"FAILED: unexpected error ({type(exc).__name__})")
        return EXIT_SMOKE_ERROR


if __name__ == "__main__":
    sys.exit(main())
