"""Stand configuration validation with stable, field-pathed diagnostics.

Single responsibility: ``validate_stand_config`` turns a parsed stand
configuration object plus trusted accepted-pin input into a
``ValidationReport(errors, normalized)``.

Design decisions that the contract fixes:

* **Closed schema.** Unknown fields are reported (``UNKNOWN_FIELD``) with their
  field path; nothing is silently dropped. Compose/YAML-shaped documents and
  JSON-schema documents therefore fail as unknown-field collections.
* **Trusted pins only.** The accepted OCI *index* digests arrive as the
  typed ``AcceptedPins`` parameter constructed by trusted code (the registry file
  ``config/accepted-pins.json`` owned by the deployment adapter). A user document cannot supply,
  replace or extend them: an ``accepted_pins`` key is an unknown field. A
  well-formed digest that is not the accepted index digest is rejected, and
  the linux/amd64 platform manifest digest is recognised and rejected with its
  own code. Pure config validation never proves real image pull readiness.
* **No value echoes.** Messages describe the expected shape and the actual
  Python type; supplied values are never quoted back. Field paths are
  sanitized to kernel-printable form - every character that is not
  ``str.isprintable()`` or is whitespace (C1/Cf/Zl/Zp controls, bidi
  overrides, spaces) is replaced - and length-capped, because a hostile key
  can be long or can forge lines in a rendered report.
* **Executable policy.** Ports, the derived Keycloak management port
  (keycloak_http + 1) and the Keycloak readiness switches are checked against
  the same rules the rootless deployment adapter enforces
  (``stand_policy_issues``), so a configuration that could never be rendered is
  refused at import instead of quarantining the environment when a step starts.
* **Accumulation.** All violations are collected; the report is a frozen value
  object and ``normalized`` is ``None`` unless there are no errors.

Pure by contract for module import: stdlib + ``authsvc.core``/entities only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from authsvc.model.entities import (
    BIND_HOST,
    CONTAINER_ENV_SCHEMA,
    DIGEST_PATTERN,
    FORBIDDEN_ENV_PREFIXES,
    IAM_VERSION_PATTERN,
    PORT_SERVICE_NAMES,
    REQUIRED_PORT_SERVICES,
    SECRET_REF_NAMES,
    SECRET_REF_PATTERN,
    AcceptedImagePin,
    AcceptedPins,
    IAMConfig,
    PortBind,
    SecretRef,
    StandConfig,
    stand_policy_issues,
)

__all__ = [
    "OPTIONAL_STAND_CONFIG_FIELDS",
    "REQUIRED_STAND_CONFIG_FIELDS",
    "ValidationCode",
    "ValidationIssue",
    "ValidationReport",
    "validate_stand_config",
]

REQUIRED_STAND_CONFIG_FIELDS: Final[tuple[str, ...]] = (
    "iam_version",
    "iam_digest",
    "pg_major",
    "pg_digest",
    "ports",
)
OPTIONAL_STAND_CONFIG_FIELDS: Final[tuple[str, ...]] = ("container_env", "secret_refs")

_FIELD_PATH_MAX_LENGTH: Final = 256
_MESSAGE_MAX_LENGTH: Final = 256

_ADDRESS_ALIASES: Final[frozenset[str]] = frozenset(
    {"localhost", "0.0.0.0", "::", "::1", "[::1]", "*"}
)
_DOTTED_ADDRESS: Final = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class ValidationCode(StrEnum):
    """Stable machine codes for VALIDATION diagnostics; values are permanent.

    Machine-code strategy for the two boundaries: these
    CFG-2xxx codes are emitted by ``validate_stand_config`` only. Parse-stage
    rejections in ``authsvc.model.stand_config`` raise the core
    :class:`ConfigError` (machine code CFG-1001) with fixed per-rule text; no
    separate parser codes are declared. The identifier range CFG-2014..2020
    was drafted, never published and never emitted, and is vacated - those
    values will not be reused for a different meaning. CFG-2021
    (VERSION_FORMAT) is published here and first emitted by this revision.
    """

    UNKNOWN_FIELD = "CFG-2001"
    MISSING_FIELD = "CFG-2002"
    WRONG_TYPE = "CFG-2003"
    OUT_OF_RANGE = "CFG-2004"
    DUPLICATE_HOST_PORT = "CFG-2005"
    NON_LOOPBACK_BIND = "CFG-2006"
    FORBIDDEN_ENV_NAME = "CFG-2007"
    ENV_VALUE_INVALID = "CFG-2008"
    SECRET_REF_INVALID = "CFG-2009"
    DIGEST_FORMAT = "CFG-2010"
    DIGEST_NOT_ACCEPTED = "CFG-2011"
    PLATFORM_DIGEST_NOT_PIN = "CFG-2012"
    VERSION_NOT_ACCEPTED = "CFG-2013"
    VERSION_FORMAT = "CFG-2021"


#: Diagnostics for the executable stand policy shared with the deployment adapter.
_POLICY_DIAGNOSTICS: Final[dict[str, tuple[ValidationCode, str]]] = {
    "range": (ValidationCode.OUT_OF_RANGE, "rootless stand ports must be within 1024..65535"),
    "duplicate": (
        ValidationCode.DUPLICATE_HOST_PORT,
        "host port already published by another service",
    ),
    "management_range": (
        ValidationCode.OUT_OF_RANGE,
        "keycloak_http + 1 is the Keycloak management port and must not exceed 65535",
    ),
    "management_collision": (
        ValidationCode.DUPLICATE_HOST_PORT,
        "host port equals the Keycloak management port (keycloak_http + 1)",
    ),
    "disabled": (
        ValidationCode.ENV_VALUE_INVALID,
        "the Keycloak endpoint used by readiness checks cannot be disabled",
    ),
    "unsupported": (
        ValidationCode.UNKNOWN_FIELD,
        "the stand publishes Keycloak over HTTP only; an HTTPS port is not supported",
    ),
    "connections": (
        ValidationCode.OUT_OF_RANGE,
        "PostgreSQL reserves three connections for superusers; the limit must be at least 4",
    ),
}


def _sanitize(text: str, cap: int) -> str:
    """Render diagnostic text kernel-printable: every character that is not
    ``str.isprintable()`` or is whitespace is replaced with ``?`` (C1/Cf/Zl/Zp
    controls and spaces must not survive into a field path), then the result is
    length-capped."""
    cleaned = "".join(ch if (ch.isprintable() and not ch.isspace()) else "?" for ch in str(text))
    return cleaned[:cap]


def _join_path(parent: str, segment: object) -> str:
    child = _sanitize(str(segment), 64)
    return child if not parent else f"{parent}.{child}"[:_FIELD_PATH_MAX_LENGTH]


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """One diagnostic: a stable code, a sanitized field path, a safe message."""

    field_path: str
    code: ValidationCode
    message: str

    def __post_init__(self) -> None:
        if not isinstance(self.field_path, str) or not isinstance(self.message, str):
            raise TypeError("field_path and message must be str")
        if not isinstance(self.code, ValidationCode):
            raise TypeError(f"code must be a ValidationCode member, got {type(self.code).__name__}")
        object.__setattr__(self, "field_path", _sanitize(self.field_path, _FIELD_PATH_MAX_LENGTH))
        object.__setattr__(self, "message", _sanitize(self.message, _MESSAGE_MAX_LENGTH))


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Frozen outcome of validation: collected issues and the normalized value."""

    errors: tuple[ValidationIssue, ...]
    normalized: StandConfig | None

    def __post_init__(self) -> None:
        collected = tuple(self.errors)
        for issue in collected:
            if not isinstance(issue, ValidationIssue):
                raise TypeError(
                    f"errors must contain ValidationIssue values, got {type(issue).__name__}"
                )
        object.__setattr__(self, "errors", collected)

    @property
    def is_valid(self) -> bool:
        return not self.errors


def _type_name(value: object) -> str:
    return type(value).__name__


def _is_address_shaped(value: object) -> bool:
    """Recognize attempts to control the publish address instead of the port."""
    if isinstance(value, Mapping):
        return True  # compose long syntax (host_ip/published/...)
    if isinstance(value, str):
        text = value.strip()
        return (
            ":" in text
            or "/" in text
            or text in _ADDRESS_ALIASES
            or _DOTTED_ADDRESS.fullmatch(text) is not None
        )
    return False


class _Collector:
    def __init__(self) -> None:
        self.issues: list[ValidationIssue] = []

    def add(self, field_path: str, code: ValidationCode, message: str) -> None:
        self.issues.append(ValidationIssue(field_path, code, message))

    def reject_unknown_keys(
        self, parent: str, mapping: Mapping[object, object], known: tuple[str, ...] | frozenset[str]
    ) -> None:
        for key in mapping:
            if key not in known:
                self.add(
                    _join_path(parent, key),
                    ValidationCode.UNKNOWN_FIELD,
                    "unknown field; the stand-config schema is closed",
                )

    def check_mapping(self, parent: str, value: object) -> bool:
        if isinstance(value, Mapping):
            return True
        self.add(
            parent,
            ValidationCode.WRONG_TYPE,
            f"expected a JSON object, got {_type_name(value)}",
        )
        return False

    def check_digest(self, path: str, value: object) -> str | None:
        if not isinstance(value, str):
            self.add(path, ValidationCode.WRONG_TYPE, f"expected a string, got {_type_name(value)}")
            return None
        if DIGEST_PATTERN.fullmatch(value) is None:
            self.add(
                path,
                ValidationCode.DIGEST_FORMAT,
                "digest must be the bare OCI index digest sha256:<64 lowercase hex>",
            )
            return None
        return value

    def check_digest_acceptance(
        self,
        path: str,
        digest: str | None,
        pin: AcceptedImagePin | None,
    ) -> None:
        if digest is None or pin is None:
            return
        if digest == pin.index_digest:
            return
        if digest == pin.linux_amd64_manifest_digest:
            self.add(
                path,
                ValidationCode.PLATFORM_DIGEST_NOT_PIN,
                "linux/amd64 platform manifest digest is not a pin; "
                "the OCI index digest is required",
            )
        else:
            self.add(
                path,
                ValidationCode.DIGEST_NOT_ACCEPTED,
                "digest is not an accepted pin for this version",
            )

    def validate_ports(self, ports: Mapping[object, object]) -> dict[str, PortBind]:
        self.reject_unknown_keys("ports", ports, PORT_SERVICE_NAMES)
        for service in REQUIRED_PORT_SERVICES:
            if service not in ports:
                self.add(
                    f"ports.{service}",
                    ValidationCode.MISSING_FIELD,
                    "required publish port is missing",
                )
        normalized: dict[str, PortBind] = {}
        seen_hosts: dict[int, str] = {}
        for service, value in ports.items():
            if service not in PORT_SERVICE_NAMES:
                continue
            path = _join_path("ports", service)
            if isinstance(value, bool) or not isinstance(value, int):
                if _is_address_shaped(value):
                    self.add(
                        path,
                        ValidationCode.NON_LOOPBACK_BIND,
                        f"publish addresses cannot be supplied; binds are always {BIND_HOST}",
                    )
                else:
                    self.add(
                        path,
                        ValidationCode.WRONG_TYPE,
                        f"expected an integer port, got {_type_name(value)}",
                    )
                continue
            if not 1 <= value <= 65535:
                self.add(
                    path,
                    ValidationCode.OUT_OF_RANGE,
                    "port must be an integer within 1..65535",
                )
                continue
            if value in seen_hosts:
                self.add(
                    path,
                    ValidationCode.DUPLICATE_HOST_PORT,
                    f"host port already published by service {seen_hosts[value]}",
                )
                continue
            seen_hosts[value] = str(service)
            normalized[str(service)] = PortBind(value)
        return normalized

    def validate_container_env(self, container_env: Mapping[object, object]) -> dict[str, object]:
        normalized: dict[str, object] = {}
        for name, value in container_env.items():
            path = _join_path("container_env", name)
            spec = CONTAINER_ENV_SCHEMA.get(name) if isinstance(name, str) else None
            if spec is None:
                if isinstance(name, str) and name.startswith(FORBIDDEN_ENV_PREFIXES):
                    self.add(
                        path,
                        ValidationCode.FORBIDDEN_ENV_NAME,
                        "container_env name is in a forbidden family "
                        "(DOCKER_*/COMPOSE_*/JAVA_OPTS*/KC_BOOTSTRAP_*)",
                    )
                else:
                    self.add(
                        path,
                        ValidationCode.UNKNOWN_FIELD,
                        "container_env name is not in the schema-fixed allowlist",
                    )
                continue
            if spec.value_type == "boolean":
                if not isinstance(value, bool):
                    self.add(
                        path,
                        ValidationCode.WRONG_TYPE,
                        f"expected a boolean, got {_type_name(value)}",
                    )
                else:
                    normalized[str(name)] = value
            elif spec.value_type == "integer":
                if isinstance(value, bool) or not isinstance(value, int):
                    self.add(
                        path,
                        ValidationCode.WRONG_TYPE,
                        f"expected an integer, got {_type_name(value)}",
                    )
                elif not (spec.minimum is None or spec.minimum <= value) or not (
                    spec.maximum is None or value <= spec.maximum
                ):
                    self.add(
                        path,
                        ValidationCode.OUT_OF_RANGE,
                        f"integer must be within {spec.minimum}..{spec.maximum}",
                    )
                else:
                    normalized[str(name)] = value
            else:
                if not isinstance(value, str):
                    self.add(
                        path,
                        ValidationCode.WRONG_TYPE,
                        f"expected a string, got {_type_name(value)}",
                    )
                elif spec.pattern is None or re.fullmatch(spec.pattern, value) is not None:
                    normalized[str(name)] = value
                else:
                    self.add(
                        path,
                        ValidationCode.ENV_VALUE_INVALID,
                        "value does not match the schema-fixed pattern for this name",
                    )
        return normalized

    def validate_secret_refs(self, secret_refs: Mapping[object, object]) -> dict[str, SecretRef]:
        self.reject_unknown_keys("secret_refs", secret_refs, SECRET_REF_NAMES)
        normalized: dict[str, SecretRef] = {}
        for name, value in secret_refs.items():
            if name not in SECRET_REF_NAMES:
                continue
            path = _join_path("secret_refs", name)
            if not isinstance(value, str):
                self.add(
                    path,
                    ValidationCode.WRONG_TYPE,
                    f"expected a reference string, got {_type_name(value)}",
                )
                continue
            if SECRET_REF_PATTERN.fullmatch(value) is None:
                self.add(
                    path,
                    ValidationCode.SECRET_REF_INVALID,
                    "secret entry must be a keyring reference (keyring:...); "
                    "values are never accepted here",
                )
                continue
            normalized[str(name)] = SecretRef(value)
        return normalized


def validate_stand_config(
    config: Mapping[str, object],
    *,
    accepted_pins: AcceptedPins,
) -> ValidationReport:
    """Validate one parsed stand configuration against the closed contract.

    ``accepted_pins`` is the trusted typed input and must be an
    :class:`AcceptedPins`; user JSON cannot influence it. Returns a report
    whose ``normalized`` is a :class:`StandConfig` when, and only when, there
    are no errors.
    """
    if not isinstance(accepted_pins, AcceptedPins):
        raise TypeError(
            f"accepted_pins must be an AcceptedPins, got {type(accepted_pins).__name__}"
        )
    if not isinstance(config, Mapping):
        return ValidationReport(
            (ValidationIssue("", ValidationCode.WRONG_TYPE, "config must be a JSON object"),),
            None,
        )
    issues = _Collector()
    issues.reject_unknown_keys(
        "", config, REQUIRED_STAND_CONFIG_FIELDS + OPTIONAL_STAND_CONFIG_FIELDS
    )
    for field_name in REQUIRED_STAND_CONFIG_FIELDS:
        if field_name not in config:
            issues.add(
                field_name,
                ValidationCode.MISSING_FIELD,
                "required field is missing",
            )

    iam_version = config.get("iam_version")
    iam_version_ok = isinstance(iam_version, str)
    if "iam_version" in config and not iam_version_ok:
        issues.add(
            "iam_version",
            ValidationCode.WRONG_TYPE,
            f"expected a string, got {_type_name(iam_version)}",
        )
    elif iam_version_ok and IAM_VERSION_PATTERN.fullmatch(iam_version) is None:
        # Shape parity: the server enforces the same
        # MAJOR.MINOR.PATCH shape the public JSON Schema declares, so a
        # two-part label can never pass the server while failing a
        # schema-based client check - even if a trusted pin carried it.
        issues.add(
            "iam_version",
            ValidationCode.VERSION_FORMAT,
            "iam_version must be a MAJOR.MINOR.PATCH version",
        )
        iam_version_ok = False
    pg_major = config.get("pg_major")
    pg_major_ok = not isinstance(pg_major, bool) and isinstance(pg_major, int)
    if "pg_major" in config and not pg_major_ok:
        issues.add(
            "pg_major",
            ValidationCode.WRONG_TYPE,
            f"expected an integer, got {_type_name(pg_major)}",
        )
    elif pg_major_ok and pg_major < 1:
        issues.add("pg_major", ValidationCode.OUT_OF_RANGE, "pg_major must be at least 1")
        pg_major_ok = False

    iam_digest = issues.check_digest("iam_digest", config.get("iam_digest"))
    pg_digest = issues.check_digest("pg_digest", config.get("pg_digest"))

    iam_pin = accepted_pins.iam.get(iam_version) if iam_version_ok else None
    if iam_version_ok and iam_pin is None:
        issues.add(
            "iam_version",
            ValidationCode.VERSION_NOT_ACCEPTED,
            "iam_version is not in the accepted pins",
        )
    pg_pin = accepted_pins.postgres.get(pg_major) if pg_major_ok else None
    if pg_major_ok and pg_pin is None:
        issues.add(
            "pg_major",
            ValidationCode.VERSION_NOT_ACCEPTED,
            "pg_major is not in the accepted pins",
        )
    issues.check_digest_acceptance("iam_digest", iam_digest, iam_pin)
    issues.check_digest_acceptance("pg_digest", pg_digest, pg_pin)

    ports: dict[str, PortBind] = {}
    if "ports" in config:
        raw_ports = config["ports"]
        if issues.check_mapping("ports", raw_ports):
            ports = issues.validate_ports(raw_ports)

    container_env: dict[str, object] = {}
    if "container_env" in config:
        raw_env = config["container_env"]
        if issues.check_mapping("container_env", raw_env):
            container_env = issues.validate_container_env(raw_env)

    secret_refs: dict[str, SecretRef] = {}
    if "secret_refs" in config:
        raw_refs = config["secret_refs"]
        if issues.check_mapping("secret_refs", raw_refs):
            secret_refs = issues.validate_secret_refs(raw_refs)

    for path, reason in stand_policy_issues(
        {name: bind.port for name, bind in ports.items()}, container_env
    ):
        if reason == "missing":
            # validate_ports has already reported the absent or invalid binding.
            continue
        code, message = _POLICY_DIAGNOSTICS[reason]
        issues.add(path, code, message)

    if issues.issues:
        return ValidationReport(tuple(issues.issues), None)

    iam = IAMConfig(
        iam_version=str(iam_version),
        pg_major=int(pg_major),
        iam_digest=str(iam_digest),
        pg_digest=str(pg_digest),
    )
    normalized = StandConfig(
        iam_version=iam.iam_version,
        pg_major=iam.pg_major,
        iam_digest=iam.iam_digest,
        pg_digest=iam.pg_digest,
        ports=ports,
        container_env=container_env,
        secret_refs=secret_refs,
    )
    return ValidationReport((), normalized)
