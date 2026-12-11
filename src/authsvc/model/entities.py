"""Model entities: the frozen vocabulary of stand configuration.

Single responsibility: typed, immutable value objects for Project, Environment,
IAMConfig and StandConfig plus the fixed constants of the stand contract
(loopback bind host, schema-fixed container_env allowlist, keyring reference
shape, subprocess environment allowlist, image repositories).

Scope boundaries, stated precisely:

* Entities carry *structural* invariants only: types, patterns, ranges,
  frozen mappings, and the schema-fixed NAME allowlists (container_env names,
  port service names, secret reference names - this
  shape holds on the entity types themselves, so consumers rebuilding these
  entities from stored rows cannot smuggle in non-schema names). Acceptance
  decisions - is this digest an accepted pin, is this version approved - belong
  to ``authsvc.model.validation`` with trusted typed input. No business
  workflow, no SQL, no storage lives here.
* ``secret_refs`` are references (``keyring:...`` identifiers) and can never
  carry secret material by construction: a reference is a short identifier
  string with no whitespace or quoting. Verifying that a keyring entry exists
  belongs to the secrets package.
* ``SUBPROCESS_ENV_ALLOWLIST`` is an APPLICATION CONSTANT. It is not read from
  and can never be extended by user JSON; the fixed runner-local DOCKER_HOST /
  context *names* it lists are sourced by a later runner from administrator-owned
  ``config/runner.local.toml`` only. This module never reads that file.
* Repository names are fixed constants of the compose template; no entity has
  a field through which user input could override repo, tag, image or command.

Pure by contract for module import: no I/O, no environment reads, no console,
no network. (``authsvc.core`` is the only imported application package.)
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final
from uuid import UUID

from authsvc.core.errors import ConfigError

__all__ = [
    "BIND_HOST",
    "CONTAINER_ENV_SCHEMA",
    "DIGEST_PATTERN",
    "FORBIDDEN_ENV_PREFIXES",
    "IAM_IMAGE_REPOSITORY",
    "IAM_VERSION_PATTERN",
    "IMMUTABLE_ENVIRONMENT_FIELDS",
    "PG_MIN_CONNECTIONS",
    "PORT_SERVICE_NAMES",
    "POSTGRES_IMAGE_REPOSITORY",
    "PUBLISHED_PORT_SERVICES",
    "REQUIRED_ENABLED_ENV",
    "REQUIRED_PORT_SERVICES",
    "SECRET_REF_NAMES",
    "SECRET_REF_PATTERN",
    "STAND_PORT_MAX",
    "STAND_PORT_MIN",
    "SUBPROCESS_ENV_ALLOWLIST",
    "AcceptedImagePin",
    "AcceptedPins",
    "ContainerEnvSpec",
    "Environment",
    "IAMConfig",
    "PortBind",
    "Project",
    "SecretRef",
    "StandConfig",
    "assert_pinned_identity_matches",
    "stand_policy_issues",
]

#: The only publish bind address a stand may ever use (R: loopback-only).
BIND_HOST: Final = "127.0.0.1"

#: Image repositories are FIXED CONSTANTS of the compose template; user
#: configuration has no field that could override them.
IAM_IMAGE_REPOSITORY: Final = "quay.io/keycloak/keycloak"
POSTGRES_IMAGE_REPOSITORY: Final = "docker.io/library/postgres"

#: Publish-port services known to the stand template. Host ports are published
#: on 127.0.0.1 only; container-internal ports are fixed by the template.
PORT_SERVICE_NAMES: Final[frozenset[str]] = frozenset(
    {"keycloak_http", "keycloak_https", "postgres"}
)
REQUIRED_PORT_SERVICES: Final[tuple[str, ...]] = ("keycloak_http", "postgres")
#: Services the stand template publishes; the schema still names keycloak_https,
#: which the shared policy refuses.
PUBLISHED_PORT_SERVICES: Final[tuple[str, ...]] = ("keycloak_http", "postgres")

#: Executable stand policy. The rootless deployment adapter publishes host ports
#: from 1024 to 65535 only and derives the Keycloak management port as
#: keycloak_http + 1; the readiness checks need the Keycloak health and HTTP
#: endpoints. Import and configuration updates apply the same rules, so such a
#: configuration is refused before it is stored, not when a step renders it.
STAND_PORT_MIN: Final[int] = 1024
STAND_PORT_MAX: Final[int] = 65535
REQUIRED_ENABLED_ENV: Final[tuple[str, ...]] = ("KC_HEALTH_ENABLED", "KC_HTTP_ENABLED")
#: PostgreSQL keeps superuser_reserved_connections (3) plus reserved_connections (0)
#: slots and does not start unless max_connections is larger than their sum, so a
#: PG_MAX_CONNECTIONS the stand passes to the server must be at least 4.
PG_MIN_CONNECTIONS: Final[int] = 4


def stand_policy_issues(
    ports: Mapping[str, int], container_env: Mapping[str, object]
) -> list[tuple[str, str]]:
    """Return ``(field_path, reason)`` for each violation of the executable policy.

    ``ports`` maps a service name to an integer host port that already passed the
    schema type check; ``container_env`` holds schema-typed values. Reasons:
    ``missing`` (a required service has no port: the deployment adapter would
    publish a default one the other bindings were never checked against),
    ``range`` (outside 1024..65535), ``duplicate`` (two services publish the
    same host port), ``management_range`` (keycloak_http + 1 is above 65535),
    ``management_collision`` (another published port equals keycloak_http + 1)
    ``disabled`` (a required Keycloak endpoint is off), ``unsupported`` (a
    service the stand template does not publish: Keycloak is served over HTTP
    only, so a keycloak_https port would be accepted and silently ignored) and
    ``connections`` (a PG_MAX_CONNECTIONS with which PostgreSQL would not start).
    """
    issues: list[tuple[str, str]] = [
        (f"ports.{name}", "missing") for name in REQUIRED_PORT_SERVICES if name not in ports
    ]
    issues += [
        (f"ports.{name}", "unsupported")
        for name in sorted(ports)
        if name not in PUBLISHED_PORT_SERVICES
    ]
    seen: set[int] = set()
    for name, port in ports.items():
        if not STAND_PORT_MIN <= port <= STAND_PORT_MAX:
            issues.append((f"ports.{name}", "range"))
        if port in seen:
            issues.append((f"ports.{name}", "duplicate"))
        seen.add(port)
    http = ports.get("keycloak_http")
    if http is not None and STAND_PORT_MIN <= http <= STAND_PORT_MAX:
        management = http + 1
        if management > STAND_PORT_MAX:
            issues.append(("ports.keycloak_http", "management_range"))
        else:
            for name, port in ports.items():
                if name != "keycloak_http" and port == management:
                    issues.append((f"ports.{name}", "management_collision"))
    for name in REQUIRED_ENABLED_ENV:
        if container_env.get(name, True) is False:
            issues.append((f"container_env.{name}", "disabled"))
    connections = container_env.get("PG_MAX_CONNECTIONS")
    if type(connections) is int and connections < PG_MIN_CONNECTIONS:
        issues.append(("container_env.PG_MAX_CONNECTIONS", "connections"))
    return issues


#: container_env is a schema-fixed, typed allowlist. Names not listed are
#: rejected; the listed families below are rejected outright with their own
#: diagnostics.
FORBIDDEN_ENV_PREFIXES: Final[tuple[str, ...]] = (
    "DOCKER_",
    "COMPOSE_",
    "JAVA_OPTS",
    "KC_BOOTSTRAP_",
)

#: Keyring references are identifiers, never values: no whitespace, no quoting,
#: bounded length, and always namespace-prefixed.
SECRET_REF_PATTERN: Final = re.compile(r"keyring:[A-Za-z0-9._:@/-]{1,112}")

#: Schema-fixed secret reference names consumed by the stand template.
SECRET_REF_NAMES: Final[frozenset[str]] = frozenset({"iam_admin_bootstrap", "pg_password"})

#: An OCI image pin is ``sha256:<64 lowercase hex>``.
DIGEST_PATTERN: Final = re.compile(r"sha256:[0-9a-f]{64}")

#: Shape of the config-level ``iam_version`` field (MAJOR.MINOR.PATCH). This
#: is the one source of truth for the IAM config field: the public JSON Schema
#: pattern and the server-side validator both derive from it. It deliberately
#: does NOT constrain ``AcceptedImagePin.version``, which is a per-image label
#: (the PostgreSQL pin carries a two-part label like ``18.6``).
IAM_VERSION_PATTERN: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")

#: APPLICATION CONSTANT: the only variable NAMES a stand-spawning
#: subprocess may inherit from its parent environment. Independent of user
#: JSON by construction - there is no config field that reaches it. The
#: DOCKER_HOST / DOCKER_CONTEXT names are runner-local and may be *sourced*
#: only by a later, administrator-owned runner configuration; this module
#: neither reads nor passes through any environment value.
SUBPROCESS_ENV_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {"PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "DOCKER_CONTEXT"}
)


def _require_str_keys(mapping: Mapping[object, object], slot: str) -> dict[str, object]:
    if isinstance(mapping, (str, bytes)) or not isinstance(mapping, Mapping):
        raise TypeError(f"{slot} must be a mapping, got {type(mapping).__name__}")
    frozen: dict[str, object] = {}
    for key, value in mapping.items():
        if not isinstance(key, str):
            raise TypeError(f"{slot} keys must be str, got {type(key).__name__}")
        frozen[key] = value
    return frozen


def _freeze_ports(ports: Mapping[object, object]) -> MappingProxyType[str, PortBind]:
    """Freeze ports while enforcing the schema-fixed service-name allowlist.

    The shape (loopback-only PortBind values, known service names) is
    an invariant of the *entity type itself*, not only of
    the validator: later consumers that rebuild these entities from stored
    rows must not be able to smuggle in a non-schema port key.
    """
    frozen = _require_str_keys(ports, "ports")
    for key, value in frozen.items():
        if key not in PORT_SERVICE_NAMES:
            raise ValueError("ports key is not a schema-fixed service name")
        if not isinstance(value, PortBind):
            raise TypeError("ports values must be PortBind instances")
    return MappingProxyType(frozen)


def _freeze_container_env(
    container_env: Mapping[object, object],
) -> MappingProxyType[str, bool | int | str]:
    """Freeze container_env while enforcing the schema-fixed allowlist.

    Names outside ``CONTAINER_ENV_SCHEMA`` are rejected, with the forbidden
    families (DOCKER_*/COMPOSE_*/JAVA_OPTS*/KC_BOOTSTRAP_*) called out, and
    values must match their spec's type, range and pattern. Messages are fixed
    text: the offending name or value is never echoed.
    """
    frozen = _require_str_keys(container_env, "container_env")
    for name, value in frozen.items():
        spec = CONTAINER_ENV_SCHEMA.get(name)
        if spec is None:
            if name.startswith(FORBIDDEN_ENV_PREFIXES):
                raise ValueError(
                    "container_env name is in a forbidden family "
                    "(DOCKER_*/COMPOSE_*/JAVA_OPTS*/KC_BOOTSTRAP_*)"
                )
            raise ValueError("container_env name is not in the schema-fixed allowlist")
        if spec.value_type == "boolean":
            if not isinstance(value, bool):
                raise TypeError("container_env value must match the schema-fixed type (boolean)")
        elif spec.value_type == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("container_env value must match the schema-fixed type (integer)")
            if not (
                (spec.minimum is None or spec.minimum <= value)
                and (spec.maximum is None or value <= spec.maximum)
            ):
                raise ValueError("container_env integer value is outside the schema-fixed range")
        else:
            if not isinstance(value, str):
                raise TypeError("container_env value must match the schema-fixed type (string)")
            if spec.pattern is not None and re.fullmatch(spec.pattern, value) is None:
                raise ValueError(
                    "container_env string value does not match the schema-fixed pattern"
                )
    return MappingProxyType(frozen)


def _freeze_secret_refs(
    secret_refs: Mapping[object, object],
) -> MappingProxyType[str, SecretRef]:
    """Freeze secret_refs while enforcing the schema-fixed reference names."""
    frozen = _require_str_keys(secret_refs, "secret_refs")
    for name, value in frozen.items():
        if name not in SECRET_REF_NAMES:
            raise ValueError("secret_refs key is not a schema-fixed reference name")
        if not isinstance(value, SecretRef):
            raise TypeError("secret_refs values must be SecretRef instances")
    return MappingProxyType(frozen)


@dataclass(frozen=True, slots=True)
class ContainerEnvSpec:
    """Type specification of one schema-fixed container_env name."""

    name: str
    value_type: Final[str]
    minimum: int | None = None
    maximum: int | None = None
    pattern: str | None = None

    def __post_init__(self) -> None:
        if self.value_type not in ("boolean", "integer", "string"):
            raise ValueError(f"unsupported value_type: {self.value_type!r}")
        if self.pattern is not None:
            re.compile(self.pattern)
        if self.value_type == "boolean" and (self.minimum is not None or self.pattern is not None):
            raise ValueError("boolean specs carry no minimum or pattern")


#: The closed container_env schema: name -> typed spec. Nothing outside
#: this mapping is accepted, and the forbidden families above are rejected with
#: a dedicated code even though they are also absent here.
CONTAINER_ENV_SCHEMA: Final[Mapping[str, ContainerEnvSpec]] = MappingProxyType(
    {
        "KC_HEALTH_ENABLED": ContainerEnvSpec("KC_HEALTH_ENABLED", "boolean"),
        "KC_HTTP_ENABLED": ContainerEnvSpec("KC_HTTP_ENABLED", "boolean"),
        "KC_HOSTNAME": ContainerEnvSpec("KC_HOSTNAME", "string", pattern=r"[A-Za-z0-9.-]{1,253}"),
        "PG_MAX_CONNECTIONS": ContainerEnvSpec(
            "PG_MAX_CONNECTIONS", "integer", minimum=1, maximum=10000
        ),
    }
)


@dataclass(frozen=True, slots=True)
class PortBind:
    """One published service port, always bound to 127.0.0.1.

    The host address is not an input channel: it defaults to ``BIND_HOST`` and
    any other value is rejected at construction.
    """

    port: int
    host: str = BIND_HOST

    def __post_init__(self) -> None:
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError(f"port must be an int, got {type(self.port).__name__}")
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be within 1..65535")
        if self.host != BIND_HOST:
            raise ValueError(f"host must be the fixed loopback bind {BIND_HOST}")


@dataclass(frozen=True, slots=True)
class SecretRef:
    """A keyring reference: an identifier that points at secret material.

    Structural only: the pattern guarantees reference text (no whitespace, no
    quoting, bounded length). Whether the referenced entry exists is verified
    by the secrets package, never here.
    """

    reference: str

    def __post_init__(self) -> None:
        if not isinstance(self.reference, str):
            raise TypeError(f"reference must be a str, got {type(self.reference).__name__}")
        if SECRET_REF_PATTERN.fullmatch(self.reference) is None:
            raise ValueError(
                "reference must be a keyring reference: "
                "keyring:[A-Za-z0-9._:@/-]{1,112} (a reference, never a value)"
            )


@dataclass(frozen=True, slots=True)
class IAMConfig:
    """The pinned identity of an IAM+PostgreSQL stand (immutable after create).

    The three-part ``iam_version`` shape is an invariant of this *entity type*, not
    only of ``validate_stand_config``: ``StandConfig`` delegates to this constructor and
    ``Environment`` holds an ``IAMConfig``, so one check here covers all three direct
    construction paths and the validator can no longer be bypassed by building the
    entity itself. It applies to the config-level IAM version only.
    ``AcceptedImagePin.version`` is deliberately NOT constrained by this pattern: it
    is a per-image label, and the PostgreSQL pin legitimately carries ``18.6``.
    """

    iam_version: str
    pg_major: int
    iam_digest: str
    pg_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.iam_version, str):
            raise TypeError(f"iam_version must be a str, got {type(self.iam_version).__name__}")
        if IAM_VERSION_PATTERN.fullmatch(self.iam_version) is None:
            raise ValueError("iam_version must be a MAJOR.MINOR.PATCH version")
        if isinstance(self.pg_major, bool) or not isinstance(self.pg_major, int):
            raise TypeError(f"pg_major must be an int, got {type(self.pg_major).__name__}")
        if self.pg_major < 1:
            raise ValueError("pg_major must be a positive major version")
        for name in ("iam_digest", "pg_digest"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a str, got {type(value).__name__}")
            if DIGEST_PATTERN.fullmatch(value) is None:
                raise ValueError(f"{name} must match sha256:<64 lowercase hex>")


@dataclass(frozen=True, slots=True)
class StandConfig:
    """Frozen result of validating a stand configuration document.

    Field set is closed: iam_version, iam_digest, pg_major, pg_digest, ports
    (loopback PortBind per service), container_env (schema-typed values) and
    secret_refs (references only). There is deliberately no field for image,
    repository, tag, command or compose text.

    ``__post_init__`` builds an :class:`IAMConfig` from the four identity fields, so
    the MAJOR.MINOR.PATCH ``iam_version`` rule and the digest rules hold for a
    directly constructed ``StandConfig`` exactly as they do through the validator.
    """

    iam_version: str
    iam_digest: str
    pg_major: int
    pg_digest: str
    ports: Mapping[str, PortBind] = field(default_factory=dict)
    container_env: Mapping[str, bool | int | str] = field(default_factory=dict)
    secret_refs: Mapping[str, SecretRef] = field(default_factory=dict)

    def __post_init__(self) -> None:
        iam = IAMConfig(self.iam_version, self.pg_major, self.iam_digest, self.pg_digest)
        object.__setattr__(self, "iam_version", iam.iam_version)
        object.__setattr__(self, "pg_major", iam.pg_major)
        object.__setattr__(self, "iam_digest", iam.iam_digest)
        object.__setattr__(self, "pg_digest", iam.pg_digest)
        object.__setattr__(self, "ports", _freeze_ports(self.ports))
        object.__setattr__(self, "container_env", _freeze_container_env(self.container_env))
        object.__setattr__(self, "secret_refs", _freeze_secret_refs(self.secret_refs))


@dataclass(frozen=True, slots=True)
class Project:
    """Minimal project identity; workflows live in later modules."""

    project_id: UUID
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.project_id, UUID):
            raise TypeError(f"project_id must be a UUID, got {type(self.project_id).__name__}")
        if not isinstance(self.name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.name):
            raise ValueError("name must be 1-128 characters of [A-Za-z0-9._-]")


#: Environment fields that are immutable after creation. A differing value
#: on import/PATCH is rejected and means a NEW environment.
IMMUTABLE_ENVIRONMENT_FIELDS: Final[tuple[str, ...]] = (
    "installation_id",
    "iam_version",
    "iam_digest",
    "pg_major",
    "pg_digest",
    "stand_dir",
    "compose_project_name",
    "daemon_id",
    "daemon_root_dir",
    "docker_context",
    "daemon_rootless",
)


@dataclass(frozen=True, slots=True)
class Environment:
    """One stand environment: pinned identity plus its daemon/compose binding.

    Every identity field listed in ``IMMUTABLE_ENVIRONMENT_FIELDS`` is frozen
    for the lifetime of the environment; mutable lifecycle state (quarantine,
    runs, fencing) is owned by later modules and deliberately absent here.

    The pinned IAM identity is reached through the ``iam: IAMConfig`` field, so its
    MAJOR.MINOR.PATCH ``iam_version`` and digest rules are enforced when that field
    is constructed, not only by ``validate_stand_config``.
    """

    environment_id: UUID
    project_id: UUID
    installation_id: UUID
    iam: IAMConfig
    stand_dir: Path
    ports: Mapping[str, PortBind] = field(default_factory=dict)
    container_env: Mapping[str, bool | int | str] = field(default_factory=dict)
    secret_refs: Mapping[str, SecretRef] = field(default_factory=dict)
    compose_project_name: str | None = None
    daemon_id: str | None = None
    daemon_root_dir: Path | None = None
    docker_context: str | None = None
    daemon_rootless: bool | None = None

    def __post_init__(self) -> None:
        for slot in ("environment_id", "project_id", "installation_id"):
            value = getattr(self, slot)
            if not isinstance(value, UUID):
                raise TypeError(f"{slot} must be a UUID, got {type(value).__name__}")
        if not isinstance(self.iam, IAMConfig):
            raise TypeError(f"iam must be an IAMConfig, got {type(self.iam).__name__}")
        if not isinstance(self.stand_dir, Path):
            raise TypeError(f"stand_dir must be a Path, got {type(self.stand_dir).__name__}")
        if not self.stand_dir.is_absolute():
            raise ValueError("stand_dir must be an absolute native-FS path")
        object.__setattr__(self, "ports", _freeze_ports(self.ports))
        object.__setattr__(self, "container_env", _freeze_container_env(self.container_env))
        object.__setattr__(self, "secret_refs", _freeze_secret_refs(self.secret_refs))
        for slot in ("compose_project_name", "daemon_id", "docker_context"):
            value = getattr(self, slot)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{slot} must be a str or None, got {type(value).__name__}")
        if self.daemon_root_dir is not None and not isinstance(self.daemon_root_dir, Path):
            raise TypeError(
                f"daemon_root_dir must be a Path or None, got {type(self.daemon_root_dir).__name__}"
            )
        if self.daemon_rootless is not None and not isinstance(self.daemon_rootless, bool):
            raise TypeError(
                f"daemon_rootless must be a bool or None, got {type(self.daemon_rootless).__name__}"
            )


@dataclass(frozen=True, slots=True)
class AcceptedImagePin:
    """One trusted accepted pin: OCI index digest plus the amd64 manifest digest.

    The *pin* is the OCI index digest; ``linux_amd64_manifest_digest`` is
    carried only so validation can recognise and reject the platform-manifest
    digest with its own diagnostic instead of a generic mismatch.
    ``version`` is a per-image label, deliberately NOT constrained to the
    config-level ``IAM_VERSION_PATTERN`` shape: the PostgreSQL pin carries a
    two-part label (``18.6``) while the IAM pin carries three parts
    (``26.8.0``). The config boundary applies ``IAM_VERSION_PATTERN`` to the
    user-facing ``iam_version`` field only.
    """

    version: str
    index_digest: str
    linux_amd64_manifest_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not re.fullmatch(
            r"[A-Za-z0-9.]{1,32}", self.version
        ):
            raise ValueError("version must be 1-32 characters of [A-Za-z0-9.]")
        for name in ("index_digest", "linux_amd64_manifest_digest"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a str, got {type(value).__name__}")
            if DIGEST_PATTERN.fullmatch(value) is None:
                raise ValueError(f"{name} must match sha256:<64 lowercase hex>")
        if self.index_digest == self.linux_amd64_manifest_digest:
            raise ValueError("index digest and platform manifest digest must differ")


@dataclass(frozen=True, slots=True)
class AcceptedPins:
    """Trusted typed accepted-pin input (the shape ``config/accepted-pins.json``
    will hold once the deployment adapter owns that file).

    This value is constructed programmatically by trusted code. It is a typed
    parameter of validation, never a field of user JSON: a user document that
    carries an ``accepted_pins`` object is rejected as an unknown field.
    """

    iam: Mapping[str, AcceptedImagePin]
    postgres: Mapping[int, AcceptedImagePin]

    def __post_init__(self) -> None:
        for slot, key_types in (("iam", (str,)), ("postgres", (int,))):
            source = getattr(self, slot)
            if isinstance(source, (str, bytes)) or not isinstance(source, Mapping):
                raise TypeError(f"{slot} must be a mapping, got {type(source).__name__}")
            frozen: dict[object, AcceptedImagePin] = {}
            for key, value in source.items():
                if isinstance(key, bool) or not isinstance(key, key_types):
                    raise TypeError(f"{slot} keys must be {key_types[0].__name__}")
                if not isinstance(value, AcceptedImagePin):
                    raise TypeError(
                        f"{slot} values must be AcceptedImagePin, got {type(value).__name__}"
                    )
                frozen[key] = value
            object.__setattr__(self, slot, MappingProxyType(frozen))
        seen: set[str] = set()
        for mapping in (self.iam, self.postgres):
            for pin in mapping.values():
                for digest in (pin.index_digest, pin.linux_amd64_manifest_digest):
                    if digest in seen:
                        raise ValueError(f"digest {digest} appears in more than one pin")
                    seen.add(digest)


def _identity_values(environment: Environment) -> dict[str, object]:
    return {
        "installation_id": environment.installation_id,
        "iam_version": environment.iam.iam_version,
        "iam_digest": environment.iam.iam_digest,
        "pg_major": environment.iam.pg_major,
        "pg_digest": environment.iam.pg_digest,
        "stand_dir": environment.stand_dir,
        "compose_project_name": environment.compose_project_name,
        "daemon_id": environment.daemon_id,
        "daemon_root_dir": environment.daemon_root_dir,
        "docker_context": environment.docker_context,
        "daemon_rootless": environment.daemon_rootless,
    }


def assert_pinned_identity_matches(existing: Environment, incoming: Environment) -> None:
    """Enforce immutable identity: identity fields are accepted only at environment creation.

    Compares every field in ``IMMUTABLE_ENVIRONMENT_FIELDS`` between an
    existing environment and a config import / PATCH candidate. Any differing
    field raises :class:`ConfigError` naming the differing *field names* only;
    values are never echoed. A differing value means a NEW environment - it is
    never silently adopted.
    """
    if not isinstance(existing, Environment) or not isinstance(incoming, Environment):
        raise TypeError(
            "identity check requires Environment values, got "
            f"{type(existing).__name__} and {type(incoming).__name__}"
        )
    current = _identity_values(existing)
    candidate = _identity_values(incoming)
    differing = [name for name in IMMUTABLE_ENVIRONMENT_FIELDS if current[name] != candidate[name]]
    if differing:
        raise ConfigError(
            "import/PATCH differs on immutable environment fields "
            f"({', '.join(differing)}); a differing pinned value requires a NEW "
            "environment"
        )
