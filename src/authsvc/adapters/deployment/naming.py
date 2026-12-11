"""Deterministic names, never user supplied shell fragments."""

from __future__ import annotations

from collections.abc import Mapping
from uuid import UUID

from authsvc.core.errors import ConfigError

APP_PREFIX = "authsvc_"


def field(value, name, default=None):
    result = (
        value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)
    )
    if result is default and name in {"iam_version", "pg_major", "iam_digest", "pg_digest"}:
        iam = value.get("iam") if isinstance(value, Mapping) else getattr(value, "iam", None)
        if iam is not None:
            return field(iam, name, default)
    return result


def project_name(environment) -> str:
    expected = APP_PREFIX + UUID(str(field(environment, "id"))).hex
    supplied = field(environment, "compose_project_name", expected)
    if supplied != expected:
        raise ConfigError("Compose project name does not match the fixed environment name.")
    return expected


def port_value(ports, name, default=None):
    value = ports.get(name, default)
    if value is None:
        return None
    if isinstance(value, Mapping):
        if value.get("host", "127.0.0.1") != "127.0.0.1":
            raise ConfigError("Only loopback port publication is permitted.")
        value = value.get("port", value.get("host_port"))
    elif hasattr(value, "port"):
        if value.host != "127.0.0.1":
            raise ConfigError("Only loopback port publication is permitted.")
        value = value.port
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ConfigError("Rootless stand ports must be integers from 1024 to 65535.")
    return value


def http_port(environment):
    ports = field(environment, "ports", {})
    return port_value(ports, "keycloak_http", ports.get("iam", 18080))


def management_port(environment):
    ports = field(environment, "ports", {})
    return port_value(
        ports, "keycloak_management", ports.get("management", http_port(environment) + 1)
    )
