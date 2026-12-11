"""Closed Compose template. Secret values cannot enter this document."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path

from authsvc.adapters.deployment.naming import field, http_port, management_port, port_value
from authsvc.core.errors import ConfigError
from authsvc.model.entities import (
    CONTAINER_ENV_SCHEMA,
    PG_MIN_CONNECTIONS,
    AcceptedImagePin,
    AcceptedPins,
)

TEMPLATE_VERSION = "keycloak-stand-v1"
IAM_REPOSITORY = "quay.io/keycloak/keycloak"
PG_REPOSITORY = "docker.io/library/postgres"
FIXED_COMMAND = (
    "start-dev",
    "--health-enabled=true",
    "--metrics-enabled=true",
    "--http-enabled=true",
    "--http-management-port=9000",
)
FIXED_ENTRYPOINT = (
    "/bin/bash",
    "-ec",
    'export KC_DB_PASSWORD="$(</run/secrets/pg_password)"; '
    "if [[ -s /run/secrets/bootstrap_password ]]; then "
    "export KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin; "
    'export KC_BOOTSTRAP_ADMIN_PASSWORD="$(</run/secrets/bootstrap_password)"; fi; '
    'exec /opt/keycloak/bin/kc.sh "$@"',
    "authsvc",
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def load_pins(source):
    if isinstance(source, (str, Path)):
        with Path(source).open(encoding="utf-8") as handle:
            source = json.load(handle)
    if not isinstance(source, dict) or set(source) - {"iam", "postgres", "metadata"}:
        raise ConfigError("Accepted image registry is malformed.")
    return source


def typed_pins(source):
    pins = load_pins(source)
    return AcceptedPins(
        iam={
            str(k): AcceptedImagePin(
                str(v.get("version", k)), v["index_digest"], v["linux_amd64_manifest_digest"]
            )
            for k, v in pins["iam"].items()
        },
        postgres={
            int(k): AcceptedImagePin(
                str(v.get("version", k)), v["index_digest"], v["linux_amd64_manifest_digest"]
            )
            for k, v in pins["postgres"].items()
        },
    )


def checked_pin(environment, pins, kind):
    key = str(field(environment, "iam_version" if kind == "iam" else "pg_major"))
    expected_repo = IAM_REPOSITORY if kind == "iam" else PG_REPOSITORY
    digest = field(environment, "iam_digest" if kind == "iam" else "pg_digest")
    pin = pins.get(kind, {}).get(key)
    if (
        not isinstance(pin, dict)
        or pin.get("repository") != expected_repo
        or not isinstance(digest, str)
        or _DIGEST.fullmatch(digest) is None
        or pin.get("index_digest") != digest
        or _DIGEST.fullmatch(pin.get("linux_amd64_manifest_digest", "")) is None
    ):
        raise ConfigError("Image digest/version/repository is not in the accepted registry.")
    if kind == "postgres" and str(pin.get("version", key)).split(".")[0] != key:
        raise ConfigError("PostgreSQL major differs from accepted pin.")
    return expected_repo + "@" + digest


def require_pg_connections(environment):
    """Refuse a connection limit PostgreSQL does not start with (see PG_MIN_CONNECTIONS)."""
    supplied = field(environment, "container_env", {})
    value = supplied.get("PG_MAX_CONNECTIONS") if isinstance(supplied, Mapping) else None
    if type(value) is int and value < PG_MIN_CONNECTIONS:
        raise ConfigError("PostgreSQL does not start with PG_MAX_CONNECTIONS below 4.")


def render_compose(environment, pins, labels, secret_files):
    """Return JSON-compatible fixed Compose data, with paths but no secret values."""
    iam = checked_pin(environment, pins, "iam")
    postgres = checked_pin(environment, pins, "postgres")
    supplied = field(environment, "container_env", {})
    if not isinstance(supplied, Mapping) or set(supplied) - set(CONTAINER_ENV_SCHEMA):
        raise ConfigError("Container environment is outside the typed allowlist.")
    for name, value in supplied.items():
        spec = CONTAINER_ENV_SCHEMA[name]
        if spec.value_type == "boolean" and type(value) is not bool:
            raise ConfigError("Container boolean has wrong type.")
        if spec.value_type == "integer" and (
            type(value) is not int or not spec.minimum <= value <= spec.maximum
        ):
            raise ConfigError("Container integer is outside its range.")
        if spec.value_type == "string" and (
            not isinstance(value, str) or re.fullmatch(spec.pattern, value) is None
        ):
            raise ConfigError("Container string has wrong format.")
    if (
        supplied.get("KC_HEALTH_ENABLED", True) is not True
        or supplied.get("KC_HTTP_ENABLED", True) is not True
    ):
        raise ConfigError("Required health and HTTP checks cannot be disabled.")
    require_pg_connections(environment)
    ports = [
        {
            "target": 8080,
            "published": str(http_port(environment)),
            "host_ip": "127.0.0.1",
            "protocol": "tcp",
        },
        {
            "target": 9000,
            "published": str(management_port(environment)),
            "host_ip": "127.0.0.1",
            "protocol": "tcp",
        },
    ]
    if port_value(field(environment, "ports", {}), "keycloak_https") is not None:
        # The stand serves Keycloak over HTTP only (start-dev); an HTTPS port would
        # be left unpublished without notice. Stop and removal render nothing.
        raise ConfigError("The stand publishes Keycloak over HTTP only; HTTPS is not supported.")
    pg_host = port_value(field(environment, "ports", {}), "postgres")
    all_ports = [int(p["published"]) for p in ports] + ([pg_host] if pg_host else [])
    if len(all_ports) != len(set(all_ports)):
        raise ConfigError("Published host ports collide.")
    iam_env = {
        "KC_DB": "postgres",
        "KC_DB_URL": "jdbc:postgresql://postgres:5432/keycloak",
        "KC_DB_USERNAME": "keycloak",
        "KC_HEALTH_ENABLED": "true",
        "KC_METRICS_ENABLED": "true",
    }
    for name in ("KC_HOSTNAME",):
        if name in supplied:
            iam_env[name] = str(supplied[name])
    services = {
        "postgres": {
            "image": postgres,
            "platform": "linux/amd64",
            "labels": dict(labels),
            "environment": {
                "POSTGRES_DB": "keycloak",
                "POSTGRES_USER": "keycloak",
                "POSTGRES_PASSWORD_FILE": "/run/secrets/pg_password",
            },
            "volumes": [
                "pgdata:"
                + (
                    "/var/lib/postgresql"
                    if field(environment, "pg_major") >= 18
                    else "/var/lib/postgresql/data"
                )
            ],
            "secrets": ["pg_password"],
            "healthcheck": {
                "test": ["CMD-SHELL", "pg_isready -U keycloak -d keycloak"],
                "interval": "3s",
                "timeout": "3s",
                "retries": 40,
            },
            "networks": ["stand"],
            "restart": "no",
        },
        "keycloak": {
            "image": iam,
            "platform": "linux/amd64",
            "labels": dict(labels),
            "entrypoint": list(FIXED_ENTRYPOINT),
            "command": list(FIXED_COMMAND),
            "environment": iam_env,
            "ports": ports,
            "secrets": ["pg_password", "bootstrap_password"],
            "depends_on": {"postgres": {"condition": "service_healthy"}},
            "networks": ["stand"],
            "restart": "no",
        },
    }
    if "PG_MAX_CONNECTIONS" in supplied:
        # The official image passes these arguments to the server it starts.
        services["postgres"]["command"] = [
            "postgres",
            "-c",
            f"max_connections={supplied['PG_MAX_CONNECTIONS']}",
        ]
    if pg_host:
        services["postgres"]["ports"] = [
            {"target": 5432, "published": str(pg_host), "host_ip": "127.0.0.1", "protocol": "tcp"}
        ]
    return {
        "services": services,
        "networks": {"stand": {"labels": dict(labels)}},
        "volumes": {"pgdata": {"labels": dict(labels)}},
        "secrets": {
            name: {"file": str(secret_files[name])}
            for name in ("pg_password", "bootstrap_password")
        },
    }
