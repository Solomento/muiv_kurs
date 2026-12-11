"""Deterministic plans from pinned environment identity and closed nonsecret inputs."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass

from authsvc.core.errors import ConfigError
from authsvc.model.entities import (
    CONTAINER_ENV_SCHEMA,
    PortBind,
    StandConfig,
    stand_policy_issues,
)
from authsvc.planner.fingerprint import snapshot_sha256
from authsvc.planner.steps import validate_steps
from authsvc.secrets.redact import require_nonsecret_payload

TEMPLATE_VERSION = "authsvc-stand-1"
_CONFIG_FIELDS = frozenset(
    {"iam_version", "pg_major", "iam_digest", "pg_digest", "ports", "container_env"}
)
_IDENTITY_FIELDS = ("iam_version", "pg_major", "iam_digest", "pg_digest")


@dataclass(frozen=True, slots=True)
class ComputedPlan:
    steps: list[dict]
    template_version: str = TEMPLATE_VERSION


def environment_config(env) -> dict:
    return {name: deepcopy(getattr(env, name)) for name in _CONFIG_FIELDS}


def normalize_config(env, config=None) -> dict:
    base = environment_config(env)
    if isinstance(config, StandConfig):
        config = {name: getattr(config, name) for name in _IDENTITY_FIELDS} | {
            "ports": {
                key: {"host": value.host, "port": value.port} for key, value in config.ports.items()
            },
            "container_env": dict(config.container_env),
        }
    if config is not None:
        if not isinstance(config, dict) or set(config) - _CONFIG_FIELDS:
            raise ConfigError("config: unknown field or credential value is not accepted.")
        for field_name in _IDENTITY_FIELDS:
            if field_name in config and config[field_name] != base[field_name]:
                raise ConfigError("config: pinned component identity requires a new environment.")
        base.update(deepcopy(config))
    require_nonsecret_payload(base)
    if not isinstance(base["ports"], dict):
        raise ConfigError("config.ports: expected an object.")
    for name, binding in list(base["ports"].items()):
        if type(binding) is int:
            base["ports"][name] = {"host": "127.0.0.1", "port": binding}
    for binding in base["ports"].values():
        if not isinstance(binding, dict) or set(binding) != {"host", "port"}:
            raise ConfigError("config.ports: expected a fixed host/port binding.")
        try:
            PortBind(port=binding["port"], host=binding["host"])
        except TypeError, ValueError:
            raise ConfigError("config.ports: only valid loopback bindings are accepted.") from None
    if not isinstance(base["container_env"], dict):
        raise ConfigError("config.container_env: expected an object.")
    # Reuse entity-level closed schema validation without accepting user image pins.
    try:
        StandConfig(
            **{name: base[name] for name in _IDENTITY_FIELDS},
            ports={key: PortBind(**value) for key, value in base["ports"].items()},
            container_env=base["container_env"],
        )
    except TypeError, ValueError:
        raise ConfigError(
            "config: environment variables or ports violate the closed schema."
        ) from None
    # Reading this mapping documents that no caller-defined variable family is admitted.
    if set(base["container_env"]) - CONTAINER_ENV_SCHEMA.keys():
        raise ConfigError("config.container_env: unknown field.")
    # A supplied change must also be executable by the deployment adapter.
    if config is not None:
        _require_stand_policy(base)
    return base


def _require_stand_policy(config: dict) -> None:
    """Refuse a configuration the deployment adapter could never render."""

    if stand_policy_issues(
        {name: binding["port"] for name, binding in config["ports"].items()},
        config["container_env"],
    ):
        raise ConfigError(
            "config: keycloak_http and postgres ports are required and keycloak_https "
            "is not supported; ports must be 1024..65535, differ from each other and from "
            "the Keycloak management port (keycloak_http + 1); Keycloak health and HTTP "
            "cannot be disabled; PG_MAX_CONNECTIONS must be at least 4."
        )


def _saved_settings(config: dict) -> dict:
    return {
        "ports": {name: binding["port"] for name, binding in config["ports"].items()},
        "container_env": config["container_env"],
    }


def compute_plan(env, config=None, state_snapshot=None, *, operation="deploy") -> ComputedPlan:
    supplied = config
    config = normalize_config(env, config)
    if supplied is not None and _saved_settings(config) != _saved_settings(normalize_config(env)):
        # A plan applies the saved settings. Ports and container variables are
        # changed in the environment settings, which accept a change only before
        # the stand is created; a plan for an existing stand would otherwise
        # address ports its containers were never created with.
        raise ConfigError(
            "config: ports and container variables come from the saved environment "
            "settings; save a change there before planning."
        )
    state = {} if state_snapshot is None else deepcopy(state_snapshot)
    if not isinstance(state, dict):
        raise ConfigError("state_snapshot: expected a safe readback object.")
    require_nonsecret_payload(state)
    operations = {
        "create": ["stand.create"],
        "start": ["stand.start"],
        "stop": ["stand.stop"],
        "destroy": ["stand.destroy"],
        "configure": ["iam.configure", "iam.verify"],
        "verify": ["iam.verify"],
        "iam.configure": ["iam.configure", "iam.verify"],
        "iam.verify": ["iam.verify"],
    }
    if operation == "deploy":
        exists = state.get("exists", state.get("state") in ("running", "stopped"))
        actions = [] if exists is True else ["stand.create"]
        actions += [] if state.get("running") is True else ["stand.start"]
        actions += ["iam.configure", "iam.verify"]
    elif operation in operations:
        actions = operations[operation]
    else:
        raise ConfigError("operation: unsupported fixed deployment operation.")
    if {"stand.create", "stand.start"} & set(actions):
        # The effective configuration may be a stored one accepted by an older
        # policy; a stand is created or started only from an executable one,
        # while stop, destroy and verification stay available.
        _require_stand_policy(config)
    fingerprint = snapshot_sha256(state)
    args = {"config": config, "state_fingerprint": fingerprint, "secret_refs": []}
    steps = [
        {"seq": index, "adapter_action": action, "args": deepcopy(args)}
        for index, action in enumerate(actions, 1)
    ]
    for step in steps:
        if step["adapter_action"] == "iam.configure":
            step["args"]["bootstrap"] = (
                state.get("exists") is False
                or state.get("state") == "absent"
                or state.get("iam_configured") is False
            )
    validate_steps(steps)
    return ComputedPlan(steps)
