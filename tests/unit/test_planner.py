from copy import deepcopy
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import ConfigError

pytestmark = pytest.mark.unit


def environment():
    return SimpleNamespace(
        id=uuid4(),
        project_id=uuid4(),
        installation_id=uuid4(),
        iam_version="26.8.0",
        pg_major=18,
        iam_digest="sha256:" + "a" * 64,
        pg_digest="sha256:" + "b" * 64,
        ports={
            "keycloak_http": {"host": "127.0.0.1", "port": 8080},
            "postgres": {"host": "127.0.0.1", "port": 15432},
        },
        container_env={},
        stand_dir="/home/test/stand",
        compose_project_name="authsvc-test",
        daemon_id="daemon",
        daemon_root_dir="/home/test/docker",
        docker_context="authsvc",
        daemon_rootless=True,
    )


def test_canonical_hash_order_unicode_and_nonfinite():
    from authsvc.planner.fingerprint import canonical_json, snapshot_sha256

    assert snapshot_sha256({"я": 1, "a": [2]}) == snapshot_sha256({"a": [2], "я": 1})
    assert "я" in canonical_json({"я": 1})
    with pytest.raises(ConfigError):
        canonical_json({"bad": float("nan")})


def test_deterministic_actions_no_shell_or_secret_values():
    from authsvc.planner.planner import compute_plan

    env = environment()
    first = compute_plan(env, operation="deploy", config=None, state_snapshot={"exists": False})
    other = compute_plan(env, operation="deploy", config=None, state_snapshot={"exists": False})
    assert first == other
    assert [s["adapter_action"] for s in first.steps] == [
        "stand.create",
        "stand.start",
        "iam.configure",
        "iam.verify",
    ]
    assert [s["seq"] for s in first.steps] == [1, 2, 3, 4]
    for config in (
        {"password": "planted-secret"},
        {"command": "shell text"},
        {"ports": {"keycloak_http": {"host": "0.0.0.0", "port": 8080}}},
        # Not executable by the rootless adapter: a privileged port, a port equal
        # to the Keycloak management port (keycloak_http + 1), disabled readiness.
        {"ports": {"keycloak_http": 80}},
        {"ports": {"keycloak_http": 8080, "postgres": 8081}},
        # Two services cannot publish the same host port.
        {"ports": {"keycloak_http": 18080, "postgres": 18080}},
        # Both services need a port: without keycloak_http the adapter would
        # publish its default 18080, which no other binding was checked against.
        {"ports": {"postgres": 18080}},
        {"container_env": {"KC_HEALTH_ENABLED": False}},
        {"container_env": {"KC_HTTP_ENABLED": False}},
        # The stand template publishes Keycloak over HTTP only.
        {"ports": {"keycloak_http": 8080, "postgres": 15432, "keycloak_https": 18443}},
        # PostgreSQL does not start with three connections or fewer.
        {"container_env": {"PG_MAX_CONNECTIONS": 3}},
    ):
        with pytest.raises(ConfigError):
            compute_plan(env, operation="deploy", config=config, state_snapshot={})
    # A plan applies the saved settings: a supplied configuration may repeat them
    # but cannot change ports or container variables, even to valid values.
    accepted = {"ports": {"keycloak_http": 8080, "postgres": 15432}, "container_env": {}}
    assert compute_plan(env, operation="deploy", config=accepted, state_snapshot={}).steps
    for changed in (
        {"ports": {"keycloak_http": 18090, "postgres": 15432}},
        {"container_env": {"KC_HEALTH_ENABLED": True, "KC_HTTP_ENABLED": True}},
        {"container_env": {"PG_MAX_CONNECTIONS": 50}},
    ):
        with pytest.raises(ConfigError, match="saved environment settings"):
            compute_plan(env, operation="stop", config=changed, state_snapshot={"exists": True})

    # A stored configuration accepted by an older policy never creates or starts
    # a stand, while stop and destroy stay available.
    legacy = environment()
    legacy.ports = {"keycloak_http": {"host": "127.0.0.1", "port": 80}}
    for operation in ("deploy", "create", "start"):
        with pytest.raises(ConfigError):
            compute_plan(legacy, operation=operation, config=None, state_snapshot={})
    for operation in ("stop", "destroy"):
        assert compute_plan(legacy, operation=operation, config=None, state_snapshot={}).steps


def test_snapshot_covers_steps_identity_config_versions_and_rejects_mutation():
    from authsvc.planner.approval import build_snapshot, verify_snapshot
    from authsvc.planner.fingerprint import snapshot_sha256
    from authsvc.planner.planner import compute_plan

    env, author = environment(), uuid4()
    plan = compute_plan(env, operation="stop", config=None, state_snapshot={"exists": True})
    snapshot = build_snapshot(plan, env, author_id=author, secret_refs=[])
    assert snapshot["author_id"] == str(author)
    assert snapshot["steps"] == plan.steps
    assert verify_snapshot(snapshot, snapshot_sha256(snapshot), steps=plan.steps)
    changed = deepcopy(plan.steps)
    changed[0]["args"]["config"]["container_env"]["KC_HEALTH_ENABLED"] = False
    assert not verify_snapshot(snapshot, snapshot_sha256(snapshot), steps=changed)
    with pytest.raises(ConfigError):
        build_snapshot(
            SimpleNamespace(
                steps=[{"seq": 1, "adapter_action": "stand.stop", "args": {"password": "planted"}}],
                template_version="1",
            ),
            env,
            author_id=author,
            secret_refs=[],
        )


def test_complete_ordered_tail_rejects_gaps_and_indeterminate():
    from authsvc.planner.steps import complete_resume_tail

    approved = [{"seq": x, "adapter_action": "iam.verify", "args": {}} for x in [1, 2, 3]]
    assert complete_resume_tail(approved, {1: "applied", 2: "not_applied", 3: "not_applied"}) == [
        2,
        3,
    ]
    for observations in (
        {1: "applied", 2: "indeterminate", 3: "not_applied"},
        {1: "not_applied", 2: "applied", 3: "not_applied"},
        {1: "applied", 2: "not_applied"},
        {1: "applied", 2: "applied", 3: "applied"},
    ):
        with pytest.raises(ConfigError):
            complete_resume_tail(approved, observations)


def test_unknown_adapter_arguments_cannot_enter_frozen_plan():
    from authsvc.planner.steps import validate_steps

    with pytest.raises(ConfigError):
        validate_steps(
            [
                {
                    "seq": 1,
                    "adapter_action": "stand.start",
                    "args": {"command": "untrusted shell text"},
                }
            ]
        )


def test_plain_integer_ports_normalize_to_stored_loopback_bindings():
    from authsvc.planner.planner import normalize_config

    result = normalize_config(environment(), {"ports": {"keycloak_http": 8180, "postgres": 5433}})
    assert result["ports"] == {
        "keycloak_http": {"host": "127.0.0.1", "port": 8180},
        "postgres": {"host": "127.0.0.1", "port": 5433},
    }
