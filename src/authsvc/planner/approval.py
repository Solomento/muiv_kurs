"""Immutable snapshot producer and independent executor-side integrity checks."""

from __future__ import annotations

import hmac
from copy import deepcopy

from authsvc.core.errors import ConfigError
from authsvc.planner.fingerprint import canonical_json, snapshot_sha256
from authsvc.planner.steps import validate_steps
from authsvc.secrets.port import validate_ref, validate_version
from authsvc.secrets.redact import require_nonsecret_payload


def validate_secret_refs(refs) -> list[dict]:
    if not isinstance(refs, list):
        raise ConfigError("Secret references must be an ordered metadata list.")
    result = []
    names = set()
    for row in refs:
        if not isinstance(row, dict) or set(row) != {"name", "ref", "version", "class"}:
            raise ConfigError("Secret metadata must contain name, ref, version and class only.")
        if row["name"] in names or row["class"] not in ("init_only", "runtime"):
            raise ConfigError("Secret metadata has a duplicate name or invalid class.")
        try:
            validate_ref(row["ref"])
            validate_version(row["version"])
        except TypeError, ValueError:
            raise ConfigError("Secret metadata contains an invalid reference or version.") from None
        names.add(row["name"])
        result.append(deepcopy(row))
    return sorted(result, key=lambda row: row["name"])


def build_snapshot(plan, environment, *, author_id, secret_refs) -> dict:
    steps = deepcopy(validate_steps(plan.steps))
    refs = validate_secret_refs(secret_refs)
    require_nonsecret_payload(steps)
    first_args = steps[0]["args"]
    snapshot = {
        "steps": steps,
        "template_version": plan.template_version,
        "author_id": str(author_id),
        "environment_id": str(environment.id),
        "installation_id": str(environment.installation_id),
        "image_digests": {"iam": environment.iam_digest, "postgres": environment.pg_digest},
        "nonsecret_config": deepcopy(first_args.get("config", {})),
        "environment_config": {
            name: deepcopy(getattr(environment, name))
            for name in (
                "iam_version",
                "pg_major",
                "iam_digest",
                "pg_digest",
                "ports",
                "container_env",
            )
        },
        "secret_refs": refs,
        "state_fingerprint": first_args.get("state_fingerprint", ""),
    }
    require_nonsecret_payload(snapshot)
    # Eagerly reject nonfinite and otherwise non-JSON material before SQL insertion.
    canonical_json(snapshot)
    return snapshot


def verify_snapshot(snapshot, expected_sha256: str, *, steps=None) -> bool:
    try:
        require_nonsecret_payload(snapshot)
        validate_steps(snapshot["steps"])
        validate_secret_refs(snapshot["secret_refs"])
        actual = snapshot_sha256(snapshot)
        if not isinstance(expected_sha256, str) or not hmac.compare_digest(actual, expected_sha256):
            return False
        return steps is None or canonical_json(steps) == canonical_json(snapshot["steps"])
    except ConfigError, KeyError, TypeError, ValueError:
        return False
