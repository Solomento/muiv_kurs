"""Closed adapter action vocabulary and conservative resume-tail verification."""

from __future__ import annotations

from authsvc.core.errors import ConfigError
from authsvc.secrets.redact import require_nonsecret_payload

ADAPTER_ACTIONS = frozenset(
    {"stand.create", "stand.start", "stand.stop", "stand.destroy", "iam.configure", "iam.verify"}
)


def validate_steps(steps) -> list[dict]:
    if not isinstance(steps, list) or not steps:
        raise ConfigError("Plan must contain a nonempty ordered step list.")
    previous = -1
    for step in steps:
        if not isinstance(step, dict) or set(step) != {"seq", "adapter_action", "args"}:
            raise ConfigError("Plan step must contain seq, adapter_action and args only.")
        seq = step["seq"]
        if type(seq) is not int or seq < 0 or seq <= previous:
            raise ConfigError("Plan step sequence must be unique and strictly increasing.")
        if step["adapter_action"] not in ADAPTER_ACTIONS or not isinstance(step["args"], dict):
            raise ConfigError("Plan contains an unknown adapter action or invalid arguments.")
        if set(step["args"]) - {
            "config",
            "state_fingerprint",
            "secret_refs",
            "bootstrap",
            "realm",
            "client_id",
            "username",
            "redirect_uri",
        }:
            raise ConfigError("Plan adapter arguments contain an unknown field.")
        require_nonsecret_payload(step)
        previous = seq
    return steps


def complete_resume_tail(approved_steps, observations) -> list[int]:
    """Require readback for every step, an applied prefix and a nonempty unapplied tail."""
    validate_steps(approved_steps)
    expected = [step["seq"] for step in approved_steps]
    if not isinstance(observations, dict) or set(observations) != set(expected):
        raise ConfigError("Resume requires a complete readback of every approved step.")
    tail = []
    for seq in expected:
        state = observations[seq]
        if state == "not_applied":
            tail.append(seq)
        elif state != "applied" or tail:
            raise ConfigError("Resume readback is indeterminate or not a complete ordered tail.")
    if not tail:
        raise ConfigError("Resume has no verified unapplied tail.")
    return tail
