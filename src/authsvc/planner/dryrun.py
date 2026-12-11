"""Readable descriptions of fixed adapter operations; no shell rendering."""

from __future__ import annotations

from dataclasses import dataclass

from authsvc.planner.steps import validate_steps

_EXPLANATIONS = {
    "stand.create": "Create only resources whose verified ownership belongs to this environment.",
    "stand.start": "Start the pinned services using fixed adapter arguments and loopback ports.",
    "stand.stop": "Stop the owned services while preserving persistent data.",
    "stand.destroy": "Remove the owned containers and network while preserving persistent data.",
    "iam.configure": "Apply the declared realm and public client configuration through IAM APIs.",
    "iam.verify": "Verify management readiness and the configured authentication flow.",
}


@dataclass(frozen=True, slots=True)
class DryRunReport:
    steps: tuple[dict, ...]
    external_effects: bool = False


def dry_run(plan) -> DryRunReport:
    return DryRunReport(
        tuple(
            {
                "seq": step["seq"],
                "adapter_action": step["adapter_action"],
                "explanation": _EXPLANATIONS[step["adapter_action"]],
            }
            for step in validate_steps(plan.steps)
        )
    )
