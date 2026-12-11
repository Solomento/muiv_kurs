"""Machine identifiers and the typed step-state machine of the foundation kernel.

Single responsibility: declare the small set of enumerations whose *member values*
are written into logs, event payloads and API responses. They are a cross-module
contract, therefore renaming or renumbering a member is a breaking change.

Pure by contract: no I/O, no environment access, no application imports.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "TERMINAL_STEP_STATES",
    "OpaqueRefKind",
    "StepState",
    "allowed_transitions",
    "can_transition",
]


class StepState(StrEnum):
    """Lifecycle state of one execution step.

    A state in TERMINAL_STEP_STATES is final *inside its step*: it admits no
    successor transition, so a finished step cannot be reopened or move on within
    the step. This is an in-step property only. Whether an action that already had
    side effects may run again in a later step of the same run is a run-level
    concern owned by the run executor: this table makes no claim about it, and
    ``events.validate_replay`` accepts a new ``PENDING`` step that follows a
    terminal state.
    """

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"


class OpaqueRefKind(StrEnum):
    """Kind of an opaque reference carried by errors and events.

    A reference points at an object; it declares that it does not carry the object's
    content. ``SECRET_REF`` declares that the value is a keyring reference and not
    secret material. That is a contract on the caller: the kernel validates the
    character set of a value, not its meaning.
    """

    ENV_ID = "ENV_ID"
    RUN_ID = "RUN_ID"
    SECRET_REF = "SECRET_REF"


TERMINAL_STEP_STATES: Final[frozenset[StepState]] = frozenset(
    {
        StepState.SUCCEEDED,
        StepState.FAILED,
        StepState.SKIPPED,
        StepState.CANCELLED,
    }
)

_TRANSITIONS: Final[Mapping[StepState, frozenset[StepState]]] = MappingProxyType(
    {
        StepState.PENDING: frozenset(
            {StepState.RUNNING, StepState.SKIPPED, StepState.FAILED, StepState.CANCELLED}
        ),
        # RUNNING -> RUNNING is the re-observation of a step that is still in flight:
        # a step loop checks the cancellation token once per check interval and records
        # what it saw. The strictly increasing sequence number keeps those observations
        # unambiguous, so this self-transition is the only state change allowed to repeat.
        StepState.RUNNING: frozenset(
            {StepState.RUNNING, StepState.SUCCEEDED, StepState.FAILED, StepState.CANCELLED}
        ),
        StepState.SUCCEEDED: frozenset(),
        StepState.FAILED: frozenset(),
        StepState.SKIPPED: frozenset(),
        StepState.CANCELLED: frozenset(),
    }
)


def allowed_transitions(state: StepState) -> frozenset[StepState]:
    """Return the states reachable in one step from ``state``."""
    if not isinstance(state, StepState):
        raise TypeError(f"state must be a StepState member, got {type(state).__name__}")
    return _TRANSITIONS[state]


def can_transition(current: StepState, target: StepState) -> bool:
    """Report whether ``current -> target`` is a legal single-step transition."""
    if not isinstance(target, StepState):
        raise TypeError(f"target must be a StepState member, got {type(target).__name__}")
    return target in allowed_transitions(current)
