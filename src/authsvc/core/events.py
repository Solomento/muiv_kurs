"""Step events: the append-only record of what a run did, and its serialization.

Single responsibility: the shape of one recorded step transition plus the declared
serialization contract in both directions. Reconstruction from a recorded payload is
what lets a later module rebuild run state after a restart, so ``from_payload``
validates every declared field and ignores everything else.

Nothing outside the declared field set is serialized: an unknown key in an incoming
payload is dropped, not echoed, and the detail of an event is a typed value object
rather than a free-form mapping.

Scope of the field validation, stated precisely: ``run_id``, ``adapter`` and ``action``
must be identifier text; ``note`` must satisfy ``str.isprintable()`` within its length
cap; and ``from_payload`` is the untrusted boundary that turns any contract violation
into a ``ValueError``. Letters, digits and punctuation in any script are accepted in a
note, Cyrillic included, and the empty note is accepted. Rejected is exactly what
``str.isprintable()`` rejects: the C0 and C1 control ranges, the line and paragraph
separators (U+2028, U+2029), every non-ASCII space separator (U+00A0, U+202F, U+3000) and
every format character (U+00AD, the joiners, bidirectional overrides). Several are line
breaks or reorderings for ``str.splitlines()``, so a note could otherwise forge a line in
a stored record.

Consequence for callers: constructing an :class:`EventDetail` with such a character
raises :class:`ValueError`, and ``from_payload`` reports the same violation as a
``ValueError`` instead of producing a record. This is a *structural* check: it is
not, and cannot be, a secrecy guarantee, and a printable string that happens to be
sensitive is accepted and serialized like any other. There is no secret classifier and
no redaction step in this module. Callers remain responsible for putting only safe
diagnostics and real references into these slots.

Failure messages of ``from_payload`` are fixed and bounded: they name the field and
the rule that was broken, never the rejected value, whatever its length or characters.
The original exception survives only as ``__cause__`` for the caller's own log; it is
not part of the public message.

Pure by contract: no I/O, no environment access, no application imports.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from authsvc.core.enums import TERMINAL_STEP_STATES, OpaqueRefKind, StepState, can_transition
from authsvc.core.errors import OpaqueRef

__all__ = [
    "DETAIL_PAYLOAD_FIELDS",
    "EVENT_PAYLOAD_FIELDS",
    "EventDetail",
    "OpaqueRef",
    "StepEvent",
    "from_payload",
    "to_payload",
    "validate_replay",
]

EVENT_PAYLOAD_FIELDS: Final[tuple[str, ...]] = (
    "run_id",
    "seq",
    "adapter",
    "action",
    "state",
    "detail",
)
DETAIL_PAYLOAD_FIELDS: Final[tuple[str, ...]] = ("note", "opaque_refs")

_IDENTIFIER_PATTERN: Final = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_NOTE_MAX_LENGTH: Final = 256


@dataclass(frozen=True, slots=True)
class EventDetail:
    """Declared diagnostic content of an event: a short note and opaque references."""

    note: str = ""
    opaque_refs: tuple[OpaqueRef, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.note, str):
            raise TypeError(f"note must be a str, got {type(self.note).__name__}")
        if len(self.note) > _NOTE_MAX_LENGTH:
            raise ValueError(f"note must not exceed {_NOTE_MAX_LENGTH} characters")
        if not self.note.isprintable():
            raise ValueError(
                "note must be printable text: control characters, line and paragraph "
                "separators and formatting controls are rejected"
            )
        refs = tuple(self.opaque_refs)
        for ref in refs:
            if not isinstance(ref, OpaqueRef):
                raise TypeError(
                    f"opaque_refs must contain OpaqueRef values, got {type(ref).__name__}"
                )
        object.__setattr__(self, "opaque_refs", refs)


@dataclass(frozen=True, slots=True)
class StepEvent:
    """One recorded state transition of one step inside one run."""

    run_id: str
    seq: int
    adapter: str
    action: str
    state: StepState
    detail: EventDetail

    def __post_init__(self) -> None:
        for field_name in ("run_id", "adapter", "action"):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise TypeError(f"{field_name} must be a str, got {type(value).__name__}")
            if _IDENTIFIER_PATTERN.fullmatch(value) is None:
                raise ValueError(f"{field_name} must be 1-64 characters of [A-Za-z0-9._:-]")
        if isinstance(self.seq, bool) or not isinstance(self.seq, int):
            raise TypeError(f"seq must be an int, got {type(self.seq).__name__}")
        if self.seq < 0:
            raise ValueError("seq must not be negative")
        if not isinstance(self.state, StepState):
            raise TypeError(f"state must be a StepState member, got {type(self.state).__name__}")
        if not isinstance(self.detail, EventDetail):
            raise TypeError(f"detail must be an EventDetail, got {type(self.detail).__name__}")


def to_payload(event: StepEvent) -> dict[str, object]:
    """Serialize an event to exactly the declared field set, in declared order."""
    if not isinstance(event, StepEvent):
        raise TypeError(f"event must be a StepEvent, got {type(event).__name__}")
    return {
        "run_id": event.run_id,
        "seq": event.seq,
        "adapter": event.adapter,
        "action": event.action,
        "state": str(event.state),
        "detail": {
            "note": event.detail.note,
            "opaque_refs": [ref.to_payload() for ref in event.detail.opaque_refs],
        },
    }


def _payload_state(raw: object) -> StepState:
    """Convert the untrusted ``state`` field, echoing nothing back on failure."""
    try:
        return StepState(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "payload violates the event contract: state must be one of the declared "
            "StepState values"
        ) from exc


def _payload_ref(item: object) -> OpaqueRef:
    """Convert one untrusted reference entry, echoing nothing back on failure."""
    if not isinstance(item, Mapping):
        raise ValueError(
            "payload violates the event contract: detail.opaque_refs entries must be "
            "mappings with a declared kind and value"
        )
    try:
        kind = OpaqueRefKind(item["kind"])  # type: ignore[arg-type]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            "payload violates the event contract: detail.opaque_refs kind must be one "
            "of the declared OpaqueRefKind values"
        ) from exc
    try:
        return OpaqueRef(kind, item["value"])  # type: ignore[arg-type]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(
            "payload violates the event contract: detail.opaque_refs value must be a "
            "declared reference identifier"
        ) from exc


def from_payload(payload: Mapping[str, object]) -> StepEvent:
    """Rebuild an event from a recorded payload.

    Declared fields are validated; undeclared keys are ignored so that a payload
    written by a newer producer cannot smuggle extra content into the record.

    This is the untrusted boundary: any violation of the declared contract, whatever
    its Python type, is reported as :class:`ValueError` with a fixed, bounded message
    that names the field and the rule only. The rejected value is never echoed, and
    the original exception is kept as ``__cause__``, never as message text. Direct
    construction of :class:`StepEvent` keeps its stricter ``TypeError`` for
    programming mistakes.
    """
    if not isinstance(payload, Mapping):
        raise ValueError(f"payload must be a mapping, got {type(payload).__name__}")
    missing = [name for name in EVENT_PAYLOAD_FIELDS if name not in payload]
    if missing:
        raise ValueError(f"payload is missing declared fields: {', '.join(missing)}")

    raw_detail = payload["detail"]
    if not isinstance(raw_detail, Mapping):
        raise ValueError(f"detail must be a mapping, got {type(raw_detail).__name__}")

    raw_refs = raw_detail.get("opaque_refs", ())
    if isinstance(raw_refs, (str, bytes)) or not isinstance(raw_refs, Sequence):
        raise ValueError("detail.opaque_refs must be a sequence of references")

    state = _payload_state(payload["state"])
    refs = tuple(_payload_ref(item) for item in raw_refs)
    try:
        return StepEvent(
            run_id=payload["run_id"],  # type: ignore[arg-type]
            seq=payload["seq"],  # type: ignore[arg-type]
            adapter=payload["adapter"],  # type: ignore[arg-type]
            action=payload["action"],  # type: ignore[arg-type]
            state=state,
            detail=EventDetail(note=raw_detail.get("note", ""), opaque_refs=refs),  # type: ignore[arg-type]
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"payload violates the event contract: {exc}") from exc


def validate_replay(recorded: Sequence[StepEvent]) -> None:
    """Check a recorded log against the run-level and step-level contracts.

    A run log is the concatenation of its steps, one step after another::

        PENDING RUNNING ... SUCCEEDED | PENDING RUNNING ... CANCELLED | PENDING ...

    Rules, applied in this order:

    1. every element is a :class:`StepEvent`, and every event belongs to the same
       ``run_id`` - one log describes one run;
    2. ``seq`` strictly increases across the whole log, which is what orders the
       concatenation. Steps have no identifier of their own: the same ``(adapter,
       action)`` pair may occur in several steps and only ``seq`` tells them apart;
    3. the first event of a log must be non-terminal (``PENDING`` or ``RUNNING``). A
       step may not appear in a log already finished, because the log would hold its
       end without its start. Starting at ``RUNNING`` covers the case where the step
       was already in flight when the recorded log begins. No retention or truncation
       policy is assumed here; that decision belongs to the storage layer and the run executor;
    4. inside a step, the state machine applies;
    5. at a step boundary - that is, when the previous event is terminal - the next
       event must be ``PENDING``, which opens the next step. ``SUCCEEDED -> RUNNING``
       and every other continuation of an already finished step are rejected.

    Rules 1 and 2 are global to the run; rules 3 to 5 describe the steps inside it.
    """
    previous: StepEvent | None = None
    for event in recorded:
        if not isinstance(event, StepEvent):
            raise TypeError(f"event must be a StepEvent, got {type(event).__name__}")
        if previous is None:
            if event.state in TERMINAL_STEP_STATES:
                raise ValueError(
                    f"first event of a log must open a step, got terminal state "
                    f"{event.state} at seq {event.seq}"
                )
            previous = event
            continue
        if event.run_id != previous.run_id:
            raise ValueError(f"run_id changed inside one log: {previous.run_id} -> {event.run_id}")
        if event.seq <= previous.seq:
            raise ValueError(f"seq must strictly increase: {previous.seq} -> {event.seq}")
        if previous.state in TERMINAL_STEP_STATES:
            if event.state is not StepState.PENDING:
                raise ValueError(
                    f"step boundary after {previous.state} must open the next step with "
                    f"PENDING, got {event.state} at seq {event.seq}"
                )
        elif not can_transition(previous.state, event.state):
            raise ValueError(
                f"illegal transition {previous.state} -> {event.state} at seq {event.seq}"
            )
        previous = event
