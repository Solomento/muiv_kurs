"""Contract tests for the authsvc.core kernel.

Run with ``-m unit``; the source-purity gate lives in ``test_core_hygiene.py``.

These tests state the contract of the kernel that other packages rely on:

* ``StepState`` is a closed, typed state machine (no implicit states, no resurrection).
* Machine error codes are stable, unique and pattern-checked, and error objects cannot
  carry arbitrary payloads into their repr or serialized form.
* ``StepEvent`` serialization emits exactly the declared field set; undeclared payload
  keys are dropped instead of echoed, and opaque references stay opaque.
* A recorded run log replays: one run, strictly increasing sequence numbers, per-step
  state transitions, and an explicit step boundary between steps.
* Cancellation reaches a step boundary within one check interval.

Every test below asserts a contract property. None of them restate the implementation.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import RFC_4122, UUID

import pytest

from authsvc.core import errors, events
from authsvc.core.cancellation import CancellationToken
from authsvc.core.clock import Clock, SystemClock
from authsvc.core.enums import (
    TERMINAL_STEP_STATES,
    OpaqueRefKind,
    StepState,
    allowed_transitions,
    can_transition,
)
from authsvc.core.events import OpaqueRef
from authsvc.core.ids import new_env_id

pytestmark = pytest.mark.unit

RUN_ID = "run-7f3a"
ADAPTER = "compose"
ACTION = "up"
CHECK_INTERVAL_S = 0.05
# Scheduler tolerance on top of one check interval. It covers thread wake-up delay on a
# loaded host only; it is not a product latency claim.
SCHEDULER_TOLERANCE_S = 1.0
# Time the harness lets the step get in flight before it requests cancellation.
PRE_REQUEST_SLEEP_S = CHECK_INTERVAL_S * 2

# Unicode fixtures built from explicit escape sequences, never pasted as invisible
# characters. C1 controls (Cc), line/paragraph separators (Zl/Zp) and formatting
# controls (Cf) are line breaks or reorderings for str.splitlines() and for many log
# and table viewers, which is what makes them able to forge a line in an audit row.
C1_NEXT_LINE = "\u0085"  # C1 control: a line break for str.splitlines()
C1_CSI = "\u009b"  # C1 control: control sequence introducer (CSI), not a device control string
LINE_SEPARATOR = "\u2028"  # Zl
PARAGRAPH_SEPARATOR = "\u2029"  # Zp
RIGHT_TO_LEFT_OVERRIDE = "\u202e"  # Cf: bidirectional reordering
FORBIDDEN_DIAGNOSTIC_CHARS = (
    C1_NEXT_LINE,
    C1_CSI,
    LINE_SEPARATOR,
    PARAGRAPH_SEPARATOR,
    RIGHT_TO_LEFT_OVERRIDE,
    "\n",
    "\r",
    "\t",
    "\x00",
)


def _ref(kind: OpaqueRefKind = OpaqueRefKind.ENV_ID, value: str = "env-0001") -> OpaqueRef:
    return OpaqueRef(kind, value)


def _event(
    seq: int, state: StepState, detail: events.EventDetail | None = None
) -> events.StepEvent:
    return events.StepEvent(
        run_id=RUN_ID,
        seq=seq,
        adapter=ADAPTER,
        action=ACTION,
        state=state,
        detail=detail if detail is not None else events.EventDetail(),
    )


def _log(states: list[StepState]) -> list[events.StepEvent]:
    """Build a single-step log from consecutive sequence numbers."""
    return [_event(seq, state) for seq, state in enumerate(states)]


# One legal in-step path to every terminal state. SKIPPED is decided from PENDING,
# the other terminal outcomes are reached from a step that actually ran.
_LEGAL_PATH_TO_TERMINAL: dict[StepState, list[StepState]] = {
    StepState.SUCCEEDED: [StepState.PENDING, StepState.RUNNING, StepState.SUCCEEDED],
    StepState.FAILED: [StepState.PENDING, StepState.RUNNING, StepState.FAILED],
    StepState.CANCELLED: [StepState.PENDING, StepState.RUNNING, StepState.CANCELLED],
    StepState.SKIPPED: [StepState.PENDING, StepState.SKIPPED],
}


BASE_PAYLOAD: dict = {
    "run_id": RUN_ID,
    "seq": 0,
    "adapter": ADAPTER,
    "action": ACTION,
    "state": "RUNNING",
    "detail": {},
}


def _two_step_log() -> list[events.StepEvent]:
    """A two-step run in which both steps use the same ``(adapter, action)`` pair.

    ``StepEvent`` carries no step identifier, and the same adapter/action pair is used by
    both steps, so step identity is positional: only the strictly increasing ``seq``
    distinguishes step 1 from step 2. This is the shape that must survive a restart.
    """
    return [
        events.StepEvent(
            run_id=RUN_ID,
            seq=seq,
            adapter=ADAPTER,
            action=ACTION,
            state=state,
            detail=events.EventDetail(),
        )
        for seq, state in enumerate(
            [
                StepState.PENDING,
                StepState.RUNNING,
                StepState.SUCCEEDED,
                StepState.PENDING,
                StepState.RUNNING,
                StepState.CANCELLED,
            ]
        )
    ]


# --------------------------------------------------------------------------- #
# typed state
# --------------------------------------------------------------------------- #


def test_terminal_claim_is_in_step_only_and_makes_no_run_level_guarantee() -> None:
    """A terminal state admits no successor *in its step*; that is all this code promises.

    Guards against re-introducing the over-broad "a terminal step is never restarted,
    so an action cannot silently re-run" wording that the contract
    explicitly disclaims as a rationale rather than a mechanism. `validate_replay`
    really does accept the same (adapter, action) pair again after a terminal state,
    so a claim of run-level repeat protection would be false here and belongs to the run executor.
    """
    log = _two_step_log()
    events.validate_replay(log)
    # The same (adapter, action) pair runs to SUCCEEDED in step 1 and is recorded
    # again in step 2, after the terminal state. That replay is accepted, which is
    # exactly the re-run this module must not claim to prevent.
    assert [(e.adapter, e.action) for e in log] == [(ADAPTER, ACTION)] * len(log)
    assert [e.state for e in log] == [
        StepState.PENDING,
        StepState.RUNNING,
        StepState.SUCCEEDED,
        StepState.PENDING,
        StepState.RUNNING,
        StepState.CANCELLED,
    ]
    assert not can_transition(StepState.SUCCEEDED, StepState.PENDING)
    assert allowed_transitions(StepState.SUCCEEDED) == frozenset()


def test_transition_table_covers_every_declared_member_exactly() -> None:
    """A typo in the transition table must not silently create unreachable states."""
    for state in StepState:
        assert isinstance(allowed_transitions(state), frozenset)
        for target in allowed_transitions(state):
            assert target in StepState, f"{state} -> {target} names an undeclared state"


def test_terminal_states_admit_no_successor() -> None:
    for state in TERMINAL_STEP_STATES:
        assert state in StepState
        assert allowed_transitions(state) == frozenset()
        for target in StepState:
            assert not can_transition(state, target)


def test_completed_step_cannot_be_resurrected() -> None:
    assert not can_transition(StepState.SUCCEEDED, StepState.RUNNING)
    assert not can_transition(StepState.FAILED, StepState.PENDING)


def test_pending_step_cannot_jump_straight_to_success() -> None:
    assert not can_transition(StepState.PENDING, StepState.SUCCEEDED)
    assert can_transition(StepState.PENDING, StepState.RUNNING)
    assert can_transition(StepState.RUNNING, StepState.SUCCEEDED)


def test_every_non_terminal_state_can_reach_cancellation_immediately() -> None:
    for state in StepState:
        if state not in TERMINAL_STEP_STATES:
            assert can_transition(state, StepState.CANCELLED), f"{state} cannot be cancelled"


def test_unknown_state_member_is_rejected() -> None:
    with pytest.raises(ValueError, match="not a valid StepState"):
        StepState("DONE")


# --------------------------------------------------------------------------- #
# typed construction / invalid input
# --------------------------------------------------------------------------- #


def test_event_rejects_untyped_state_string() -> None:
    with pytest.raises(TypeError):
        events.StepEvent(RUN_ID, 0, ADAPTER, ACTION, "RUNNING", events.EventDetail())  # type: ignore[arg-type]


def test_event_rejects_boolean_seq() -> None:
    with pytest.raises(TypeError):
        events.StepEvent(RUN_ID, True, ADAPTER, ACTION, StepState.RUNNING, events.EventDetail())  # type: ignore[arg-type]


def test_event_rejects_negative_seq() -> None:
    with pytest.raises(ValueError, match="negative"):
        events.StepEvent(RUN_ID, -1, ADAPTER, ACTION, StepState.RUNNING, events.EventDetail())


@pytest.mark.parametrize("bad_id", ["", "run id", "run/../etc", "run\nid", "x" * 65])
def test_event_rejects_run_id_outside_declared_charset(bad_id: str) -> None:
    with pytest.raises(ValueError, match="run_id must be"):
        events.StepEvent(bad_id, 0, ADAPTER, ACTION, StepState.RUNNING, events.EventDetail())


def test_detail_rejects_undeclared_field() -> None:
    with pytest.raises(TypeError):
        events.EventDetail(note="ok", password="hunter2")  # type: ignore[call-arg]


def test_opaque_ref_rejects_values_outside_declared_charset() -> None:
    for bad in ["", "two words", "line\nbreak", "x" * 129]:
        with pytest.raises(ValueError, match="identifier"):
            events.OpaqueRef(OpaqueRefKind.SECRET_REF, bad)


def test_error_rejects_non_string_message_object() -> None:
    """A message position is a string slot; accepting objects would leak their repr."""

    class Sneaky:
        def __repr__(self) -> str:
            return "password=hunter2"

    with pytest.raises(TypeError) as excinfo:
        errors.ConfigError(Sneaky())  # type: ignore[arg-type]
    assert "hunter2" not in str(excinfo.value)


def test_diagnostic_slots_are_structural_checks_not_a_secrecy_guarantee() -> None:
    """Character validation is structural, not content classification.

    A printable marker is accepted and serialized verbatim. The kernel therefore does not
    claim that a message, note or reference value is free of sensitive content: callers
    remain responsible for putting only safe diagnostics and real references there.
    """
    marker = "plainmarker-notasecret"
    assert errors.ConfigError(marker).to_payload()["message"] == marker
    detail = events.to_payload(_event(0, StepState.RUNNING, events.EventDetail(note=marker)))[
        "detail"
    ]
    assert detail["note"] == marker
    ref = OpaqueRef(OpaqueRefKind.SECRET_REF, "svc-account-bootstrap")
    assert events.to_payload(_event(0, StepState.RUNNING, events.EventDetail(opaque_refs=(ref,))))[
        "detail"
    ]["opaque_refs"] == [{"kind": "SECRET_REF", "value": "svc-account-bootstrap"}]


@pytest.mark.parametrize("char", FORBIDDEN_DIAGNOSTIC_CHARS, ids=repr)
def test_message_rejects_control_and_separator_characters(char: str) -> None:
    """A message must not be able to forge a line in a log, an audit row or evidence."""
    with pytest.raises(ValueError, match="printable"):
        errors.ConfigError(f"ok{char}forged")
    with pytest.raises(ValueError, match="printable"):
        errors.ConfigError(char)


@pytest.mark.parametrize("char", FORBIDDEN_DIAGNOSTIC_CHARS, ids=repr)
def test_note_rejects_control_and_separator_characters(char: str) -> None:
    with pytest.raises(ValueError, match="printable"):
        events.EventDetail(note=f"ok{char}forged")


def test_error_repr_stays_one_line_and_rejects_control_characters() -> None:
    """Quotes and backslashes survive as text; a separator never reaches the repr."""
    tricky = errors.ConfigError('quoted "value" and a backslash \\; still one line')
    rendered = repr(tricky)
    assert len(rendered.splitlines()) == 1, "repr must not forge a second line"
    assert "quoted" in rendered
    assert "\\" in rendered
    assert len(str(tricky).splitlines()) == 1
    for char in FORBIDDEN_DIAGNOSTIC_CHARS:
        with pytest.raises(ValueError, match="printable"):
            errors.ConfigError(f"ok{char}forged")


def test_from_payload_rejects_a_note_carrying_a_separator_character() -> None:
    """The untrusted boundary must reject it before the record is rebuilt."""
    hostile = {
        "run_id": RUN_ID,
        "seq": 0,
        "adapter": ADAPTER,
        "action": ACTION,
        "state": "RUNNING",
        "detail": {"note": f"line one{LINE_SEPARATOR}line two"},
    }
    with pytest.raises(ValueError, match="event contract"):
        events.from_payload(hostile)


def test_ordinary_cyrillic_and_ascii_diagnostics_are_accepted() -> None:
    """Rejecting control characters must not reject ordinary text in either language."""
    samples = [
        "environment is quarantined",
        "environment quarantined (G1)",
        # Ordinary Russian text, written as escapes so the source stays ASCII. It must
        # survive validation unchanged, which is what stops the guarantee from becoming
        # "ASCII only" by accident.
        "\u041e\u0448\u0438\u0431\u043a\u0430: "
        "\u043d\u0435\u0432\u0435\u0440\u043d\u044b\u0439 "
        "\u0432\u0435\u0440\u0438\u044f \u0438\u0437\u043e\u043b\u044f\u0446\u0438\u0438",
    ]
    for text in samples:
        assert errors.ConfigError(text).to_payload()["message"] == text
        detail = events.to_payload(_event(0, StepState.RUNNING, events.EventDetail(note=text)))[
            "detail"
        ]
        assert detail["note"] == text


def test_empty_note_and_empty_message_are_accepted() -> None:
    """An absent diagnostic is not a malformed one."""
    assert (
        events.to_payload(_event(0, StepState.RUNNING, events.EventDetail()))["detail"]["note"]
        == ""
    )
    assert errors.ConfigError("").to_payload()["message"] == ""


# --------------------------------------------------------------------------- #
# machine error codes
# --------------------------------------------------------------------------- #


def test_every_error_class_carries_a_unique_stable_machine_code() -> None:
    classes = [
        errors.ConfigError,
        errors.OwnershipError,
        errors.LeaseLost,
        errors.QuarantinedEnv,
        errors.PermissionDenied,
    ]
    codes = [cls.code for cls in classes]
    assert all(isinstance(code, errors.ErrorCode) for code in codes)
    assert len(set(codes)) == len(codes)
    for cls in classes:
        instance = cls("message")
        assert instance.code is cls.code


def test_error_codes_match_the_declared_pattern() -> None:
    assert re.fullmatch(r"[A-Z]{3}-[0-9]{4}", str(errors.ErrorCode.CONFIG_INVALID))
    for code in errors.ErrorCode:
        assert re.fullmatch(r"[A-Z]{3}-[0-9]{4}", str(code)), code


def test_error_repr_exposes_only_declared_fields() -> None:
    err = errors.QuarantinedEnv("env quarantined", opaque_refs=[_ref()])
    text = repr(err)
    assert errors.ErrorCode.ENV_QUARANTINED in text
    assert "env-0001" in text
    for undeclared in ("password", "token", "secret_value"):
        assert undeclared not in text


def test_error_payload_contains_declared_fields_only() -> None:
    payload = errors.LeaseLost(
        "lease expired", opaque_refs=[_ref(OpaqueRefKind.RUN_ID, "run-0001")]
    ).to_payload()
    assert set(payload) == {"error_code", "message", "opaque_refs"}
    assert payload["error_code"] == str(errors.ErrorCode.LEASE_LOST)
    assert json.loads(json.dumps(payload)) == payload


# --------------------------------------------------------------------------- #
# event serialization
# --------------------------------------------------------------------------- #


def test_payload_field_set_is_exactly_the_declared_contract() -> None:
    event = _event(3, StepState.RUNNING, events.EventDetail(note="starting", opaque_refs=(_ref(),)))
    payload = events.to_payload(event)
    assert list(payload) == ["run_id", "seq", "adapter", "action", "state", "detail"]
    assert list(payload["detail"]) == ["note", "opaque_refs"]
    assert list(payload["detail"]["opaque_refs"][0]) == ["kind", "value"]


def test_payload_round_trips_losslessly_and_is_json_stable() -> None:
    event = _event(
        3,
        StepState.SUCCEEDED,
        events.EventDetail(
            note="ok", opaque_refs=(_ref(OpaqueRefKind.SECRET_REF, "env-0001/bootstrap"),)
        ),
    )
    first = events.to_payload(event)
    second = events.to_payload(event)
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert events.from_payload(first) == event


def test_undeclared_payload_keys_are_dropped_never_echoed() -> None:
    hostile = {
        "run_id": RUN_ID,
        "seq": 1,
        "adapter": ADAPTER,
        "action": ACTION,
        "state": "FAILED",
        "detail": {"note": "boom", "password": "hunter2"},
        "authorization": "Bearer hunter2",
    }
    event = events.from_payload(hostile)
    dumped = json.dumps(events.to_payload(event), sort_keys=True)
    assert "hunter2" not in dumped
    assert "password" not in dumped
    assert "authorization" not in dumped


def test_declared_payload_key_with_invalid_value_is_rejected() -> None:
    hostile = {
        "run_id": RUN_ID,
        "seq": "one",
        "adapter": ADAPTER,
        "action": ACTION,
        "state": "FAILED",
        "detail": {},
    }
    with pytest.raises(ValueError, match="event contract"):
        events.from_payload(hostile)


def test_non_mapping_payload_is_rejected_as_a_value_error() -> None:
    """The untrusted boundary reports every contract violation as ValueError."""
    for payload in ([_event(0, StepState.RUNNING)], "not-a-mapping", 7, None):
        with pytest.raises(ValueError, match="mapping"):
            events.from_payload(payload)  # type: ignore[arg-type]


def test_from_payload_failure_message_is_fixed_and_bounded() -> None:
    """The untrusted boundary must not copy the rejected value into its message."""
    marker = "MARKER-SHOULD-NOT-APPEAR"
    hostile_state = marker * 8000 + "\u2028forged\u202e"
    payloads = [
        {**BASE_PAYLOAD, "state": hostile_state},
        {
            **BASE_PAYLOAD,
            "state": "RUNNING",
            "detail": {"opaque_refs": [{"kind": hostile_state, "value": "v"}]},
        },
        {**BASE_PAYLOAD, "detail": {"note": f"ok\u2028forged{marker}"}},
    ]
    for payload in payloads:
        with pytest.raises(ValueError, match="payload") as excinfo:
            events.from_payload(payload)
        rendered = str(excinfo.value)
        assert len(rendered) <= 200, f"unbounded failure message: {len(rendered)} chars"
        assert marker not in rendered, "rejected value was echoed into the message"
        assert "\u2028" not in rendered, "line separator survived into the message"
        assert "\u202e" not in rendered, "bidi override survived into the message"
        assert rendered.isprintable()


def test_no_declared_field_name_in_from_payload_echoes_its_own_value() -> None:
    """Every declared field, fed a 200 KB marker value, must fail without the value.

    Covers the fields the previous bounded-message test did not reach: run_id, adapter,
    action, seq and an opaque-reference value. A single field left unguarded would let a
    caller that turns this message into a ConfigError hit the 512-character printable
    limit and raise ValueError instead of the domain error.
    """
    huge = "ECHO-PROBE-" + "Z" * 200000
    hostile = [
        {**BASE_PAYLOAD, "state": huge},
        {**BASE_PAYLOAD, "run_id": huge},
        {**BASE_PAYLOAD, "adapter": huge},
        {**BASE_PAYLOAD, "action": huge},
        {**BASE_PAYLOAD, "seq": huge},
        {**BASE_PAYLOAD, "detail": {"note": huge}},
        {**BASE_PAYLOAD, "detail": {"opaque_refs": [{"kind": huge, "value": "env-1"}]}},
        {**BASE_PAYLOAD, "detail": {"opaque_refs": [{"kind": "ENV_ID", "value": huge}]}},
    ]
    for payload in hostile:
        with pytest.raises(ValueError, match="payload") as excinfo:
            events.from_payload(payload)
        rendered = str(excinfo.value)
        assert "ECHO-PROBE" not in rendered, "the rejected value reached the message"
        assert len(rendered) <= 200, f"unbounded failure message: {len(rendered)} chars"
        assert rendered.isprintable(), "the message carries a non-printable character"


def test_from_payload_keeps_the_original_exception_private_not_in_the_message() -> None:
    with pytest.raises(ValueError, match="payload") as excinfo:
        events.from_payload({**BASE_PAYLOAD, "state": "NOT-A-STATE"})
    rendered = str(excinfo.value)
    assert "NOT-A-STATE" not in rendered
    assert excinfo.value.__cause__ is not None, "the original exception must stay as __cause__"
    assert "not a valid StepState" in str(excinfo.value.__cause__)
    assert "payload" in rendered.lower()


def test_opaque_reference_is_serialized_as_reference_not_payload() -> None:
    event = _event(
        0,
        StepState.RUNNING,
        events.EventDetail(opaque_refs=(_ref(OpaqueRefKind.ENV_ID, "env-0001"),)),
    )
    refs = events.to_payload(event)["detail"]["opaque_refs"]
    assert refs == [{"kind": "ENV_ID", "value": "env-0001"}]


def test_event_payload_helper_returns_a_fresh_declared_mapping() -> None:
    """Guard against 'to_payload' degrading into handing out shared mutable state."""
    event = _event(0, StepState.RUNNING)
    first = events.to_payload(event)
    first["run_id"] = "run-tampered"
    first["detail"]["note"] = "tampered"
    second = events.to_payload(event)
    assert second["run_id"] == RUN_ID
    assert second["detail"]["note"] == ""
    with pytest.raises((AttributeError, TypeError)):
        event.seq = 7  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# replay of a recorded run
# --------------------------------------------------------------------------- #


def test_validate_replay_accepts_a_well_formed_log() -> None:
    events.validate_replay(
        _log([StepState.PENDING, StepState.RUNNING, StepState.RUNNING, StepState.SUCCEEDED])
    )
    events.validate_replay([])


def test_in_flight_step_may_be_observed_more_than_once() -> None:
    """A long step re-reports RUNNING; only a strictly increasing seq tells them apart."""
    log = _log([StepState.RUNNING, StepState.RUNNING, StepState.RUNNING])
    events.validate_replay(log)
    assert [event.seq for event in log] == [0, 1, 2]


def test_validate_replay_rejects_illegal_transition_inside_a_step() -> None:
    with pytest.raises(ValueError, match="illegal transition"):
        events.validate_replay(_log([StepState.PENDING, StepState.SUCCEEDED]))


def test_multi_step_run_replays_with_repeated_adapter_action_pairs() -> None:
    """A two-step run must replay: SUCCEEDED of step 1 is followed by PENDING of step 2."""
    log = _two_step_log()
    assert {(event.adapter, event.action) for event in log} == {(ADAPTER, ACTION)}
    assert [event.state for event in log][2:4] == [StepState.SUCCEEDED, StepState.PENDING]
    events.validate_replay(log)


def test_step_boundary_after_every_terminal_state_starts_a_new_step() -> None:
    """After any finished step the next event opens a new step with PENDING."""
    assert set(_LEGAL_PATH_TO_TERMINAL) == set(TERMINAL_STEP_STATES)
    for states in _LEGAL_PATH_TO_TERMINAL.values():
        first_step = _log(states)
        next_step_start = len(first_step)
        log = [
            *first_step,
            _event(next_step_start, StepState.PENDING),
            _event(next_step_start + 1, StepState.RUNNING),
        ]
        events.validate_replay(log)


def test_step_boundary_rejects_running_and_a_second_successor() -> None:
    for follower in (StepState.RUNNING, StepState.SUCCEEDED, StepState.FAILED, StepState.CANCELLED):
        with pytest.raises(ValueError, match="step boundary"):
            events.validate_replay(
                [_event(0, StepState.RUNNING), _event(1, StepState.SUCCEEDED), _event(2, follower)]
            )


def test_first_event_must_not_be_a_terminal_state() -> None:
    """A step may not appear in a log already finished: there would be no start for it."""
    for terminal in sorted(TERMINAL_STEP_STATES, key=lambda s: s.value):
        with pytest.raises(ValueError, match="first event"):
            events.validate_replay([_event(0, terminal), _event(1, StepState.PENDING)])


def test_log_may_start_at_pending_or_running() -> None:
    """A log may start at PENDING, or at RUNNING when a step was already in flight."""
    events.validate_replay([_event(0, StepState.PENDING)])
    events.validate_replay([_event(0, StepState.RUNNING), _event(1, StepState.SUCCEEDED)])


def test_validate_replay_rejects_sequence_regression() -> None:
    with pytest.raises(ValueError, match="strictly increase"):
        events.validate_replay(
            [
                _event(0, StepState.RUNNING),
                _event(1, StepState.RUNNING),
                _event(1, StepState.SUCCEEDED),
            ]
        )


def test_run_and_sequence_constraints_still_apply_across_a_step_boundary() -> None:
    other_run = events.StepEvent(
        "run-other", 3, ADAPTER, ACTION, StepState.PENDING, events.EventDetail()
    )
    with pytest.raises(ValueError, match="run_id changed"):
        events.validate_replay([*_two_step_log()[:3], other_run])

    repeated_seq = [
        _event(0, StepState.RUNNING),
        _event(1, StepState.SUCCEEDED),
        _event(1, StepState.PENDING),
    ]
    with pytest.raises(ValueError, match="strictly increase"):
        events.validate_replay(repeated_seq)


def test_validate_replay_rejects_mixed_run_ids() -> None:
    other = events.StepEvent(
        "run-other", 2, ADAPTER, ACTION, StepState.SUCCEEDED, events.EventDetail()
    )
    with pytest.raises(ValueError, match="run_id changed"):
        events.validate_replay([_event(0, StepState.RUNNING), _event(1, StepState.RUNNING), other])


def test_validate_replay_rejects_a_non_event_in_the_log() -> None:
    with pytest.raises(TypeError, match="StepEvent"):
        events.validate_replay([_event(0, StepState.RUNNING), {"state": "PENDING"}])  # type: ignore[list-item]


# --------------------------------------------------------------------------- #
# cancellation boundary
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class _Observation:
    """Result of one cancellation run of the test-only driver."""

    cancelled_seen: bool
    running_after_request: int
    cancel_latency_s: float | None
    log: list[events.StepEvent]


def _drive_until_cancelled(
    token: CancellationToken,
    observed: list[tuple[events.StepEvent, float]],
    lock: threading.Lock,
    ready: threading.Event,
    stop_after: float = 10.0,
) -> None:
    """Test-only step driver: emit RUNNING per check interval until cancelled.

    Every emission is appended under ``lock`` with the timestamp taken at that instant, so
    the requester can mark the boundary exactly, with no sampling guess.
    """

    def emit(seq: int, state: StepState) -> None:
        with lock:
            observed.append((_event(seq, state), time.monotonic()))

    emit(0, StepState.RUNNING)
    ready.set()
    deadline = time.monotonic() + stop_after
    while not token.wait(CHECK_INTERVAL_S):
        emit(len(observed), StepState.RUNNING)
        if time.monotonic() > deadline:
            return
    emit(len(observed), StepState.CANCELLED)


def _cancellation_within_declared_bound(latency_s: float | None) -> bool:
    """The one predicate that decides the positive test and the late-wake control.

    Keeping a single predicate is what lets the negative control below show that the
    latency assertion can actually reject a violation.
    """
    return latency_s is not None and latency_s <= CHECK_INTERVAL_S + SCHEDULER_TOLERANCE_S


def _observe_cancellation(token: CancellationToken, stop_after: float = 10.0) -> _Observation:
    """Run the driver, request cancellation, and measure the set() boundary precisely.

    The boundary index and the request timestamp are taken while holding the same lock the
    driver uses to append, and ``set()`` is called inside that critical section. Every
    event at or after the recorded index therefore provably happened after the request,
    whichever side happened to wake first.
    """
    observed: list[tuple[events.StepEvent, float]] = []
    lock = threading.Lock()
    ready = threading.Event()
    worker = threading.Thread(
        target=_drive_until_cancelled,
        args=(token, observed, lock, ready, stop_after),
        daemon=True,
    )
    worker.start()
    assert ready.wait(timeout=2.0), "driver never reached the first step boundary"
    time.sleep(PRE_REQUEST_SLEEP_S)  # let the step get genuinely in flight first

    with lock:
        request_index = len(observed)
        requested_at = time.monotonic()
        token.set()
    worker.join(timeout=CHECK_INTERVAL_S + SCHEDULER_TOLERANCE_S + 5.0)

    after_request = observed[request_index:]
    cancelled = [
        (event, stamp) for event, stamp in after_request if event.state is StepState.CANCELLED
    ]
    latency = cancelled[0][1] - requested_at if cancelled else None
    return _Observation(
        cancelled_seen=bool(cancelled),
        running_after_request=sum(
            1 for event, _ in after_request if event.state is StepState.RUNNING
        ),
        cancel_latency_s=latency,
        log=[event for event, _ in observed],
    )


def test_cancellation_reaches_the_step_boundary_within_one_check_interval() -> None:
    """The demonstrated bound: at most one in-flight observation, then CANCELLED.

    The latency bound asserted here is one check interval plus the declared scheduler
    tolerance, measured from the request to the emission of the CANCELLED event. The
    tolerance covers thread wake-up on a loaded host and is not a product latency claim.
    """
    observation = _observe_cancellation(CancellationToken())

    assert observation.cancelled_seen, "no CANCELLED event was emitted after the request"
    assert observation.running_after_request <= 1, (
        "more than one in-flight step observation was recorded after the request"
    )
    assert _cancellation_within_declared_bound(observation.cancel_latency_s), (
        f"cancellation took {observation.cancel_latency_s!r}s from the request, bound is "
        f"{CHECK_INTERVAL_S + SCHEDULER_TOLERANCE_S}s"
    )
    assert observation.log[-1].state is StepState.CANCELLED
    assert observation.log[-2].state in {StepState.RUNNING, StepState.CANCELLED}
    events.validate_replay(observation.log)


class _TokenThatIgnoresSet:
    """Negative control 1: a token whose waiter is never woken by set()."""

    def set(self) -> None:
        return None

    def is_set(self) -> bool:
        return False

    def wait(self, timeout: float | None = None) -> bool:
        time.sleep(0 if timeout is None else min(timeout, 0.01))
        return False


class _TokenThatWakesLate:
    """Negative control 2: a token whose waiter observes set() only after the tolerance."""

    def __init__(self, delay_s: float) -> None:
        self._delay_s = delay_s

    def set(self) -> None:
        return None

    def is_set(self) -> bool:
        return True

    def wait(self, timeout: float | None = None) -> bool:
        time.sleep(self._delay_s)
        return True


def test_cancellation_measurement_rejects_a_token_that_never_wakes() -> None:
    """Controls the cancelled_seen and in-flight assertions can both fail.

    Without this control, assertions that only ever see a working token could pass for the
    wrong reasons: the control emits a RUNNING observation about every 10 ms, so more than
    one of them lands after the request.
    """
    observation = _observe_cancellation(_TokenThatIgnoresSet(), stop_after=0.2)  # type: ignore[arg-type]

    assert not observation.cancelled_seen
    assert observation.cancel_latency_s is None
    assert observation.running_after_request > 1, (
        "the control must actually violate the in-flight bound, otherwise the assertion "
        "is never exercised by a failing case"
    )
    assert not _cancellation_within_declared_bound(observation.cancel_latency_s)


def test_cancellation_measurement_rejects_a_token_that_wakes_too_late() -> None:
    """Controls the latency bound: the same predicate rejects a late wake-up."""
    observation = _observe_cancellation(
        # The bound is measured from the request, and the waiter started
        # PRE_REQUEST_SLEEP_S earlier, so the delay has to exceed both.
        _TokenThatWakesLate(  # type: ignore[arg-type]
            CHECK_INTERVAL_S + SCHEDULER_TOLERANCE_S + PRE_REQUEST_SLEEP_S + 0.1
        ),
        stop_after=CHECK_INTERVAL_S + SCHEDULER_TOLERANCE_S + 5.0,
    )

    assert observation.cancelled_seen, "the late token must still deliver a CANCELLED event"
    assert not _cancellation_within_declared_bound(observation.cancel_latency_s), (
        "a wake-up after the declared bound must be rejected"
    )


def test_cancellation_token_is_idempotent_and_observable() -> None:
    token = CancellationToken()
    assert not token.is_set()
    assert token.wait(CHECK_INTERVAL_S) is False
    token.set()
    token.set()
    assert token.is_set()
    assert token.wait(0.0) is True


def test_cancellation_token_rejects_negative_timeout() -> None:
    with pytest.raises(ValueError, match="negative"):
        CancellationToken().wait(-1.0)


def test_cancellation_log_replay_is_accepted_after_restart() -> None:
    """The log the running driver really produced must replay, not a hand-written one."""
    observation = _observe_cancellation(CancellationToken())

    assert observation.cancelled_seen
    events.validate_replay(observation.log)
    assert observation.log[-1].state in TERMINAL_STEP_STATES
    assert events.from_payload(events.to_payload(observation.log[-1])).state is StepState.CANCELLED


# --------------------------------------------------------------------------- #
# clock port
# --------------------------------------------------------------------------- #


def test_system_clock_returns_a_timezone_aware_datetime() -> None:
    """The plan declares now() -> aware datetime; a naive reading would break ordering."""
    moment = SystemClock().now()
    assert isinstance(moment, datetime)
    assert moment.tzinfo is not None
    assert moment.utcoffset() is not None


def test_clock_is_an_injectable_port_a_fixed_double_satisfies() -> None:
    """Any object exposing now() can be injected; the kernel depends on the port only."""

    class FixedClock:
        def __init__(self, moment: datetime) -> None:
            self._moment = moment

        def now(self) -> datetime:
            return self._moment

    frozen = datetime(2026, 10, 12, 4, 30, tzinfo=UTC)
    injected: Clock = FixedClock(frozen)
    assert injected.now() == frozen
    assert injected.now() == frozen, "an injected clock must be deterministic"
    assert isinstance(SystemClock(), Clock)


def test_system_clock_reads_the_wall_clock_without_a_monotonicity_guarantee() -> None:
    """Two live wall-clock readings, checked only against the declared contract.

    ``SystemClock`` reads the operating system wall clock and the contract says
    explicitly that it is NOT monotonic, so ``second >= first`` is not a property this
    port promises: an NTP correction or a manual adjustment between the two calls can
    legitimately put the second reading earlier. Asserting it would make the test fail
    precisely when the implementation obeys the contract, so what is asserted here is
    the guaranteed part only - both readings are aware UTC datetimes of the declared
    type. Elapsed time and ordering are not this port's job; see clock.py.
    """
    first = SystemClock().now()
    second = SystemClock().now()
    for reading in (first, second):
        assert isinstance(reading, datetime)
        assert reading.tzinfo is not None
        assert reading.utcoffset() is not None
    assert second.tzinfo is not None
    assert second.utcoffset() == timedelta(0)
    assert first.utcoffset() == timedelta(0)


# --------------------------------------------------------------------------- #
# identifier creation
# --------------------------------------------------------------------------- #


def test_new_env_id_returns_a_fresh_uuid4() -> None:
    value = new_env_id()
    assert isinstance(value, UUID)
    assert value.version == 4, "the plan declares a fresh uuid4, never a derived uuid"
    assert value.variant == RFC_4122


def test_new_env_id_never_returns_a_previous_identifier() -> None:
    identifiers = [new_env_id() for _ in range(256)]
    assert len(set(identifiers)) == len(identifiers)


def test_env_id_survives_text_form_and_parsing() -> None:
    value = new_env_id()
    assert UUID(str(value)) == value
