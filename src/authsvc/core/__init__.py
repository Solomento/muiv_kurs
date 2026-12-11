"""Pure kernel of the service (the core package).

Everything exported here is a cross-module contract: machine identifiers, machine
error codes, the step-event record and the cancellation boundary. Other
packages live next to this one; they must not extend this package with business
logic, storage access or process control.

Purity contract: standard library only, no console output, no ``sys.exit``,
no GUI, no network, no environment reads and no imports from application packages.
``tests/unit/test_core_hygiene.py`` (marker ``hygiene``) enforces it by scanning this
package's source; that gate covers this package only, not the rest of the application.
"""

from authsvc.core.cancellation import CancellationToken
from authsvc.core.clock import Clock, SystemClock
from authsvc.core.enums import (
    TERMINAL_STEP_STATES,
    OpaqueRefKind,
    StepState,
    allowed_transitions,
    can_transition,
)
from authsvc.core.errors import (
    AuthSvcError,
    ConfigError,
    ErrorCode,
    LeaseLost,
    OpaqueRef,
    OwnershipError,
    PermissionDenied,
    QuarantinedEnv,
)
from authsvc.core.events import (
    DETAIL_PAYLOAD_FIELDS,
    EVENT_PAYLOAD_FIELDS,
    EventDetail,
    StepEvent,
    from_payload,
    to_payload,
    validate_replay,
)
from authsvc.core.ids import new_env_id

__all__ = [
    "DETAIL_PAYLOAD_FIELDS",
    "EVENT_PAYLOAD_FIELDS",
    "TERMINAL_STEP_STATES",
    "AuthSvcError",
    "CancellationToken",
    "Clock",
    "ConfigError",
    "ErrorCode",
    "EventDetail",
    "LeaseLost",
    "OpaqueRef",
    "OpaqueRefKind",
    "OwnershipError",
    "PermissionDenied",
    "QuarantinedEnv",
    "StepEvent",
    "StepState",
    "SystemClock",
    "allowed_transitions",
    "can_transition",
    "from_payload",
    "new_env_id",
    "to_payload",
    "validate_replay",
]
