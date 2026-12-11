"""Domain error hierarchy with stable machine codes.

Single responsibility: the exception contract shared by every layer of the service.
Each error type carries a machine code that is written to API payloads, audit rows
and evidence files; codes are stable identifiers and are never reused for a
different meaning.

Diagnostic data travels in a *declared* slot only: ``OpaqueRef`` values, which are
validated identifiers. There is no free-form payload and no redaction step, so an
object's ``repr``, quoting and control characters cannot reach ``repr()`` or a
serialized error.

Scope of the field validation, stated precisely: a message must be a ``str`` whose
characters all satisfy ``str.isprintable()``, within a length cap. Letters, digits and
punctuation in any script are accepted, Cyrillic included, and so is the empty string.
Rejected is exactly what ``str.isprintable()`` rejects: the C0 and C1 control ranges, the
Unicode line and paragraph separators (U+2028, U+2029), every non-ASCII space separator
(U+00A0, U+202F, U+3000) and every format character (U+00AD soft hyphen, the U+200C/U+200D
joiners, bidirectional overrides). Several of those are line breaks or reorderings for
``str.splitlines()`` and for log and table viewers, so an accepted value could otherwise
forge a line in an audit row or an evidence file.

Consequence for callers: building an error from a message that contains one of those
characters raises :class:`ValueError` instead of the intended domain error, including
text that would look ordinary to a user (a Russian text using a no-break space, for
example). Callers that interpolate upstream text must normalise it first; this module does
not guess what a character meant.

That is a *structural* check, not a secrecy guarantee. A printable string that happens to
be sensitive is accepted and serialized like any other; ``OpaqueRefKind.SECRET_REF``
declares that the value is a keyring reference, but this module cannot verify that a
caller honoured that. This module contains no secret classifier and no redaction policy,
and none is invented here. Callers remain responsible for supplying safe diagnostics and
real references.

Pure by contract: no I/O, no environment access, no application imports.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar, Final

from authsvc.core.enums import OpaqueRefKind

__all__ = [
    "AuthSvcError",
    "ConfigError",
    "ErrorCode",
    "LeaseLost",
    "OpaqueRef",
    "OwnershipError",
    "PermissionDenied",
    "QuarantinedEnv",
]

_MESSAGE_MAX_LENGTH: Final = 512
_OPAQUE_REF_PATTERN: Final = re.compile(r"[A-Za-z0-9._:@/-]{1,128}")


class ErrorCode(StrEnum):
    """Stable machine codes. Format ``<DOMAIN>-<NNNN>``; values are permanent."""

    UNCLASSIFIED = "GEN-1000"
    CONFIG_INVALID = "CFG-1001"
    OWNERSHIP_MISMATCH = "OWN-1001"
    LEASE_LOST = "LSE-1001"
    ENV_QUARANTINED = "QRN-1001"
    PERMISSION_DENIED = "AUT-4001"


@dataclass(frozen=True, slots=True)
class OpaqueRef:
    """Reference to an object outside the payload, identified by kind and value.

    The value is restricted to an identifier charset so that it cannot carry
    whitespace, quoting or control characters, which keeps ``repr()`` safe.
    """

    kind: OpaqueRefKind
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, OpaqueRefKind):
            raise TypeError(f"kind must be an OpaqueRefKind member, got {type(self.kind).__name__}")
        if not isinstance(self.value, str):
            raise TypeError(f"value must be a str, got {type(self.value).__name__}")
        if _OPAQUE_REF_PATTERN.fullmatch(self.value) is None:
            raise ValueError(
                "value must be 1-128 characters of [A-Za-z0-9._:@/-] to stay an identifier"
            )

    def to_payload(self) -> dict[str, str]:
        return {"kind": str(self.kind), "value": self.value}


def _validate_opaque_refs(refs: Iterable[OpaqueRef]) -> tuple[OpaqueRef, ...]:
    collected = tuple(refs)
    for ref in collected:
        if not isinstance(ref, OpaqueRef):
            raise TypeError(f"opaque_refs must contain OpaqueRef values, got {type(ref).__name__}")
    return collected


class AuthSvcError(Exception):
    """Base class of every domain error raised by the service."""

    code: ClassVar[ErrorCode] = ErrorCode.UNCLASSIFIED

    def __init__(self, message: str, *, opaque_refs: Iterable[OpaqueRef] = ()) -> None:
        if not isinstance(message, str):
            raise TypeError(f"message must be a str, got {type(message).__name__}")
        if len(message) > _MESSAGE_MAX_LENGTH:
            raise ValueError(f"message must not exceed {_MESSAGE_MAX_LENGTH} characters")
        if not message.isprintable():
            raise ValueError(
                "message must be printable text: control characters, line and paragraph "
                "separators and formatting controls are rejected"
            )
        super().__init__(message)
        self.message: str = message
        self.opaque_refs: tuple[OpaqueRef, ...] = _validate_opaque_refs(opaque_refs)

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(code={self.code!r}, message={self.message!r}, "
            f"opaque_refs={self.opaque_refs!r})"
        )

    def to_payload(self) -> dict[str, object]:
        """Declared serialization: code, message and opaque references only."""
        return {
            "error_code": str(self.code),
            "message": self.message,
            "opaque_refs": [ref.to_payload() for ref in self.opaque_refs],
        }


class ConfigError(AuthSvcError):
    """Supplied configuration is missing, malformed or contradicts a fixed rule."""

    code: ClassVar[ErrorCode] = ErrorCode.CONFIG_INVALID


class OwnershipError(AuthSvcError):
    """The caller does not own the environment or resource it tried to act on."""

    code: ClassVar[ErrorCode] = ErrorCode.OWNERSHIP_MISMATCH


class LeaseLost(AuthSvcError):
    """The execution lease expired or was taken over by another owner."""

    code: ClassVar[ErrorCode] = ErrorCode.LEASE_LOST


class QuarantinedEnv(AuthSvcError):
    """The environment is quarantined and must not be acted on.

    Quarantine is released only by the dedicated administrator action, never as a
    side effect of reconciliation or of an error path.
    """

    code: ClassVar[ErrorCode] = ErrorCode.ENV_QUARANTINED


class PermissionDenied(AuthSvcError):
    """The role-action matrix denies this operation for the caller's role."""

    code: ClassVar[ErrorCode] = ErrorCode.PERMISSION_DENIED
