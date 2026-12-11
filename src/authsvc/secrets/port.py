"""Port and data objects for the secrets-store foundation.

Secret versions are exact positive integers to match the normative
``secret_refs.version`` column of the storage layer. References are bounded identifiers in the
fixed ``authsvc`` namespace.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

__all__ = [
    "SECRET_NAMESPACE",
    "BackendHealth",
    "SecretBackend",
    "SecretRef",
    "SecretValue",
    "SlotState",
    "validate_ref",
    "validate_version",
]

SECRET_NAMESPACE: Final = "authsvc"
_REF_SEGMENT_PATTERN: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
_FORBIDDEN_SEGMENTS: Final = frozenset({".", ".."})


def validate_ref(value: str) -> str:
    """Return a canonical service reference or raise a structural error."""

    if not isinstance(value, str):
        raise TypeError("ref must be a str")
    if len(value) > 128:
        raise ValueError("ref must not exceed 128 characters")
    prefix = SECRET_NAMESPACE + "/"
    if not value.startswith(prefix):
        raise ValueError("ref must start with the fixed service namespace")
    body = value[len(prefix) :]
    segments = body.split("/")
    if not segments or any(
        segment in _FORBIDDEN_SEGMENTS or _REF_SEGMENT_PATTERN.fullmatch(segment) is None
        for segment in segments
    ):
        raise ValueError("ref contains an invalid segment")
    return value


def validate_version(version: object) -> int:
    """Validate an exact positive integer version without an artificial bound."""

    if type(version) is not int:
        raise TypeError("version must be an exact int; bool and int subclasses are rejected")
    if version < 1:
        raise ValueError("version must be >= 1")
    return version


@dataclass(frozen=True, slots=True, init=False)
class SecretRef:
    """Immutable, validated Secret Service reference."""

    value: str

    def __init__(self, value: str) -> None:
        object.__setattr__(self, "value", validate_ref(value))

    def __repr__(self) -> str:
        return f"SecretRef({self.value!r})"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class SecretValue:
    """Secret wrapper whose ordinary representations are redacted."""

    _secret: str

    def __init__(self, secret: str) -> None:
        if not isinstance(secret, str):
            raise TypeError("secret value must be a str")
        object.__setattr__(self, "_secret", secret)

    def reveal(self) -> str:
        """Return the value to an authorized service-internal caller."""

        return self._secret

    def __repr__(self) -> str:
        return "SecretValue(<redacted>)"

    def __str__(self) -> str:
        return "<redacted>"


@dataclass(frozen=True, slots=True)
class SlotState:
    """Record only the identity successfully written by the backend.

    No staged or active SQL state is represented or inferred.
    """

    ref: SecretRef
    version: int
    stored: bool = True


@dataclass(frozen=True, slots=True)
class BackendHealth:
    """Safe health result containing no secret values or backend exception text."""

    available: bool
    backend_class: str
    detail: str


@runtime_checkable
class SecretBackend(Protocol):
    """Bounded secret backend interface."""

    def put(self, ref: SecretRef, version: int, value: SecretValue) -> SlotState:
        """Store a value under the validated reference and version."""
        ...

    def get(self, ref: SecretRef, version: int) -> SecretValue | None:
        """Read a value for an authorized service-internal caller."""
        ...

    def delete_staged(self, ref: SecretRef, version: int) -> None:
        """Refuse deletion until SQL staging state and versioning exist."""
        ...

    def probe(self) -> BackendHealth:
        """Exercise a write/read/guarded-delete sequence."""
        ...
