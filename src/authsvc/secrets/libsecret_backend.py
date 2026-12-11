"""Explicit Linux Secret Service implementation using ``keyring``.

The production default constructs only ``keyring.backends.SecretService.Keyring``.
A low-level store can be injected for unit tests; it implements only the
``set_password``, ``get_password`` and ``delete_password`` operations.

The Secret Service API used here does not provide compare-and-swap. Therefore
put's existence check and write are not atomic, and no universal concurrent
non-overwrite or foreign-entry preservation guarantee is made.
"""

from __future__ import annotations

import uuid
from typing import Final, Protocol

from authsvc.core.errors import AuthSvcError
from authsvc.secrets.port import (
    SECRET_NAMESPACE,
    BackendHealth,
    SecretRef,
    SecretValue,
    SlotState,
    validate_ref,
    validate_version,
)

__all__ = ["PROBE_REF_PREFIX", "KeyringStore", "LibsecretBackend"]

PROBE_REF_PREFIX: Final = "authsvc/probe"
PROBE_VERSION: Final = 1
_BACKEND_LABEL: Final = "keyring.backends.SecretService.Keyring"


class KeyringStore(Protocol):
    """Low-level subset of the standard keyring object."""

    def set_password(self, service: str, name: str, password: str) -> None:
        """Set one password."""
        ...

    def get_password(self, service: str, name: str) -> str | None:
        """Read one password."""
        ...

    def delete_password(self, service: str, name: str) -> None:
        """Delete one password if present."""
        ...


def _invalid(message: str) -> AuthSvcError:
    """Create a static, payload-free domain error."""

    return AuthSvcError(message)


def _backend_failure(message: str) -> AuthSvcError:
    """Translate an ordinary backend failure without retaining its context."""

    return AuthSvcError(message)


class LibsecretBackend:
    """SecretBackend implementation over the standard Secret Service class."""

    __slots__ = ("_keyring",)

    def __init__(self, keyring_store: KeyringStore | None = None) -> None:
        if keyring_store is None:
            construction_failed = False
            try:
                from keyring.backends import SecretService

                keyring_store = SecretService.Keyring()
            except Exception:
                construction_failed = True
            if construction_failed:
                raise _backend_failure("standard Secret Service backend construction failed")
        object.__setattr__(self, "_keyring", keyring_store)

    @staticmethod
    def _validate_inputs(ref: SecretRef, version: int) -> None:
        if not isinstance(ref, SecretRef):
            raise _invalid("ref must be a validated SecretRef")

        invalid_ref = False
        try:
            validate_ref(ref.value)
        except (TypeError, ValueError):
            invalid_ref = True
        if invalid_ref:
            raise _invalid("ref must be a validated SecretRef")

        invalid_version = False
        try:
            validate_version(version)
        except (TypeError, ValueError):
            invalid_version = True
        if invalid_version:
            raise _invalid(
                "version must be an exact positive int; bool and int subclasses are rejected"
            )

    @staticmethod
    def _entry_name(ref: SecretRef, version: int) -> str:
        conversion_failed = False
        name = ""
        try:
            name = f"{ref.value}@{version}"
        except (TypeError, ValueError):
            conversion_failed = True
        if conversion_failed:
            raise _backend_failure("secret store identity could not be represented")
        return name

    def _read_raw(self, ref: SecretRef, version: int) -> str | None:
        read_failed = False
        result: str | None = None
        try:
            result = self._keyring.get_password(SECRET_NAMESPACE, self._entry_name(ref, version))
        except Exception:
            read_failed = True
        if read_failed:
            raise _backend_failure("secret store read failed")
        return result

    def put(self, ref: SecretRef, version: int, value: SecretValue) -> SlotState:
        """Store a value, refusing an already observed identity.

        The check-then-write sequence is not CAS. A concurrent writer using the
        same identity can race the check and may overwrite or be overwritten.
        """

        self._validate_inputs(ref, version)
        if not isinstance(value, SecretValue):
            raise _invalid("put requires a SecretValue wrapper")
        if self._read_raw(ref, version) is not None:
            raise _backend_failure("ref/version already exists; overwrite refused")

        write_failed = False
        try:
            self._keyring.set_password(
                SECRET_NAMESPACE,
                self._entry_name(ref, version),
                value.reveal(),
            )
        except Exception:
            write_failed = True
        if write_failed:
            raise _backend_failure("secret store write failed")
        return SlotState(ref=ref, version=version, stored=True)

    def get(self, ref: SecretRef, version: int) -> SecretValue | None:
        """Return a value only through the service-internal API."""

        self._validate_inputs(ref, version)
        raw = self._read_raw(ref, version)
        return None if raw is None else SecretValue(raw)

    def delete_staged(self, ref: SecretRef, version: int) -> None:
        """Always fail closed until SQL staged state and versioning exist."""

        self._validate_inputs(ref, version)
        raise _backend_failure(
            "delete_staged is fail-closed: SQL staged/active state is not implemented"
        )

    @staticmethod
    def _unhealthy(detail: str) -> BackendHealth:
        return BackendHealth(
            available=False,
            backend_class=_BACKEND_LABEL,
            detail=detail,
        )

    def _owns_current_entry(self, ref: SecretRef, nonce: str) -> bool:
        """Return ownership only when the current value equals our nonce."""

        current = self._keyring.get_password(
            SECRET_NAMESPACE,
            self._entry_name(ref, PROBE_VERSION),
        )
        return current == nonce

    def _cleanup_owned(self, ref: SecretRef, nonce: str) -> tuple[bool, bool]:
        """Delete only an entry still carrying our nonce, then verify absence."""

        cleanup_failed = False
        deleted = False
        verified_absent = False
        try:
            if self._owns_current_entry(ref, nonce):
                self._keyring.delete_password(
                    SECRET_NAMESPACE,
                    self._entry_name(ref, PROBE_VERSION),
                )
                deleted = True
                remaining = self._keyring.get_password(
                    SECRET_NAMESPACE,
                    self._entry_name(ref, PROBE_VERSION),
                )
                verified_absent = remaining is None
        except Exception:
            cleanup_failed = True
        if cleanup_failed:
            return False, False
        return deleted, verified_absent

    def probe(self) -> BackendHealth:
        """Perform a unique write/read/guarded-delete probe.

        A successful result requires successful write and readback, exact value
        match, completed owned deletion, and verified absence. Cleanup cannot
        guarantee universal absence under arbitrary concurrent writers.
        """

        probe_ref = SecretRef(f"{PROBE_REF_PREFIX}/{uuid.uuid4().hex}")
        nonce = uuid.uuid4().hex
        entry_name = self._entry_name(probe_ref, PROBE_VERSION)

        initial_read_failed = False
        existing: str | None = None
        try:
            existing = self._keyring.get_password(SECRET_NAMESPACE, entry_name)
        except Exception:
            initial_read_failed = True
        if initial_read_failed:
            return self._unhealthy("probe initial read failed")
        if existing is not None:
            return self._unhealthy("probe entry identity collision")

        write_failed = False
        try:
            self._keyring.set_password(SECRET_NAMESPACE, entry_name, nonce)
        except Exception:
            write_failed = True
        except BaseException:
            cleanup_failed = False
            try:
                self._cleanup_owned(probe_ref, nonce)
            except BaseException:
                cleanup_failed = True
            if cleanup_failed:
                raise
            raise

        if write_failed:
            self._cleanup_owned(probe_ref, nonce)
            return self._unhealthy("probe write failed; cleanup may be unverified")

        readback_failed = False
        read_back: str | None = None
        try:
            read_back = self._keyring.get_password(SECRET_NAMESPACE, entry_name)
        except Exception:
            readback_failed = True
        except BaseException:
            cleanup_failed = False
            try:
                self._cleanup_owned(probe_ref, nonce)
            except BaseException:
                cleanup_failed = True
            if cleanup_failed:
                raise
            raise

        if readback_failed:
            self._cleanup_owned(probe_ref, nonce)
            return self._unhealthy("probe read-back failed; cleanup may be unverified")
        if read_back != nonce:
            return self._unhealthy("probe round-trip mismatch; cleanup not verified")

        deleted, verified_absent = self._cleanup_owned(probe_ref, nonce)
        if not deleted or not verified_absent:
            return self._unhealthy("probe cleanup failed; residue may remain")
        return BackendHealth(
            available=True,
            backend_class=_BACKEND_LABEL,
            detail="probe completed",
        )
