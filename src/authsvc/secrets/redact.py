"""Reject structured credential payloads and redact known values before persistence."""

from __future__ import annotations

import json
import logging
import re
import threading
from collections.abc import Mapping

from authsvc.core.errors import ConfigError
from authsvc.secrets.port import SecretValue

_FORBIDDEN_KEYS = frozenset(
    {
        "password",
        "secret_value",
        "passphrase",
        "raw_secret",
        "value",
        "access_token",
        "refresh_token",
        "id_token",
        "authorization",
        "client_secret",
        "password_scrypt",
        "token_hash",
        "private_key",
        "credential",
    }
)
_AUTH = re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?|bearer\s+)([^\s,;]+)")
_ASSIGNMENT = re.compile(
    r"(?i)((?:password|client_secret|access_token|refresh_token)\s*[:=]\s*)"
    r"([^\s,;]+)"
)


def require_nonsecret_payload(value, *, known_values=()) -> None:
    """Validate JSON structure, credential field exclusions and supplied leak markers.

    Arbitrary unlabelled text cannot be classified as a credential from structure.
    Callers therefore use closed schemas and trusted adapter readback in addition to
    this guard, and register actual known values with Redactor before external calls.
    """
    if isinstance(value, SecretValue):
        raise ConfigError("Secret values cannot enter a persistent payload.")
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str) or key.lower() in _FORBIDDEN_KEYS:
                raise ConfigError("Persistent payload contains a forbidden credential field.")
            require_nonsecret_payload(child, known_values=known_values)
    elif isinstance(value, (list, tuple)):
        for child in value:
            require_nonsecret_payload(child, known_values=known_values)
    elif isinstance(value, str):
        if any(marker and marker in value for marker in known_values):
            raise ConfigError("Persistent payload contains a known secret value.")
    elif value is not None and type(value) not in (int, float, bool):
        raise ConfigError("Persistent payload contains a non-JSON value.")


class Redactor:
    def __init__(self, values=()) -> None:
        self._values = set()
        self._lock = threading.Lock()
        for value in values:
            self.register(value)

    def register(self, value: SecretValue | str) -> None:
        raw = value.reveal() if isinstance(value, SecretValue) else value
        if not isinstance(raw, str):
            raise TypeError("Redaction value must be text or SecretValue.")
        if raw:
            with self._lock:
                self._values.add(raw)

    def text(self, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError("Redaction input must be text.")
        with self._lock:
            markers = sorted(self._values, key=len, reverse=True)
        for marker in markers:
            value = value.replace(marker, "<redacted>")
        value = _AUTH.sub(lambda m: m.group(1) + "<redacted>", value)
        return _ASSIGNMENT.sub(lambda m: m.group(1) + "<redacted>", value)

    def payload(self, value):
        if isinstance(value, SecretValue):
            return "<redacted>"
        if isinstance(value, Mapping):
            return {
                key: "<redacted>" if str(key).lower() in _FORBIDDEN_KEYS else self.payload(item)
                for key, item in value.items()
            }
        if isinstance(value, (tuple, list)):
            return [self.payload(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        return value

    def leak_scan(self, value) -> None:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        with self._lock:
            markers = tuple(self._values)
        if any(marker in encoded for marker in markers):
            raise ConfigError("Known secret value detected in output.")


class RedactingFilter(logging.Filter):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redactor.text(record.getMessage())
        record.args = ()
        # Traceback exception strings are uncontrolled external data. Keep a fixed
        # diagnostic rather than let formatException reinsert credential material.
        if record.exc_info:
            record.exc_info = None
            record.exc_text = "[exception details suppressed]"
        if record.stack_info:
            record.stack_info = self.redactor.text(record.stack_info)
        return True
