"""One canonical JSON serialization for approved snapshots and executor checks."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping

from authsvc.core.errors import ConfigError


def _json_value(value):
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ConfigError("Canonical JSON requires string object keys.")
        return {key: _json_value(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(child) for child in value]
    if value is None or type(value) in (str, int, bool, float):
        return value
    raise ConfigError("Canonical JSON contains a non-JSON value.")


def canonical_json(value) -> str:
    try:
        return json.dumps(
            _json_value(value),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except ValueError, TypeError, UnicodeError, RecursionError:
        raise ConfigError("Canonical JSON contains an invalid value.") from None


def snapshot_sha256(value) -> str:
    try:
        return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
    except UnicodeError:
        raise ConfigError("Canonical JSON contains invalid Unicode.") from None


state_fingerprint = snapshot_sha256
