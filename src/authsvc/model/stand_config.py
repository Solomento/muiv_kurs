"""Restricted JSON import for stand configuration documents.

Single responsibility: the single explicit parsing entry point
``parse_stand_config_json`` and its fixed structural limits. Every document
that enters validation passes through here first, so the limits are enforced
before any field is interpreted:

* **size** - at most 256 KiB measured in bytes (UTF-8 encoded bytes for str
  input), checked before parsing;
* **encoding** - UTF-8 strict; an invalid byte is rejected;
* **unpaired surrogates** - rejected wherever they can appear, which is in two
  places. A ``str`` input holding a raw lone surrogate is caught by the transport
  encode; an escaped ``"\\ud800"`` is pure ASCII, so it passes that gate and only
  becomes a lone-surrogate ``str`` when ``json.loads`` decodes it, and it is rejected
  there instead - in object keys as well as values, at any nesting depth. A
  well-formed surrogate pair is not a lone surrogate: it is combined by the decoder
  into the single astral character it denotes and is accepted;
* **shape** - the root must be a JSON object; arrays, scalars, ``null`` and
  arbitrary Compose/YAML text are rejected (YAML that is not JSON fails as
  malformed; YAML that happens to be JSON is then rejected field-by-field by
  validation's closed schema);
* **depth** - at most 8 nested container levels (root counts as 1); a nesting
  bomb surfaces as a depth violation, never as an interpreter crash;
* **keys** - duplicate object keys are rejected instead of last-wins;
* **numbers** - NaN, Infinity and numeric literals that overflow to an
  infinite float are rejected as non-finite.

Diagnostics carry positions and measured levels, never document content:
message text is fixed and no source substring is echoed. Machine-code
strategy: parse-stage rejections raise the core
:class:`ConfigError` (machine code CFG-1001) with one fixed message per rule;
no separate parser machine codes are declared or emitted - the CFG-2xxx
``ValidationCode`` members belong to the validation layer only.

Pure by contract for module import: stdlib only (``json``, ``math``),
no I/O, no environment reads. Unknown *fields* are not this module's concern:
``authsvc.model.validation`` reports them; nothing is dropped silently.
"""

from __future__ import annotations

import json
import math
from typing import Final

from authsvc.core.errors import ConfigError

__all__ = [
    "MAX_CONFIG_BYTES",
    "MAX_CONFIG_DEPTH",
    "parse_stand_config_json",
]

MAX_CONFIG_BYTES: Final = 256 * 1024
MAX_CONFIG_DEPTH: Final = 8


class _DuplicateKeyError(ValueError):
    """Internal marker: the document contains a duplicate object key."""


class _NonFiniteNumberError(ValueError):
    """Internal marker: NaN/Infinity constant or an overflowing number."""


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen.add(key)
    return dict(pairs)


def _reject_constant(name: str) -> object:
    # ``name`` is one of NaN / Infinity / -Infinity; never echo it.
    raise _NonFiniteNumberError(name)


def _has_lone_surrogate(text: str) -> bool:
    """True when ``text`` carries a surrogate code point that has no scalar value.

    ``json.loads`` leaves a ``\\uD800``-style escape that is not part of a valid
    surrogate pair as a lone surrogate character in the resulting ``str``, while a
    well-formed pair is combined into the single astral character it denotes. A lone
    surrogate is not a Unicode scalar value, so it cannot be encoded as UTF-8; that is
    exactly the condition this returns True for. ASCII text cannot contain a surrogate,
    so the cheap ``isascii`` test short-circuits the common case.
    """
    if text.isascii():
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _scan_depth_and_numbers(value: object, depth: int) -> None:
    """Enforce the container-depth limit and reject non-finite floats and lone surrogates.

    Only containers occupy a nesting level; scalars do not. The root object is
    depth 1, so a document whose innermost object is the 8th level passes and
    a 9th level is rejected with the measured level (a number, never payload
    keys or values) in the fixed message.

    Every decoded string is checked, in object *keys* as well as in values and inside
    nested containers, because a JSON escape produces its lone surrogate after the
    transport UTF-8 gate has already run and is otherwise invisible to it.
    """
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise ConfigError("non-finite numbers (NaN/Infinity) are not accepted")
    if isinstance(value, str):
        if _has_lone_surrogate(value):
            raise ConfigError("document contains an unpaired Unicode surrogate")
        return
    if isinstance(value, dict):
        if depth > MAX_CONFIG_DEPTH:
            raise ConfigError(
                f"document nesting exceeds the maximum depth of {MAX_CONFIG_DEPTH} "
                f"(found at least {depth} levels)"
            )
        for key, child in value.items():
            if isinstance(key, str) and _has_lone_surrogate(key):
                raise ConfigError("document contains an unpaired Unicode surrogate")
            _scan_depth_and_numbers(child, depth + 1)
    elif isinstance(value, list):
        if depth > MAX_CONFIG_DEPTH:
            raise ConfigError(
                f"document nesting exceeds the maximum depth of {MAX_CONFIG_DEPTH} "
                f"(found at least {depth} levels)"
            )
        for child in value:
            _scan_depth_and_numbers(child, depth + 1)


def parse_stand_config_json(data: bytes | bytearray | str) -> dict[str, object]:
    """Parse one stand configuration document under the fixed limits above.

    Returns the parsed root object unchanged (interpretation is validation's
    job). Raises :class:`ConfigError` for every limit violation and
    :class:`TypeError` for non-string/bytes input.
    """
    if isinstance(data, str):
        try:
            raw = data.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ConfigError("document is not encodable as strict UTF-8") from exc
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise TypeError(f"document must be bytes, bytearray or str, got {type(data).__name__}")
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(f"document exceeds the 256 KiB import limit ({MAX_CONFIG_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("document is not valid UTF-8") from exc
    try:
        parsed = json.loads(text, object_pairs_hook=_object_pairs, parse_constant=_reject_constant)
    except _DuplicateKeyError as exc:
        raise ConfigError("duplicate object key in document") from exc
    except _NonFiniteNumberError as exc:
        raise ConfigError("non-finite numbers (NaN/Infinity) are not accepted") from exc
    except RecursionError as exc:
        raise ConfigError(
            f"document nesting exceeds the maximum depth of {MAX_CONFIG_DEPTH}"
        ) from exc
    except ValueError as exc:
        position = ""
        if isinstance(exc, json.JSONDecodeError):
            position = f" (line {exc.lineno}, column {exc.colno})"
        raise ConfigError(f"document is not well-formed JSON{position}") from exc
    if not isinstance(parsed, dict):
        raise ConfigError("document root must be a JSON object")
    try:
        _scan_depth_and_numbers(parsed, 1)
    except RecursionError as exc:
        raise ConfigError(
            f"document nesting exceeds the maximum depth of {MAX_CONFIG_DEPTH}"
        ) from exc
    return parsed
