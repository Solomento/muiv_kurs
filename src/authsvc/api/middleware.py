"""Bounded JSON and Host validation shared by real HTTP and direct API tests."""

from __future__ import annotations

import json
import re


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def checked_headers(headers, *, allowed_hosts=("127.0.0.1", "localhost")):
    lowered = {name.lower(): value for name, value in headers.items()}
    host = lowered.get("host", "")
    matched = re.fullmatch(r"(127\.0\.0\.1|localhost)(?::([0-9]{1,5}))?", host)
    if (
        matched is None
        or matched.group(1) not in allowed_hosts
        or (matched.group(2) and not 1 <= int(matched.group(2)) <= 65535)
    ):
        raise RequestError(403, "Host header is not allowed.")
    if "transfer-encoding" in lowered:
        raise RequestError(400, "Transfer encoding is not supported.")
    return lowered


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError


def json_body(method, headers, raw, *, limit=16384):
    if not isinstance(raw, bytes) or len(raw) > limit:
        raise RequestError(413, "Request body exceeds the configured limit.")
    if (method in ("POST", "PUT", "PATCH") or raw) and (
        headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"
    ):
        raise RequestError(415, "Content-Type application/json is required.")
    if not raw:
        return {}
    try:
        result = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject_constant
        )
        if not isinstance(result, dict):
            raise ValueError

        # Bound nesting independently of JSON parser recursion.
        def depth(value, level=0):
            if level > 8:
                raise ValueError
            if isinstance(value, dict):
                for key, child in value.items():
                    if any(0xD800 <= ord(c) <= 0xDFFF for c in key):
                        raise ValueError
                    depth(child, level + 1)
            elif isinstance(value, list):
                for child in value:
                    depth(child, level + 1)
            elif isinstance(value, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in value):
                raise ValueError

        depth(result)
        return result
    except ValueError, UnicodeError, TypeError, RecursionError:
        raise RequestError(400, "Request body must be a bounded valid JSON object.") from None
