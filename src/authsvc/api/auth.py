"""Bearer authentication extraction; cookies are not an authentication channel."""

from __future__ import annotations

from authsvc.api.middleware import RequestError


def bearer_token(headers) -> str:
    value = headers.get("authorization", "")
    parts = value.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise RequestError(401, "Bearer authentication is required.")
    if any(character.isspace() for character in parts[1]):
        raise RequestError(401, "Bearer authentication is required.")
    return parts[1]
