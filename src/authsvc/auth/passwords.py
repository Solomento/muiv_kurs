from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from authsvc.core.errors import ConfigError

__all__ = [
    "NormalizedPassword",
    "ParsedVerifier",
    "PasswordService",
    "VerifierParams",
    "VerifyOutcome",
    "encode_serialized_verifier",
    "normalize_password_input",
    "parse_serialized_verifier",
]

_SCRYPT_N: Final = 131072
_SCRYPT_R: Final = 8
_SCRYPT_P: Final = 1
_SCRYPT_DKLEN: Final = 32
_SALT_BYTES: Final = 16
_MAXMEM: Final = 2**28
_MAX_PASSWORD_CODEPOINTS: Final = 1024
_MIN_PASSWORD_CODEPOINTS: Final = 15
_MAX_PASSWORD_UTF8_BYTES: Final = 4096
_MAX_VERIFIER_LENGTH: Final = 256
_EXPECTED_VERIFIER_LENGTH: Final = 104
_B64_SALT_LENGTH: Final = 22
_B64_DK_LENGTH: Final = 43
_B64_ALPHABET: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


@dataclass(frozen=True, slots=True)
class NormalizedPassword:
    """A normalized password value whose representation excludes the plaintext."""

    text: str

    def __repr__(self) -> str:
        return "NormalizedPassword(<redacted>)"


@dataclass(frozen=True, slots=True)
class VerifierParams:
    """The fixed scrypt parameters and the salt associated with one verifier."""

    n: int
    r: int
    p: int
    dklen: int
    salt: bytes

    def __post_init__(self) -> None:
        if (
            type(self.n) is not int
            or type(self.r) is not int
            or type(self.p) is not int
            or type(self.dklen) is not int
        ):
            raise ConfigError("verifier parameters have an invalid type")
        if (self.n, self.r, self.p, self.dklen) != (
            _SCRYPT_N,
            _SCRYPT_R,
            _SCRYPT_P,
            _SCRYPT_DKLEN,
        ):
            raise ConfigError("verifier parameters do not use the fixed scrypt policy")
        if not isinstance(self.salt, bytes) or len(self.salt) != _SALT_BYTES:
            raise ConfigError("verifier salt must be exactly 16 bytes")

    def __repr__(self) -> str:
        return "VerifierParams(<fixed scrypt policy>)"


@dataclass(frozen=True, slots=True)
class ParsedVerifier:
    """A validated verifier and its exact decoded derived key."""

    params: VerifierParams
    stored_key: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.params, VerifierParams):
            raise ConfigError("parsed verifier parameters are invalid")
        if not isinstance(self.stored_key, bytes) or len(self.stored_key) != _SCRYPT_DKLEN:
            raise ConfigError("parsed verifier key must be exactly 32 bytes")

    def __repr__(self) -> str:
        return "ParsedVerifier(<redacted>)"


class VerifyOutcome(StrEnum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    INVALID_INPUT = "INVALID_INPUT"
    STORED_VERIFIER_INVALID = "STORED_VERIFIER_INVALID"


def normalize_password_input(raw: str) -> NormalizedPassword:
    """Apply the shared password input policy without changing its meaning."""

    if not isinstance(raw, str):
        raise ConfigError("password input must be a string")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in raw):
        raise ConfigError("password input contains an invalid Unicode surrogate")

    normalized = unicodedata.normalize("NFC", raw)
    if not _MIN_PASSWORD_CODEPOINTS <= len(normalized) <= _MAX_PASSWORD_CODEPOINTS:
        raise ConfigError("password input has an invalid length")
    try:
        encoded = normalized.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ConfigError("password input cannot be encoded as UTF-8") from error
    if not 1 <= len(encoded) <= _MAX_PASSWORD_UTF8_BYTES:
        raise ConfigError("password input has an invalid UTF-8 length")
    return NormalizedPassword(normalized)


def _encode_b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_b64(value: str) -> bytes | None:
    if not value or any(character not in _B64_ALPHABET for character in value):
        return None
    remainder = len(value) % 4
    if remainder == 1:
        return None
    padded = value + ("==" if remainder == 2 else "=" if remainder == 3 else "")
    try:
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        return None
    if _encode_b64(decoded) != value:
        return None
    return decoded


def encode_serialized_verifier(params: VerifierParams, dk: bytes) -> str:
    """Encode a validated verifier using the canonical serialized format."""

    if not isinstance(params, VerifierParams):
        raise ConfigError("verifier parameters are invalid")
    if not isinstance(dk, bytes) or len(dk) != _SCRYPT_DKLEN:
        raise ConfigError("derived key must be exactly 32 bytes")
    encoded = (
        "scrypt$v=1"
        f"$n={_SCRYPT_N}$r={_SCRYPT_R}$p={_SCRYPT_P}$dk={_SCRYPT_DKLEN}"
        f"$s={_encode_b64(params.salt)}$h={_encode_b64(dk)}"
    )
    if len(encoded) != _EXPECTED_VERIFIER_LENGTH:
        raise ConfigError("canonical verifier has an invalid length")
    return encoded


def parse_serialized_verifier(text: str) -> ParsedVerifier | None:
    """Parse only the exact canonical verifier representation."""

    if not isinstance(text, str) or len(text) > _MAX_VERIFIER_LENGTH:
        return None
    if not text.isascii():
        return None
    if len(text) != _EXPECTED_VERIFIER_LENGTH:
        return None

    fields = text.split("$")
    if len(fields) != 8 or fields[0] != "scrypt":
        return None

    expected_names = ["v", "n", "r", "p", "dk", "s", "h"]
    names: list[str] = []
    values: list[str] = []
    for field in fields[1:]:
        if "=" not in field:
            return None
        name, value = field.split("=", 1)
        names.append(name)
        values.append(value)
    if names != expected_names:
        return None
    if values[:5] != ["1", str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P), str(_SCRYPT_DKLEN)]:
        return None

    salt_text = values[5]
    hash_text = values[6]
    if len(salt_text) != _B64_SALT_LENGTH or len(hash_text) != _B64_DK_LENGTH:
        return None

    salt = _decode_b64(salt_text)
    stored_key = _decode_b64(hash_text)
    if salt is None or len(salt) != _SALT_BYTES:
        return None
    if stored_key is None or len(stored_key) != _SCRYPT_DKLEN:
        return None

    params = VerifierParams(
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        salt=salt,
    )
    if encode_serialized_verifier(params, stored_key) != text:
        return None
    return ParsedVerifier(params=params, stored_key=stored_key)


def _scrypt(password: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_MAXMEM,
    )


class PasswordService:
    """Stateless password hashing and verification service."""

    def hash_password(self, password: str) -> str:
        normalized = normalize_password_input(password)
        salt = secrets.token_bytes(_SALT_BYTES)
        derived_key = _scrypt(normalized.text.encode("utf-8"), salt)
        params = VerifierParams(
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=_SCRYPT_DKLEN,
            salt=salt,
        )
        return encode_serialized_verifier(params, derived_key)

    def verify_password(self, password: str, serialized: str | None) -> VerifyOutcome:
        parsed = parse_serialized_verifier(serialized) if serialized is not None else None
        if parsed is None:
            _scrypt(b"invalid-password", secrets.token_bytes(_SALT_BYTES))
            return VerifyOutcome.STORED_VERIFIER_INVALID

        try:
            normalized = normalize_password_input(password)
        except ConfigError:
            _scrypt(b"invalid-password", secrets.token_bytes(_SALT_BYTES))
            return VerifyOutcome.INVALID_INPUT

        derived_key = _scrypt(normalized.text.encode("utf-8"), parsed.params.salt)
        if hmac.compare_digest(derived_key, parsed.stored_key):
            return VerifyOutcome.MATCH
        return VerifyOutcome.NO_MATCH
