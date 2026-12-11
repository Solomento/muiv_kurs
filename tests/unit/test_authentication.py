from __future__ import annotations

import ast
import base64
import dataclasses
import inspect
from pathlib import Path

import pytest

from authsvc.auth import passwords
from authsvc.auth.passwords import (
    NormalizedPassword,
    ParsedVerifier,
    PasswordService,
    VerifierParams,
    VerifyOutcome,
    encode_serialized_verifier,
    normalize_password_input,
    parse_serialized_verifier,
)
from authsvc.core.errors import ConfigError, ErrorCode

pytestmark = pytest.mark.unit

_PASSWORD = "a valid password with enough characters"
_SALT = bytes(range(16))
_DERIVED_KEY = bytes(range(32))
_CANONICAL = (
    "scrypt$v=1$n=131072$r=8$p=1$dk=32"
    "$s=AAECAwQFBgcICQoLDA0ODw"
    "$h=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
)


def _params() -> VerifierParams:
    return VerifierParams(n=131072, r=8, p=1, dklen=32, salt=_SALT)


def _encoded() -> str:
    return encode_serialized_verifier(_params(), _DERIVED_KEY)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _assert_fixed_workload(call: dict[str, object]) -> None:
    assert call["n"] == 131072
    assert call["r"] == 8
    assert call["p"] == 1
    assert call["dklen"] == 32
    assert call["maxmem"] == 2**28


def test_canonical_verifier_literal_round_trip_and_exact_key() -> None:
    assert _encoded() == _CANONICAL
    assert len(_CANONICAL) == 104
    parsed = parse_serialized_verifier(_CANONICAL)

    assert parsed is not None
    assert parsed.params == _params()
    assert parsed.stored_key == _DERIVED_KEY
    assert repr(parsed) == "ParsedVerifier(<redacted>)"
    assert repr(_params()) == "VerifierParams(<fixed scrypt policy>)"
    assert _SALT.hex() not in repr(_params())


def test_parser_rejects_the_complete_malformed_field_matrix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    encoded = _CANONICAL
    fields = encoded.split("$")
    salt = _b64(_SALT)
    key = _b64(_DERIVED_KEY)
    reordered = list(fields)
    reordered[2], reordered[3] = reordered[3], reordered[2]
    duplicated = list(fields)
    duplicated[7] = duplicated[6]

    malformed = [
        "$".join(fields[:7]),
        "$".join([*fields, "extra"]),
        "$".join(reordered),
        "$".join(duplicated),
        encoded.replace("scrypt", "SCRYPT", 1),
        encoded.replace("v=1", "v=2"),
        encoded.replace("n=131072", "n=0131072"),
        encoded.replace("n=131072", "n=131071"),
        encoded.replace("r=8", "r=7"),
        encoded.replace("p=1", "p=2"),
        encoded.replace("dk=32", "dk=31"),
        encoded.replace(f"$s={salt}", f"$s={salt}="),
        encoded.replace(f"$h={key}", f"$h={key}="),
        encoded.replace(salt, salt[:-1] + "+"),
        encoded.replace(salt, salt[:-1] + "/"),
        encoded.replace(key, key[:-1] + "+"),
        encoded.replace(salt, salt[:-1] + "x"),
        encoded.replace(key, key[:-1] + "9"),
        encoded.replace(f"$s={salt}", f"$s={_b64(bytes(15))}"),
        encoded.replace(f"$h={key}", f"$h={_b64(bytes(31))}"),
        encoded.replace(f"$s={salt}", f"$s={_b64(bytes(17))}"),
        encoded.replace(f"$h={key}", f"$h={_b64(bytes(33))}"),
        encoded + "x" * 153,
        encoded[:-1] + "\u00e9",
        "scrypt$v=1$n=131072$r=8$p=1$dk=32",
    ]
    assert all(parse_serialized_verifier(value) is None for value in malformed)

    calls: list[object] = []

    def spy(*args: object, **kwargs: object) -> bytes:
        calls.append((args, kwargs))
        return _DERIVED_KEY

    monkeypatch.setattr(passwords.hashlib, "scrypt", spy)
    assert all(parse_serialized_verifier(value) is None for value in malformed)
    assert calls == []


def test_normalization_boundaries_and_lone_surrogate() -> None:
    assert normalize_password_input("a" * 15).text == "a" * 15
    assert normalize_password_input("a" * 1024).text == "a" * 1024
    with pytest.raises(ConfigError, match="invalid length"):
        normalize_password_input("a" * 14)
    with pytest.raises(ConfigError, match="invalid length"):
        normalize_password_input("a" * 1025)
    with pytest.raises(ConfigError, match="surrogate"):
        normalize_password_input("a" * 14 + "\ud800")


def test_normalization_is_nfc_without_trimming_or_case_folding() -> None:
    decomposed = "e\u0301a valid password with enough characters"
    composed = "\u00e9a valid password with enough characters"
    assert normalize_password_input(decomposed).text == composed
    assert normalize_password_input("A" * 15).text == "A" * 15
    assert normalize_password_input("a" * 15 + " ").text != "a" * 15


def test_utf8_boundary_is_reachable_at_the_code_point_limit() -> None:
    value = "\U0001f600" * 1024
    normalized = normalize_password_input(value)
    assert len(normalized.text) == 1024
    assert len(normalized.text.encode("utf-8")) == 4096


def test_hash_uses_one_salt_and_fixed_workload(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    salts: list[tuple[int, bytes]] = []

    def spy(password: bytes, **kwargs: object) -> bytes:
        calls.append({"password": password, **kwargs})
        return _DERIVED_KEY

    def token_spy(size: int) -> bytes:
        salts.append((size, _SALT))
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)
    encoded = PasswordService().hash_password(_PASSWORD)

    assert len(calls) == 1
    _assert_fixed_workload(calls[0])
    assert salts == [(16, _SALT)]
    assert calls[0]["salt"] == _SALT
    assert parse_serialized_verifier(encoded) is not None


def test_hash_policy_violation_precedes_salt_and_kdf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []
    salts: list[int] = []

    def scrypt_spy(*args: object, **kwargs: object) -> bytes:
        calls.append((args, kwargs))
        return _DERIVED_KEY

    def token_spy(size: int) -> bytes:
        salts.append(size)
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", scrypt_spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)
    with pytest.raises(ConfigError, match="invalid length"):
        PasswordService().hash_password("short")
    assert calls == []
    assert salts == []


@pytest.mark.parametrize(
    ("serialized", "password", "expected", "derived", "salt_requests"),
    [
        (None, _PASSWORD, VerifyOutcome.STORED_VERIFIER_INVALID, _DERIVED_KEY, 1),
        ("not-a-verifier", _PASSWORD, VerifyOutcome.STORED_VERIFIER_INVALID, _DERIVED_KEY, 1),
        (_CANONICAL, "short", VerifyOutcome.INVALID_INPUT, _DERIVED_KEY, 1),
        (_CANONICAL, _PASSWORD, VerifyOutcome.MATCH, _DERIVED_KEY, 0),
        (_CANONICAL, _PASSWORD, VerifyOutcome.NO_MATCH, bytes(32), 0),
    ],
)
def test_verify_branch_counts_workload_and_salt(
    monkeypatch: pytest.MonkeyPatch,
    serialized: str | None,
    password: str,
    expected: VerifyOutcome,
    derived: bytes,
    salt_requests: int,
) -> None:
    calls: list[dict[str, object]] = []
    salts: list[tuple[int, bytes]] = []

    def spy(password_bytes: bytes, **kwargs: object) -> bytes:
        calls.append({"password": password_bytes, **kwargs})
        return derived

    def token_spy(size: int) -> bytes:
        salts.append((size, _SALT))
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)
    outcome = PasswordService().verify_password(password, serialized)

    assert outcome is expected
    assert len(calls) == 1
    _assert_fixed_workload(calls[0])
    assert len(salts) == salt_requests
    assert all(size == 16 for size, _ in salts)
    if salt_requests == 1:
        assert calls[0]["salt"] == salts[0][1]
    else:
        assert calls[0]["salt"] == _SALT


def test_invalid_stored_verifier_takes_precedence_over_invalid_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []
    salts: list[tuple[int, bytes]] = []

    def spy(password_bytes: bytes, **kwargs: object) -> bytes:
        calls.append({"password": password_bytes, **kwargs})
        return _DERIVED_KEY

    def token_spy(size: int) -> bytes:
        salts.append((size, _SALT))
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)
    outcome = PasswordService().verify_password("short", "not-a-verifier")

    assert outcome is VerifyOutcome.STORED_VERIFIER_INVALID
    assert len(calls) == 1
    assert len(salts) == 1
    assert salts[0][0] == 16
    assert calls[0]["salt"] == salts[0][1]
    _assert_fixed_workload(calls[0])


def test_compare_digest_receives_exact_key_and_verifier_is_parsed_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    comparisons: list[tuple[bytes, bytes]] = []
    parse_calls: list[str | None] = []
    original_parse = passwords.parse_serialized_verifier

    def parse_spy(text: str | None) -> ParsedVerifier | None:
        parse_calls.append(text)
        return original_parse(text)

    def scrypt_spy(*args: object, **kwargs: object) -> bytes:
        return bytes(32)

    def digest_spy(left: bytes, right: bytes) -> bool:
        comparisons.append((left, right))
        return True

    monkeypatch.setattr(passwords, "parse_serialized_verifier", parse_spy)
    monkeypatch.setattr(passwords.hashlib, "scrypt", scrypt_spy)
    monkeypatch.setattr(passwords.hmac, "compare_digest", digest_spy)
    outcome = PasswordService().verify_password(_PASSWORD, _CANONICAL)

    assert outcome is VerifyOutcome.MATCH
    assert parse_calls == [_CANONICAL]
    assert comparisons == [(bytes(32), _DERIVED_KEY)]


@pytest.mark.parametrize("error_type", [ValueError, MemoryError])
@pytest.mark.parametrize(
    "branch",
    ["hash", "valid", "none", "bad-verifier", "invalid-password"],
)
def test_scrypt_errors_propagate_without_retry(
    monkeypatch: pytest.MonkeyPatch,
    error_type: type[Exception],
    branch: str,
) -> None:
    calls: list[dict[str, object]] = []
    salts: list[tuple[int, bytes]] = []
    error = error_type("scrypt failure")

    def spy(password_bytes: bytes, **kwargs: object) -> bytes:
        calls.append({"password": password_bytes, **kwargs})
        raise error

    def token_spy(size: int) -> bytes:
        salts.append((size, _SALT))
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)

    def invoke() -> None:
        if branch == "hash":
            PasswordService().hash_password(_PASSWORD)
        elif branch == "valid":
            PasswordService().verify_password(_PASSWORD, _CANONICAL)
        elif branch == "none":
            PasswordService().verify_password(_PASSWORD, None)
        elif branch == "bad-verifier":
            PasswordService().verify_password(_PASSWORD, "bad")
        else:
            PasswordService().verify_password("short", _CANONICAL)

    if branch == "hash":
        expected_salts = 1
    elif branch == "valid":
        expected_salts = 0
    else:
        expected_salts = 1

    with pytest.raises(error_type) as raised:
        invoke()
    assert raised.value is error
    assert len(calls) == 1
    _assert_fixed_workload(calls[0])
    assert len(salts) == expected_salts
    assert all(size == 16 for size, _ in salts)


def test_encode_rejects_invalid_arguments_directly() -> None:
    with pytest.raises(ConfigError, match="32 bytes"):
        encode_serialized_verifier(_params(), b"short")
    with pytest.raises(ConfigError, match="32 bytes"):
        encode_serialized_verifier(_params(), bytearray(32))
    with pytest.raises(ConfigError, match="parameters"):
        encode_serialized_verifier(object(), _DERIVED_KEY)


def test_invalid_dto_construction_raises_config_error() -> None:
    with pytest.raises(ConfigError, match="fixed scrypt policy"):
        VerifierParams(n=1, r=8, p=1, dklen=32, salt=_SALT)
    with pytest.raises(ConfigError, match="16 bytes"):
        VerifierParams(n=131072, r=8, p=1, dklen=32, salt=b"short")
    with pytest.raises(ConfigError, match="16 bytes"):
        VerifierParams(n=131072, r=8, p=1, dklen=32, salt=bytearray(16))
    with pytest.raises(ConfigError, match="32 bytes"):
        ParsedVerifier(params=_params(), stored_key=b"short")


def test_config_error_is_stable_and_safe() -> None:
    with pytest.raises(ConfigError) as raised:
        normalize_password_input("short")
    error = raised.value
    assert error.code is ErrorCode.CONFIG_INVALID
    assert str(error) == "[CFG-1001] password input has an invalid length"
    assert "short" not in str(error)


def test_dtos_are_immutable_and_repr_redacts_sensitive_values() -> None:
    normalized = normalize_password_input(_PASSWORD)
    params = _params()
    parsed = parse_serialized_verifier(_CANONICAL)
    assert parsed is not None

    with pytest.raises(dataclasses.FrozenInstanceError):
        normalized.text = "changed"
    with pytest.raises(dataclasses.FrozenInstanceError):
        params.salt = b"changed"
    with pytest.raises(dataclasses.FrozenInstanceError):
        parsed.stored_key = b"changed"
    assert _PASSWORD not in repr(normalized)
    assert _SALT.hex() not in repr(params)
    assert _DERIVED_KEY.hex() not in repr(parsed)


def test_real_scrypt_creation_verification_and_normalization_symmetry() -> None:
    service = PasswordService()
    decomposed = "e\u0301a valid password with enough characters"
    composed = "\u00e9a valid password with enough characters"
    encoded = service.hash_password(decomposed)

    assert service.verify_password(composed, encoded) is VerifyOutcome.MATCH
    assert service.verify_password(composed.upper(), encoded) is VerifyOutcome.NO_MATCH
    assert service.verify_password(composed + " ", encoded) is VerifyOutcome.NO_MATCH


def test_service_construction_does_not_call_kdf_or_csprng(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []
    salts: list[int] = []

    def scrypt_spy(*args: object, **kwargs: object) -> bytes:
        calls.append((args, kwargs))
        return _DERIVED_KEY

    def token_spy(size: int) -> bytes:
        salts.append(size)
        return _SALT

    monkeypatch.setattr(passwords.hashlib, "scrypt", scrypt_spy)
    monkeypatch.setattr(passwords.secrets, "token_bytes", token_spy)
    service = PasswordService()

    assert isinstance(service, PasswordService)
    assert calls == []
    assert salts == []


def test_product_module_has_a_focused_static_import_boundary() -> None:
    source_path = Path(inspect.getfile(passwords))
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)

    assert imported <= {
        "__future__",
        "base64",
        "dataclasses",
        "enum",
        "hashlib",
        "hmac",
        "secrets",
        "typing",
        "unicodedata",
        "authsvc.core.errors",
    }
    forbidden = {
        "logging",
        "os",
        "pathlib",
        "requests",
        "socket",
        "subprocess",
        "time",
        "urllib.request",
    }
    assert imported.isdisjoint(forbidden)


def test_normalized_password_and_parsed_verifier_are_opaque_types() -> None:
    normalized = normalize_password_input(_PASSWORD)
    parsed = parse_serialized_verifier(_CANONICAL)
    assert isinstance(normalized, NormalizedPassword)
    assert isinstance(parsed, ParsedVerifier)
    assert parsed.stored_key == _DERIVED_KEY
