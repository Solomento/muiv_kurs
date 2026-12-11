"""Contract tests of the stand configuration model: entities, restricted JSON import and
stand-config validation.

Run with ``-m unit``; the server-side path guard has its own file
(``test_allowed_paths.py``). The behaviours pinned here:

* restricted JSON import: <=256 KiB measured in bytes, UTF-8 strict, root object
  only, depth <=8, duplicate keys / NaN / Infinity / malformed text rejected;
* closed schema: unknown fields rejected with a field path, never dropped;
* ports: integer 1024..65535 for rootless publication, no duplicate published
  host ports and none equal to the Keycloak management port keycloak_http + 1
  (the deployment adapter's own rules), binds fixed to
  127.0.0.1 only - no ``::``, no all-interfaces, no localhost aliases, no
  user-controlled publish addresses;
* immutable identity: iam_version / iam_digest / pg_major / pg_digest /
  installation_id / stand_dir (+ daemon/compose binding) cannot change on an
  existing environment; accepted OCI INDEX digests come from trusted
  accepted-pin input only, never from user JSON;
* container_env: schema-fixed typed allowlist; DOCKER_*/COMPOSE_*/JAVA_OPTS*/
  KC_BOOTSTRAP_* and any other name rejected;
* secret_refs are references only, never values;
* SUBPROCESS_ENV_ALLOWLIST is an application constant, independent of user JSON;
* the public JSON Schema file mirrors exactly the same restricted shape;
* the model package imports without environment reads, CLI, network or crypto.

None of these tests proves real image pull readiness; digests are validated
against the trusted pin input only (registry metadata, daemonless).
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from dataclasses import FrozenInstanceError, fields
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from authsvc.core.errors import ConfigError
from authsvc.model.entities import (
    BIND_HOST,
    CONTAINER_ENV_SCHEMA,
    DIGEST_PATTERN,
    IAM_IMAGE_REPOSITORY,
    IMMUTABLE_ENVIRONMENT_FIELDS,
    POSTGRES_IMAGE_REPOSITORY,
    REQUIRED_ENABLED_ENV,
    REQUIRED_PORT_SERVICES,
    SECRET_REF_NAMES,
    SECRET_REF_PATTERN,
    STAND_PORT_MAX,
    STAND_PORT_MIN,
    SUBPROCESS_ENV_ALLOWLIST,
    AcceptedImagePin,
    AcceptedPins,
    Environment,
    IAMConfig,
    PortBind,
    Project,
    SecretRef,
    StandConfig,
    assert_pinned_identity_matches,
)
from authsvc.model.stand_config import (
    MAX_CONFIG_BYTES,
    MAX_CONFIG_DEPTH,
    parse_stand_config_json,
)
from authsvc.model.validation import (
    ValidationCode,
    ValidationIssue,
    ValidationReport,
    validate_stand_config,
)

pytestmark = pytest.mark.unit

# Actual public REGISTRY_DIGEST_CANDIDATES.json values (2026-10-12 capture),
# used as the trusted accepted-pin fixture data. Registry metadata only: no
# real image pull is claimed or performed by these tests.
KC_VERSION = "26.8.0"
KC_INDEX_DIGEST = "sha256:27b3230fbabb8c9ff3c66c864cf09dcd8a41aca82e5100679d109ef0eeb05741"
KC_AMD64_MANIFEST = "sha256:ad1b0f0fa4bb5eff10f7a78eaafbb6d65b25431c1f824b0710836d74373a7dfb"
PG_MAJOR = 18
PG_INDEX_DIGEST = "sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336"
PG_AMD64_MANIFEST = "sha256:885953109528ad3dfc90362b1a6f50a78620b5315be19f187753d269e484dc5b"

OTHER_VALID_DIGEST = "sha256:" + "ab" * 32  # well-formed, not an accepted pin
SECRET_MARKER = "SUPER-SEEKRIT-PROBE-VALUE-42"

SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "jsonschema" / ("stand-config.schema.json")
)
MODEL_DIR = Path(__file__).resolve().parents[2] / "src" / "authsvc" / "model"


def _pins() -> AcceptedPins:
    return AcceptedPins(
        iam={KC_VERSION: AcceptedImagePin(KC_VERSION, KC_INDEX_DIGEST, KC_AMD64_MANIFEST)},
        postgres={PG_MAJOR: AcceptedImagePin("18.6", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)},
    )


def _valid_config() -> dict[str, object]:
    return {
        "iam_version": KC_VERSION,
        "iam_digest": KC_INDEX_DIGEST,
        "pg_major": PG_MAJOR,
        "pg_digest": PG_INDEX_DIGEST,
        "ports": {"keycloak_http": 18080, "postgres": 15432},
    }


def _full_valid_config() -> dict[str, object]:
    return {
        **_valid_config(),
        "container_env": {"KC_HTTP_ENABLED": True, "KC_HOSTNAME": "stand.local"},
        "secret_refs": {
            "iam_admin_bootstrap": "keyring:authsvc/iam_admin_bootstrap",
            "pg_password": "keyring:authsvc/pg_password",
        },
    }


def _codes(report: ValidationReport) -> list[ValidationCode]:
    return [issue.code for issue in report.errors]


def _paths_for(report: ValidationReport, code: ValidationCode) -> list[str]:
    return [issue.field_path for issue in report.errors if issue.code is code]


def _all_messages(report: ValidationReport) -> list[str]:
    return [issue.message for issue in report.errors] + [
        issue.field_path for issue in report.errors
    ]


def _environment(**overrides: object) -> Environment:
    values: dict[str, object] = {
        "environment_id": UUID("00000000-0000-4000-8000-000000000001"),
        "project_id": UUID("00000000-0000-4000-8000-000000000002"),
        "installation_id": UUID("00000000-0000-4000-8000-000000000003"),
        "iam": IAMConfig(KC_VERSION, PG_MAJOR, KC_INDEX_DIGEST, PG_INDEX_DIGEST),
        "stand_dir": Path("/home/operator/.local/share/authsvc/stands/env-1"),
        "ports": {"keycloak_http": PortBind(18080), "postgres": PortBind(15432)},
        "container_env": {"KC_HTTP_ENABLED": True},
        "secret_refs": {"iam_admin_bootstrap": SecretRef("keyring:authsvc/iam_admin_bootstrap")},
    }
    values.update(overrides)
    return Environment(**values)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# restricted JSON import: byte size, UTF-8, root object
# --------------------------------------------------------------------------- #


def test_parse_accepts_document_of_exactly_256_kib() -> None:
    """Boundary test with actual bytes: exactly MAX_CONFIG_BYTES passes."""
    overhead = len(b'{"pad": "') + len(b'"}')
    document = b'{"pad": "' + b"x" * (MAX_CONFIG_BYTES - overhead) + b'"}'
    assert len(document) == MAX_CONFIG_BYTES
    assert parse_stand_config_json(document) == {"pad": "x" * (MAX_CONFIG_BYTES - overhead)}


def test_parse_rejects_one_byte_over_the_size_limit() -> None:
    overhead = len(b'{"pad": "') + len(b'"}')
    document = b'{"pad": "' + b"x" * (MAX_CONFIG_BYTES - overhead + 1) + b'"}'
    assert len(document) == MAX_CONFIG_BYTES + 1
    with pytest.raises(ConfigError, match="256 KiB"):
        parse_stand_config_json(document)


def test_parse_size_limit_counts_bytes_not_characters() -> None:
    """A str input is measured after UTF-8 encoding: 2-byte chars count as 2."""
    char_count = MAX_CONFIG_BYTES // 2 + 8
    document = '{"pad": "' + "\u00e9" * (char_count - 10) + '"}'
    assert len(document.encode("utf-8")) > MAX_CONFIG_BYTES
    with pytest.raises(ConfigError, match="256 KiB"):
        parse_stand_config_json(document)


def test_parse_rejects_non_utf8_bytes() -> None:
    with pytest.raises(ConfigError, match="UTF-8"):
        parse_stand_config_json(b'{"iam_version": "\xff\xfe"}')


def test_parse_rejects_str_with_unencodable_surrogate() -> None:
    with pytest.raises(ConfigError, match="UTF-8"):
        parse_stand_config_json('{"a": "\ud800"}')


def test_parse_rejects_an_escaped_lone_surrogate_produced_by_the_json_decoder() -> None:
    """The documented guarantee covers escape-produced surrogates, not only raw ones.

    ``'{"a": "\\ud800"}'`` is pure ASCII, so it passes the transport UTF-8 encode that
    catches the raw form above; the lone surrogate only materialises when ``json.loads``
    decodes the escape. Before this gate existed the parser returned that lone-surrogate
    string inside the parsed object while its own docstring promised a lone surrogate
    would be rejected.
    """
    for raw in (
        r'{"a": "\ud800"}',
        r'{"a": "\udfff"}',
        r'{"a": "\ud83d"}',
        r'{"a": "\ud83d\ud83d"}',
        r'{"a": "prefix \ud800 suffix"}',
    ):
        with pytest.raises(ConfigError, match="surrogate"):
            parse_stand_config_json(raw)


def test_parse_rejects_an_escaped_lone_surrogate_in_an_object_key() -> None:
    """Keys are scanned too, not only values: a key is a decoded string like any other."""
    for raw in (r'{"\ud800": "value"}', r'{"key": 1, "\udfff": 2}'):
        with pytest.raises(ConfigError, match="surrogate"):
            parse_stand_config_json(raw)


def test_parse_rejects_an_escaped_lone_surrogate_at_any_nesting_depth() -> None:
    """The check is recursive, so a deeply buried escape cannot slip past it."""
    buried = r'{"a": [{"b": {"c": ["d", {"e": "\ud800"}]}}]}'
    with pytest.raises(ConfigError, match="surrogate"):
        parse_stand_config_json(buried)
    buried_key = r'{"a": [{"b": {"\udfff": 1}}]}'
    with pytest.raises(ConfigError, match="surrogate"):
        parse_stand_config_json(buried_key)


def test_parse_surrogate_rejection_message_is_fixed_and_echoes_nothing() -> None:
    """No normalisation, no masking and no payload echo: the rule is a fixed refusal.

    The document is written as a JSON escape so that it is pure ASCII and reaches the
    post-decode scan, which is the stage this finding is about.
    """
    document = r'{"a": "marker-\ud800-suffix"}'
    assert document.isascii()
    with pytest.raises(ConfigError) as caught:
        parse_stand_config_json(document)
    message = str(caught.value)
    assert "surrogate" in message
    assert "\ud800" not in message
    assert "marker-" not in message
    assert "suffix" not in message
    assert len(message) < 120
    assert not any("\ud800" <= character <= "\udfff" for character in message)
    # The exception must not smuggle the document back through __cause__ either.
    assert caught.value.__cause__ is None


def test_parse_accepts_a_well_formed_surrogate_pair() -> None:
    """Control: a valid pair is NOT a lone surrogate and must survive the gate.

    The decoder combines ``\\ud83d\\ude00`` into the single character it denotes, and the
    same character spelled literally or as ``\\U0001F600`` must reach the caller
    unchanged. Without this control a gate that simply refused anything non-ASCII would
    also pass every negative above.
    """
    assert parse_stand_config_json(r'{"a": "\ud83d\ude00"}') == {"a": "\U0001f600"}
    assert parse_stand_config_json('{"a": "\U0001f600"}') == {"a": "\U0001f600"}
    assert parse_stand_config_json(r'{"\ud83d\ude00": "key"}') == {"\U0001f600": "key"}


def test_parse_accepts_non_ascii_text_without_any_surrogate() -> None:
    """Control: ordinary non-ASCII, including non-Latin scripts and symbols, is kept."""
    text = "stand-éà中文 \U0001f600 keycloak-Ω"
    parsed = parse_stand_config_json(json.dumps({"name": text, text: "value"}))
    assert parsed == {"name": text, text: "value"}


def test_parse_rejects_non_object_roots() -> None:
    for raw in (b"[]", b'"text"', b"42", b"true", b"null", b"[[1]]"):
        with pytest.raises(ConfigError, match="object"):
            parse_stand_config_json(raw)


def test_parse_rejects_duplicate_keys() -> None:
    raw = '{"iam_version": "26.8.0", "iam_version": "26.8.1"}'
    with pytest.raises(ConfigError, match="duplicate"):
        parse_stand_config_json(raw)


def test_parse_rejects_nan_and_infinity_constants() -> None:
    for raw in (b'{"x": NaN}', b'{"x": Infinity}', b'{"x": -Infinity}'):
        with pytest.raises(ConfigError, match="non-finite"):
            parse_stand_config_json(raw)


def test_parse_rejects_numbers_that_overflow_to_infinity() -> None:
    with pytest.raises(ConfigError, match="non-finite"):
        parse_stand_config_json(b'{"x": 1e999}')


def test_parse_rejects_malformed_and_trailing_garbage() -> None:
    for raw in (b'{"iam_version": ', b'{"a": 1} trailing', b"{", b"}", b""):
        with pytest.raises(ConfigError, match="well-formed"):
            parse_stand_config_json(raw)


def test_parse_rejects_arbitrary_compose_yaml_text() -> None:
    yaml_text = "services:\n  keycloak:\n    image: quay.io/keycloak/keycloak\n"
    with pytest.raises(ConfigError, match="well-formed"):
        parse_stand_config_json(yaml_text)


def test_parse_rejects_type_errors_instead_of_config_errors() -> None:
    for bad in (None, 42, 1.5, ["x"]):
        with pytest.raises(TypeError):
            parse_stand_config_json(bad)  # type: ignore[arg-type]


def test_parse_accepts_bytearray_input() -> None:
    assert parse_stand_config_json(bytearray(b'{"iam_version": "26.8.0"}')) == {
        "iam_version": KC_VERSION
    }


# --------------------------------------------------------------------------- #
# restricted JSON import: depth
# --------------------------------------------------------------------------- #


def _nested(depth: int) -> dict[str, object]:
    value: dict[str, object] = {"leaf": 1}
    for _ in range(depth - 1):
        value = {"a": value}
    return value


def test_parse_accepts_depth_exactly_eight() -> None:
    raw = json.dumps(_nested(MAX_CONFIG_DEPTH))
    parsed = parse_stand_config_json(raw)
    assert isinstance(parsed, dict)


def test_parse_rejects_depth_nine() -> None:
    raw = json.dumps(_nested(MAX_CONFIG_DEPTH + 1))
    with pytest.raises(ConfigError, match="depth"):
        parse_stand_config_json(raw)


def test_parse_converts_deep_nesting_bomb_into_depth_error() -> None:
    """A recursion bomb must surface as a depth ConfigError, never as a crash."""
    bomb = '{"a": ' * 20000 + "1" + "}" * 20000
    with pytest.raises(ConfigError, match="depth"):
        parse_stand_config_json(bomb)


# --------------------------------------------------------------------------- #
# validate: positive path and normalization
# --------------------------------------------------------------------------- #


def test_minimal_valid_config_passes_and_normalizes() -> None:
    report = validate_stand_config(_valid_config(), accepted_pins=_pins())
    assert report.errors == ()
    assert report.is_valid
    normalized = report.normalized
    assert isinstance(normalized, StandConfig)
    assert normalized.iam_version == KC_VERSION
    assert normalized.iam_digest == KC_INDEX_DIGEST
    assert normalized.pg_major == PG_MAJOR
    assert normalized.pg_digest == PG_INDEX_DIGEST
    assert set(normalized.ports) == {"keycloak_http", "postgres"}
    assert normalized.ports["keycloak_http"] == PortBind(18080)
    assert normalized.ports["postgres"] == PortBind(15432)
    assert dict(normalized.container_env) == {}
    assert dict(normalized.secret_refs) == {}


def test_full_valid_config_passes_with_optional_fields() -> None:
    report = validate_stand_config(_full_valid_config(), accepted_pins=_pins())
    assert report.errors == ()
    normalized = report.normalized
    assert normalized is not None
    assert dict(normalized.container_env) == {
        "KC_HTTP_ENABLED": True,
        "KC_HOSTNAME": "stand.local",
    }
    assert dict(normalized.secret_refs) == {
        "iam_admin_bootstrap": SecretRef("keyring:authsvc/iam_admin_bootstrap"),
        "pg_password": SecretRef("keyring:authsvc/pg_password"),
    }


def test_normalized_port_bindings_are_always_loopback() -> None:
    """Normalization fixes the bind host: there is no input channel for it."""
    # keycloak_https is named by the schema but refused by the shared policy: the
    # stand publishes Keycloak over HTTP only, so the port would have no effect.
    report = validate_stand_config(
        {
            **_valid_config(),
            "ports": {"keycloak_http": 18080, "keycloak_https": 18443, "postgres": 15432},
        },
        accepted_pins=_pins(),
    )
    assert _paths_for(report, ValidationCode.UNKNOWN_FIELD) == ["ports.keycloak_https"]
    assert report.normalized is None
    report = validate_stand_config(
        {**_valid_config(), "ports": {"keycloak_http": 18080, "postgres": 15432}},
        accepted_pins=_pins(),
    )
    assert report.errors == ()
    normalized = report.normalized
    assert normalized is not None
    for binding in normalized.ports.values():
        assert binding.host == BIND_HOST == "127.0.0.1"
    assert all(binding.host == "127.0.0.1" for binding in normalized.ports.values())


def test_normalized_mappings_are_read_only() -> None:
    report = validate_stand_config(_full_valid_config(), accepted_pins=_pins())
    normalized = report.normalized
    assert normalized is not None
    with pytest.raises(TypeError):
        normalized.ports["keycloak_http"] = PortBind(1)  # type: ignore[index]
    with pytest.raises(TypeError):
        normalized.container_env["KC_HOSTNAME"] = "evil"  # type: ignore[index]
    with pytest.raises(TypeError):
        normalized.secret_refs["pg_password"] = SecretRef("keyring:x")  # type: ignore[index]


# --------------------------------------------------------------------------- #
# nested immutability and aliasing
# --------------------------------------------------------------------------- #


def test_normalized_snapshot_is_isolated_from_later_input_mutation() -> None:
    """C4: normalized ports/container_env/secret_refs never keep mutable
    aliases of the source JSON - mutating the original document after
    validation cannot reach the approved snapshot."""
    config = _full_valid_config()
    normalized = validate_stand_config(config, accepted_pins=_pins()).normalized
    assert normalized is not None
    config["ports"]["keycloak_http"] = 9  # type: ignore[index]
    config["ports"]["evil"] = 1  # type: ignore[index]
    config["container_env"]["KC_HOSTNAME"] = "evil.local"  # type: ignore[index]
    config["secret_refs"]["pg_password"] = "keyring:evil/x"  # type: ignore[index]
    config["secret_refs"]["extra"] = "keyring:evil/y"  # type: ignore[index]
    assert normalized.ports["keycloak_http"] == PortBind(18080)
    assert set(normalized.ports) == {"keycloak_http", "postgres"}
    assert normalized.container_env["KC_HOSTNAME"] == "stand.local"
    assert dict(normalized.secret_refs) == {
        "iam_admin_bootstrap": SecretRef("keyring:authsvc/iam_admin_bootstrap"),
        "pg_password": SecretRef("keyring:authsvc/pg_password"),
    }


def test_independent_validations_do_not_alias_each_other() -> None:
    """C4: two results built from the same input document are independent
    snapshots; later input changes never retroactively alter either."""
    config = _full_valid_config()
    first = validate_stand_config(config, accepted_pins=_pins()).normalized
    config["ports"]["keycloak_http"] = 8081  # type: ignore[index]
    second = validate_stand_config(config, accepted_pins=_pins()).normalized
    assert first is not None
    assert second is not None
    assert first is not second
    assert first.ports is not second.ports
    assert first.container_env is not second.container_env
    assert first.secret_refs is not second.secret_refs
    assert first.ports["keycloak_http"] == PortBind(18080)
    assert second.ports["keycloak_http"] == PortBind(8081)
    assert first.ports["keycloak_http"] is not second.ports["keycloak_http"]
    config["ports"]["keycloak_http"] = 9999  # type: ignore[index]
    assert first.ports["keycloak_http"] == PortBind(18080)
    assert second.ports["keycloak_http"] == PortBind(8081)


def test_nested_members_reject_every_mutation_channel() -> None:
    """C4: the snapshot cannot be mutated through its nested collections or
    through the frozen entities inside them."""
    normalized = validate_stand_config(_full_valid_config(), accepted_pins=_pins()).normalized
    assert normalized is not None
    with pytest.raises(TypeError):
        del normalized.ports["keycloak_http"]  # type: ignore[misc]
    with pytest.raises(TypeError):
        del normalized.container_env["KC_HOSTNAME"]  # type: ignore[misc]
    with pytest.raises(TypeError):
        del normalized.secret_refs["pg_password"]  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        normalized.ports["keycloak_http"].port = 1  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        normalized.secret_refs["pg_password"].reference = "keyring:x"  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# constructor invariants: the allowlist and identity shape holds on the entity types themselves
# as well, not only inside validate_stand_config
# --------------------------------------------------------------------------- #


def _stand_kwargs() -> dict[str, object]:
    return {
        "iam_version": KC_VERSION,
        "iam_digest": KC_INDEX_DIGEST,
        "pg_major": PG_MAJOR,
        "pg_digest": PG_INDEX_DIGEST,
        "ports": {"keycloak_http": PortBind(18080), "postgres": PortBind(15432)},
        "container_env": {"KC_HTTP_ENABLED": True, "KC_HOSTNAME": "stand.local"},
        "secret_refs": {"pg_password": SecretRef("keyring:authsvc/pg_password")},
    }


def _env_kwargs() -> dict[str, object]:
    return {
        "environment_id": UUID("00000000-0000-4000-8000-0000000000a1"),
        "project_id": UUID("00000000-0000-4000-8000-0000000000a2"),
        "installation_id": UUID("00000000-0000-4000-8000-0000000000a3"),
        "iam": IAMConfig(KC_VERSION, PG_MAJOR, KC_INDEX_DIGEST, PG_INDEX_DIGEST),
        "stand_dir": Path("/home/operator/.local/share/authsvc/stands/env-9"),
        **{
            k: v
            for k, v in _stand_kwargs().items()
            if k in ("ports", "container_env", "secret_refs")
        },
    }


@pytest.mark.parametrize(
    "name",
    ["DOCKER_HOST", "COMPOSE_FILE", "JAVA_OPTS", "KC_BOOTSTRAP_ADMIN_PASSWORD"],
)
def test_stand_config_constructor_rejects_forbidden_env_names(name: str) -> None:
    with pytest.raises((TypeError, ValueError)):
        StandConfig(**{**_stand_kwargs(), "container_env": {name: "x"}})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name",
    ["DOCKER_HOST", "COMPOSE_FILE", "JAVA_OPTS", "KC_BOOTSTRAP_ADMIN_PASSWORD"],
)
def test_environment_constructor_rejects_forbidden_env_names(name: str) -> None:
    with pytest.raises((TypeError, ValueError)):
        Environment(**{**_env_kwargs(), "container_env": {name: "x"}})  # type: ignore[arg-type]


def test_constructors_reject_unknown_container_env_names() -> None:
    with pytest.raises((TypeError, ValueError)):
        StandConfig(**{**_stand_kwargs(), "container_env": {"SOME_RANDOM_VAR": "1"}})  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        Environment(**{**_env_kwargs(), "container_env": {"SOME_RANDOM_VAR": "1"}})  # type: ignore[arg-type]


def test_constructors_reject_non_schema_port_service_keys() -> None:
    for bad_ports in (
        {"debug": PortBind(80)},
        {"keycloak_http": PortBind(18080), "postgres": PortBind(15432), "debug": PortBind(9)},
    ):
        with pytest.raises((TypeError, ValueError)):
            StandConfig(**{**_stand_kwargs(), "ports": bad_ports})  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        Environment(**{**_env_kwargs(), "ports": {"debug": PortBind(80)}})  # type: ignore[arg-type]


def test_constructors_reject_unknown_secret_ref_keys() -> None:
    for bad_refs in (
        {"extra_password": SecretRef("keyring:a")},
        {"pg_password": SecretRef("keyring:a"), "nope": SecretRef("keyring:b")},
    ):
        with pytest.raises((TypeError, ValueError)):
            StandConfig(**{**_stand_kwargs(), "secret_refs": bad_refs})  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        Environment(**{**_env_kwargs(), "secret_refs": {"extra": SecretRef("keyring:a")}})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "bad_value"),
    [
        ("KC_HTTP_ENABLED", "yes"),
        ("KC_HTTP_ENABLED", 1),
        ("PG_MAX_CONNECTIONS", True),
        ("PG_MAX_CONNECTIONS", "200"),
        ("KC_HOSTNAME", 123),
    ],
)
def test_constructors_reject_wrong_container_env_value_types(name: str, bad_value: object) -> None:
    with pytest.raises(TypeError):
        StandConfig(**{**_stand_kwargs(), "container_env": {name: bad_value}})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "bad_value"),
    [
        ("PG_MAX_CONNECTIONS", 0),
        ("PG_MAX_CONNECTIONS", 10001),
        ("KC_HOSTNAME", "stand;local"),
        ("KC_HOSTNAME", "stand local"),
    ],
)
def test_constructors_reject_range_and_pattern_violations(name: str, bad_value: object) -> None:
    with pytest.raises(ValueError, match="schema-fixed"):
        StandConfig(**{**_stand_kwargs(), "container_env": {name: bad_value}})  # type: ignore[arg-type]


def test_valid_direct_construction_still_works() -> None:
    """The entity invariants are exactly the validator's: a schema-shaped
    direct construction of StandConfig and Environment still succeeds."""
    stand = StandConfig(**_stand_kwargs())  # type: ignore[arg-type]
    assert stand.ports["keycloak_http"].host == BIND_HOST
    env = Environment(**_env_kwargs())  # type: ignore[arg-type]
    assert env.container_env["KC_HOSTNAME"] == "stand.local"


# --------------------------------------------------------------------------- #
# parser machine-code strategy: parse-stage rejections
# carry the core ConfigError code CFG-1001 with fixed per-rule text; the
# validation-layer enum declares no unused parser codes
# --------------------------------------------------------------------------- #


def test_validation_code_declares_no_unpublished_parser_codes() -> None:
    """CFG-2014..2020 were never emitted; unpublished identifiers are removed
    so they cannot become permanent-but-dead machine codes."""
    for name in (
        "MALFORMED_JSON",
        "SIZE_LIMIT",
        "DEPTH_LIMIT",
        "DUPLICATE_KEY",
        "ROOT_NOT_OBJECT",
        "NOT_UTF8",
        "NON_FINITE_NUMBER",
    ):
        assert not hasattr(ValidationCode, name)


def test_parse_errors_carry_core_cfg_1001_with_fixed_rule_text() -> None:
    cases = [
        (b'{"pad": "' + b"x" * (MAX_CONFIG_BYTES - 9) + b'"}', "256 KiB"),
        (json.dumps(_nested(MAX_CONFIG_DEPTH + 1)).encode(), "found at least 9"),
        (b'{"a": NaN}', "non-finite"),
        (b'{"a": 1, "a": 2}', "duplicate"),
        (b"[1]", "object"),
        (b'{"a": "\xff"}', "UTF-8"),
        (b'{"a": ', "well-formed"),
    ]
    for raw, needle in cases:
        with pytest.raises(ConfigError, match=needle) as excinfo:
            parse_stand_config_json(raw)
        assert "[CFG-1001]" in str(excinfo.value)
        assert len(str(excinfo.value)) <= 512


# --------------------------------------------------------------------------- #
# field-path sanitization parity with the kernel printable rule
# --------------------------------------------------------------------------- #


def _assert_kernel_printable(text: str) -> None:
    for ch in text:
        assert ch.isprintable(), f"non-printable character survived sanitization: {ch!r}"
        assert not ch.isspace(), f"whitespace character survived sanitization: {ch!r}"


def test_field_path_sanitizer_strips_all_nonprintable_and_whitespace() -> None:
    """C1 controls (U+0085/U+009B), Zl/Zp, Cf (bidi, ZWSP) and spaces must not
    survive into a field path; the result embeds into a ConfigError safely."""
    hostile = "bad\u2028key\u009b\u0085\u202e\u200b x\ud7ffy"
    issue = ValidationIssue(hostile, ValidationCode.UNKNOWN_FIELD, "unknown field")
    _assert_kernel_printable(issue.field_path)
    assert "\u2028" not in issue.field_path
    assert "\u200b" not in issue.field_path
    assert " " not in issue.field_path
    ConfigError(f"path {issue.field_path}")  # embeddable without ValueError


def test_unknown_keys_with_unicode_tricks_are_sanitized_in_paths() -> None:
    """No accepted input changes: valid fields pass as before; only the
    diagnostic rendering of hostile keys is sanitized."""
    config: dict[str, object] = {
        **_valid_config(),
        "x\u2028y": 1,
        "a\u202eb": 2,
        "c\u0085d": 3,
        "e f": 4,
        "g\u200bh": 5,
    }
    report = validate_stand_config(config, accepted_pins=_pins())
    unknown = [i for i in report.errors if i.code is ValidationCode.UNKNOWN_FIELD]
    assert len(unknown) == 5
    for issue in unknown:
        _assert_kernel_printable(issue.field_path)
        ConfigError(f"path {issue.field_path}")
    plain = validate_stand_config(_valid_config(), accepted_pins=_pins())
    assert plain.errors == ()


# --------------------------------------------------------------------------- #
# iam_version shape parity: schema == server == trusted IAM pins
# --------------------------------------------------------------------------- #


def test_iam_version_shape_has_schema_and_server_parity() -> None:
    from authsvc.model.entities import IAM_VERSION_PATTERN

    assert IAM_VERSION_PATTERN.pattern == r"[0-9]+\.[0-9]+\.[0-9]+"
    schema_pattern = _schema()["properties"]["iam_version"]["pattern"]
    assert schema_pattern == f"^{IAM_VERSION_PATTERN.pattern}$"
    assert IAM_VERSION_PATTERN.fullmatch("26.8.0")
    assert not IAM_VERSION_PATTERN.fullmatch("26.8")
    assert not IAM_VERSION_PATTERN.fullmatch("v26.8.0")
    assert not IAM_VERSION_PATTERN.fullmatch("26")


def test_server_rejects_non_three_part_iam_version_even_when_pinned() -> None:
    """A two-part trusted pin label must not make the config boundary accept a
    two-part iam_version: schema-based client checks and the server must agree."""
    two_part_pins = AcceptedPins(
        iam={"26.8": AcceptedImagePin("26.8", KC_INDEX_DIGEST, KC_AMD64_MANIFEST)},
        postgres={PG_MAJOR: AcceptedImagePin("18.6", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)},
    )
    config = {**_valid_config(), "iam_version": "26.8"}
    report = validate_stand_config(config, accepted_pins=two_part_pins)
    assert "CFG-2021" in [issue.code.value for issue in report.errors]
    assert hasattr(ValidationCode, "VERSION_FORMAT")


def test_accepted_pin_version_labels_stay_per_image() -> None:
    """AcceptedImagePin.version is a per-image label, not the config field: PG
    pins carry two-part labels (18.6), IAM pins carry three-part (26.8.0)."""
    AcceptedImagePin("18.6", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)
    AcceptedImagePin("26.8.0", KC_INDEX_DIGEST, KC_AMD64_MANIFEST)


@pytest.mark.parametrize("bad", ["26.8", "26", "v26.8.0", "26.8.0.1", "", "26.8.0-beta"])
def test_direct_iam_config_construction_rejects_a_non_three_part_iam_version(bad: str) -> None:
    """Direct construction must not be a way around the validator.

    The validator rejects a non-three-part iam_version with CFG-2021, but a caller
    that rebuilds an IAMConfig from stored rows never reaches the validator. The
    entity type now enforces the same pattern itself.
    """
    with pytest.raises(ValueError, match=r"MAJOR\.MINOR\.PATCH"):
        IAMConfig(bad, PG_MAJOR, KC_INDEX_DIGEST, PG_INDEX_DIGEST)


def test_direct_stand_config_construction_rejects_a_non_three_part_iam_version() -> None:
    with pytest.raises(ValueError, match=r"MAJOR\.MINOR\.PATCH"):
        StandConfig(**{**_stand_kwargs(), "iam_version": "26.8"})  # type: ignore[arg-type]


def test_direct_iam_config_construction_rejects_fixed_non_three_part_iam_version() -> None:
    with pytest.raises(ValueError, match=r"MAJOR\.MINOR\.PATCH"):
        IAMConfig("18.6", PG_MAJOR, KC_INDEX_DIGEST, PG_INDEX_DIGEST)  # type: ignore[arg-type]


def test_valid_three_part_iam_version_still_constructs_on_every_direct_path() -> None:
    """Positive control: the new entity-level rule must not reject the accepted shape."""
    assert IAMConfig("26.8.0", PG_MAJOR, KC_INDEX_DIGEST, PG_INDEX_DIGEST).iam_version == "26.8.0"
    assert StandConfig(**_stand_kwargs()).iam_version == KC_VERSION  # type: ignore[arg-type]
    assert Environment(**_env_kwargs()).iam.iam_version == KC_VERSION  # type: ignore[arg-type]


def test_three_part_iam_version_rule_is_not_pushed_onto_per_image_pin_labels() -> None:
    """The entity-level rule is scoped to the config field, not to generic pins.

    A regression guard against 'fixing' the residual by forcing three-part versions
    everywhere, which would reject the real PostgreSQL pin label 18.6.
    """
    AcceptedImagePin("18.6", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)
    AcceptedImagePin("26", KC_INDEX_DIGEST, KC_AMD64_MANIFEST)
    pins = AcceptedPins(
        iam={KC_VERSION: AcceptedImagePin(KC_VERSION, KC_INDEX_DIGEST, KC_AMD64_MANIFEST)},
        postgres={PG_MAJOR: AcceptedImagePin("18.6", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)},
    )
    assert validate_stand_config(_valid_config(), accepted_pins=pins).errors == ()


def test_port_range_boundaries() -> None:
    # Rootless publication: 1024..65535, and keycloak_http + 1 (the Keycloak
    # management port) must stay in range, so keycloak_http ends at 65534.
    for port in (STAND_PORT_MIN, STAND_PORT_MAX - 1):
        config = {**_valid_config(), "ports": {"keycloak_http": port, "postgres": 15432}}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert report.errors == (), report.errors
    for port in (0, -1, 1, 80, STAND_PORT_MIN - 1, STAND_PORT_MAX, 65536, 99999):
        config = {**_valid_config(), "ports": {"keycloak_http": port, "postgres": 15432}}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert ValidationCode.OUT_OF_RANGE in _codes(report)
        assert "ports.keycloak_http" in _paths_for(report, ValidationCode.OUT_OF_RANGE)
        assert report.normalized is None
    postgres_cases = ((STAND_PORT_MIN, True), (STAND_PORT_MAX, True), (STAND_PORT_MIN - 1, False))
    for port, valid in postgres_cases:
        config = {**_valid_config(), "ports": {"keycloak_http": 18080, "postgres": port}}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert (report.errors == ()) is valid, report.errors
        if not valid:
            assert "ports.postgres" in _paths_for(report, ValidationCode.OUT_OF_RANGE)


# --------------------------------------------------------------------------- #
# validate: closed schema, unknown fields, missing fields, wrong types
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "unknown_key",
    [
        "services",
        "version",
        "x-extensions",
        "accepted_pins",
        "image",
        "repository",
        "tag",
        "command",
        "entrypoint",
        "compose",
        "schema",
        "daemon",
        "subprocess_env",
    ],
)
def test_unknown_top_level_fields_are_rejected_with_field_path(unknown_key: str) -> None:
    config = {**_valid_config(), unknown_key: {"anything": True}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.UNKNOWN_FIELD in _codes(report)
    assert unknown_key in _paths_for(report, ValidationCode.UNKNOWN_FIELD)


def test_compose_shaped_json_document_is_rejected_not_adopted() -> None:
    compose_doc = {
        "version": "3",
        "services": {"keycloak": {"image": "quay.io/keycloak/keycloak@sha256:" + "0" * 64}},
    }
    parsed = parse_stand_config_json(json.dumps(compose_doc))
    report = validate_stand_config(parsed, accepted_pins=_pins())
    assert ValidationCode.UNKNOWN_FIELD in _codes(report)
    assert set(_paths_for(report, ValidationCode.UNKNOWN_FIELD)) >= {"services", "version"}


def test_json_schema_shaped_document_is_rejected() -> None:
    schema_doc = {"type": "object", "properties": {}, "additionalProperties": False}
    report = validate_stand_config(schema_doc, accepted_pins=_pins())
    codes = _codes(report)
    assert ValidationCode.UNKNOWN_FIELD in codes
    assert ValidationCode.MISSING_FIELD in codes


def test_missing_required_fields_are_reported_with_paths() -> None:
    for missing in ("iam_version", "iam_digest", "pg_major", "pg_digest", "ports"):
        config = {k: v for k, v in _valid_config().items() if k != missing}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert ValidationCode.MISSING_FIELD in _codes(report)
        assert missing in _paths_for(report, ValidationCode.MISSING_FIELD)


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("iam_version", 26),
        ("iam_version", True),
        ("iam_digest", 12345),
        ("pg_major", "18"),
        ("pg_major", 18.0),
        ("ports", [18080, 15432]),
        ("ports", "8080"),
        ("container_env", "KC_HTTP_ENABLED=true"),
        ("secret_refs", ["keyring:a"]),
    ],
)
def test_wrong_scalar_and_container_types_are_rejected(field_name: str, bad_value: object) -> None:
    config = {**_valid_config(), field_name: bad_value}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.WRONG_TYPE in _codes(report)
    assert field_name in _paths_for(report, ValidationCode.WRONG_TYPE)


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [("pg_major", True), ("ports", {"keycloak_http": True, "postgres": 15432})],
)
def test_bool_is_rejected_where_integer_is_required(field_name: str, bad_value: object) -> None:
    """``True`` is an int subclass in Python; it must never pass as a port/major."""
    config = {**_valid_config(), field_name: bad_value}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.WRONG_TYPE in _codes(report)


def test_non_mapping_config_reports_instead_of_raising() -> None:
    for bad in ([], "text", 42, None):
        report = validate_stand_config(bad, accepted_pins=_pins())  # type: ignore[arg-type]
        assert report.normalized is None
        assert ValidationCode.WRONG_TYPE in _codes(report)


def test_report_accumulates_multiple_errors_with_distinct_paths() -> None:
    config: dict[str, object] = {
        "services": {},
        "x-extra": 1,
        "iam_version": KC_VERSION,
        "iam_digest": KC_INDEX_DIGEST,
        "pg_major": PG_MAJOR,
        "pg_digest": PG_INDEX_DIGEST,
    }
    report = validate_stand_config(config, accepted_pins=_pins())
    assert len(report.errors) >= 3
    assert len({issue.field_path for issue in report.errors}) == len(report.errors)
    assert report.normalized is None
    assert not report.is_valid


def test_field_paths_are_sanitized_and_bounded() -> None:
    """A hostile 300-character key must not be echoed whole into diagnostics."""
    huge_key = "k" * 300
    config = {**_valid_config(), huge_key: 1}
    report = validate_stand_config(config, accepted_pins=_pins())
    unknown = [i for i in report.errors if i.code is ValidationCode.UNKNOWN_FIELD]
    assert unknown
    for issue in unknown:
        assert len(issue.field_path) <= 256
        assert len(issue.message) <= 256


def test_supplied_values_are_never_echoed_in_diagnostics() -> None:
    config = {
        **_valid_config(),
        "secret_refs": {"pg_password": f"{SECRET_MARKER} with spaces"},
        "container_env": {"KC_HOSTNAME": f"{SECRET_MARKER};rm -rf /"},
        "ports": {"keycloak_http": 99999999, "postgres": 15432},
    }
    report = validate_stand_config(config, accepted_pins=_pins())
    assert report.errors
    for text in _all_messages(report):
        assert SECRET_MARKER not in text
        assert "99999999" not in text


# --------------------------------------------------------------------------- #
# ports: duplicates, unknown services, publish addresses
# --------------------------------------------------------------------------- #


def test_duplicate_published_host_ports_are_rejected() -> None:
    config = {**_valid_config(), "ports": {"keycloak_http": 18080, "postgres": 18080}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.DUPLICATE_HOST_PORT in _codes(report)
    assert _paths_for(report, ValidationCode.DUPLICATE_HOST_PORT).count("ports.postgres") == 1
    # The shared policy used for explicit plans and saved settings finds the same
    # duplicates; a stored HTTPS port is reported as unsupported and checked too.
    from authsvc.model.entities import stand_policy_issues

    assert stand_policy_issues({"keycloak_http": 18080, "postgres": 18080}, {}) == [
        ("ports.postgres", "duplicate")
    ]
    assert stand_policy_issues(
        {"keycloak_http": 18080, "postgres": 15432, "keycloak_https": 15432}, {}
    ) == [("ports.keycloak_https", "unsupported"), ("ports.keycloak_https", "duplicate")]
    assert stand_policy_issues({"keycloak_http": 18080, "postgres": 15432}, {}) == []
    # PostgreSQL starts only when max_connections exceeds the three connections it
    # reserves for superusers, so a smaller limit is refused like a bad port.
    ports = {"keycloak_http": 18080, "postgres": 15432}
    assert stand_policy_issues(ports, {"PG_MAX_CONNECTIONS": 3}) == [
        ("container_env.PG_MAX_CONNECTIONS", "connections")
    ]
    assert stand_policy_issues(ports, {"PG_MAX_CONNECTIONS": 4}) == []
    report = validate_stand_config(
        {**_valid_config(), "container_env": {"PG_MAX_CONNECTIONS": 3}}, accepted_pins=_pins()
    )
    assert _paths_for(report, ValidationCode.OUT_OF_RANGE) == ["container_env.PG_MAX_CONNECTIONS"]
    assert report.normalized is None
    # A required service without a port is an issue of the shared policy too; the
    # import reports it once, as the missing field it has already found.
    assert stand_policy_issues({"postgres": 15432}, {}) == [("ports.keycloak_http", "missing")]
    report = validate_stand_config(
        {**_valid_config(), "ports": {"postgres": 15432}}, accepted_pins=_pins()
    )
    assert _paths_for(report, ValidationCode.MISSING_FIELD) == ["ports.keycloak_http"]
    # The Keycloak management port is published as keycloak_http + 1, so another
    # port equal to it collides as well, although nobody supplied it explicitly.
    for other in ("postgres", "keycloak_https"):
        ports = {"keycloak_http": 18080, "postgres": 15432, other: 18081}
        report = validate_stand_config({**_valid_config(), "ports": ports}, accepted_pins=_pins())
        assert f"ports.{other}" in _paths_for(report, ValidationCode.DUPLICATE_HOST_PORT)
        assert report.normalized is None


def test_unknown_port_service_names_are_rejected() -> None:
    config = {**_valid_config(), "ports": {"keycloak_http": 1, "postgres": 2, "debug": 3}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert "ports.debug" in _paths_for(report, ValidationCode.UNKNOWN_FIELD)


def test_required_port_services_must_be_present() -> None:
    assert set(REQUIRED_PORT_SERVICES) == {"keycloak_http", "postgres"}
    config = {**_valid_config(), "ports": {"keycloak_http": 18080}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert "ports.postgres" in _paths_for(report, ValidationCode.MISSING_FIELD)


@pytest.mark.parametrize(
    "bad_value",
    [
        "127.0.0.1:8080",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "localhost",
        "*",
        {"host_ip": "0.0.0.0", "published": 8080},
        {"bind": "localhost"},
    ],
)
def test_publish_addresses_are_rejected_and_loopback_is_fixed(bad_value: object) -> None:
    """No ::, no all-interfaces, no aliases, no user-controlled publish address."""
    config = {**_valid_config(), "ports": {"keycloak_http": bad_value, "postgres": 15432}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.NON_LOOPBACK_BIND in _codes(report)
    assert "ports.keycloak_http" in _paths_for(report, ValidationCode.NON_LOOPBACK_BIND)


@pytest.mark.parametrize("bad_value", ["8080", 8080.0, None, [8080]])
def test_non_integer_ports_report_wrong_type(bad_value: object) -> None:
    config = {**_valid_config(), "ports": {"keycloak_http": bad_value, "postgres": 15432}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.WRONG_TYPE in _codes(report)


# --------------------------------------------------------------------------- #
# container_env: typed schema-fixed allowlist
# --------------------------------------------------------------------------- #


def test_container_env_allowlist_is_schema_fixed_and_typed() -> None:
    assert set(CONTAINER_ENV_SCHEMA) == {
        "KC_HEALTH_ENABLED",
        "KC_HTTP_ENABLED",
        "KC_HOSTNAME",
        "PG_MAX_CONNECTIONS",
    }
    config = {
        **_valid_config(),
        "container_env": {
            "KC_HEALTH_ENABLED": True,
            "KC_HTTP_ENABLED": True,
            "KC_HOSTNAME": "stand.local",
            "PG_MAX_CONNECTIONS": 200,
        },
    }
    report = validate_stand_config(config, accepted_pins=_pins())
    assert report.errors == ()
    # The readiness checks need both Keycloak endpoints: the switches are typed
    # booleans, but only true is executable by the deployment adapter.
    assert REQUIRED_ENABLED_ENV == ("KC_HEALTH_ENABLED", "KC_HTTP_ENABLED")
    for name in REQUIRED_ENABLED_ENV:
        disabled = {**config, "container_env": {**config["container_env"], name: False}}
        report = validate_stand_config(disabled, accepted_pins=_pins())
        assert _paths_for(report, ValidationCode.ENV_VALUE_INVALID) == [f"container_env.{name}"]
        assert report.normalized is None


@pytest.mark.parametrize(
    "name",
    [
        "DOCKER_HOST",
        "DOCKER_TLS_VERIFY",
        "COMPOSE_PROJECT_NAME",
        "COMPOSE_FILE",
        "JAVA_OPTS",
        "JAVA_OPTS_APPEND",
        "KC_BOOTSTRAP_ADMIN_USERNAME",
        "KC_BOOTSTRAP_ADMIN_PASSWORD",
    ],
)
def test_forbidden_container_env_families_are_rejected(name: str) -> None:
    value: object = True if name.startswith(("KC_", "JAVA")) else "x"
    config = {**_valid_config(), "container_env": {name: value}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.FORBIDDEN_ENV_NAME in _codes(report)
    assert f"container_env.{name}" in _paths_for(report, ValidationCode.FORBIDDEN_ENV_NAME)


def test_unknown_container_env_names_are_rejected() -> None:
    config = {**_valid_config(), "container_env": {"SOME_RANDOM_VAR": "1"}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert "container_env.SOME_RANDOM_VAR" in _paths_for(report, ValidationCode.UNKNOWN_FIELD)


@pytest.mark.parametrize(
    ("name", "bad_value", "expected_code"),
    [
        ("KC_HTTP_ENABLED", "yes", ValidationCode.WRONG_TYPE),
        ("KC_HTTP_ENABLED", 1, ValidationCode.WRONG_TYPE),
        ("PG_MAX_CONNECTIONS", True, ValidationCode.WRONG_TYPE),
        ("PG_MAX_CONNECTIONS", "200", ValidationCode.WRONG_TYPE),
        ("PG_MAX_CONNECTIONS", 0, ValidationCode.OUT_OF_RANGE),
        ("PG_MAX_CONNECTIONS", 10001, ValidationCode.OUT_OF_RANGE),
        ("KC_HOSTNAME", 123, ValidationCode.WRONG_TYPE),
        ("KC_HOSTNAME", "stand;local", ValidationCode.ENV_VALUE_INVALID),
        ("KC_HOSTNAME", "stand local", ValidationCode.ENV_VALUE_INVALID),
    ],
)
def test_container_env_ill_typed_values_are_rejected(
    name: str, bad_value: object, expected_code: ValidationCode
) -> None:
    config = {**_valid_config(), "container_env": {name: bad_value}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert expected_code in _codes(report)
    assert f"container_env.{name}" in _paths_for(report, expected_code)


# --------------------------------------------------------------------------- #
# secret_refs: references only, never values
# --------------------------------------------------------------------------- #


def test_secret_refs_accept_structural_keyring_references() -> None:
    assert set(SECRET_REF_NAMES) == {"iam_admin_bootstrap", "pg_password"}
    assert SecretRef("keyring:authsvc/iam_admin_bootstrap").reference.startswith("keyring:")
    assert SECRET_REF_PATTERN.pattern == r"keyring:[A-Za-z0-9._:@/-]{1,112}"


def test_secret_refs_reject_value_shaped_entries() -> None:
    for bad in (
        "hunter2 with spaces",
        "keyring:has space",
        "plain-secret",
        "keyring:" + "a" * 113,
        "': drop table --",
    ):
        config = {**_valid_config(), "secret_refs": {"pg_password": bad}}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert ValidationCode.SECRET_REF_INVALID in _codes(report)
    for bad in (123, None, ["keyring:a"]):
        config = {**_valid_config(), "secret_refs": {"pg_password": bad}}
        report = validate_stand_config(config, accepted_pins=_pins())
        assert ValidationCode.WRONG_TYPE in _codes(report)


def test_unknown_secret_ref_names_are_rejected() -> None:
    config = {**_valid_config(), "secret_refs": {"extra_password": "keyring:a"}}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert "secret_refs.extra_password" in _paths_for(report, ValidationCode.UNKNOWN_FIELD)


def test_secret_ref_entity_rejects_non_reference_text() -> None:
    for bad in (123, None, "no-prefix", "keyring:sp ace", ""):
        with pytest.raises((TypeError, ValueError)):
            SecretRef(bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# digests and versions: trusted accepted-pin data only
# --------------------------------------------------------------------------- #


def test_accepted_index_digests_pass() -> None:
    report = validate_stand_config(_valid_config(), accepted_pins=_pins())
    assert report.errors == ()


def test_platform_manifest_digest_is_not_a_pin() -> None:
    """The linux/amd64 manifest digest must be rejected with its own code."""
    config = {**_valid_config(), "iam_digest": KC_AMD64_MANIFEST}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.PLATFORM_DIGEST_NOT_PIN in _codes(report)
    config_pg = {**_valid_config(), "pg_digest": PG_AMD64_MANIFEST}
    report_pg = validate_stand_config(config_pg, accepted_pins=_pins())
    assert ValidationCode.PLATFORM_DIGEST_NOT_PIN in _codes(report_pg)


def test_arbitrary_well_formed_digest_is_not_accepted() -> None:
    config = {**_valid_config(), "iam_digest": OTHER_VALID_DIGEST}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert ValidationCode.DIGEST_NOT_ACCEPTED in _codes(report)


@pytest.mark.parametrize(
    "bad_digest",
    [
        "26.8.0",
        f"{IAM_IMAGE_REPOSITORY}@{KC_INDEX_DIGEST}",
        "latest",
        KC_INDEX_DIGEST.upper(),
        "sha256:zz",
        "not-a-digest",
        42,
        None,
    ],
)
def test_malformed_digest_values_are_rejected(bad_digest: object) -> None:
    assert DIGEST_PATTERN.pattern == r"sha256:[0-9a-f]{64}"
    config = {**_valid_config(), "iam_digest": bad_digest}
    report = validate_stand_config(config, accepted_pins=_pins())
    codes = _codes(report)
    assert ValidationCode.DIGEST_FORMAT in codes or ValidationCode.WRONG_TYPE in codes


def test_unknown_iam_version_and_pg_major_are_rejected() -> None:
    config = {**_valid_config(), "iam_version": "99.0.0"}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert _codes(report) == [ValidationCode.VERSION_NOT_ACCEPTED]

    config_pg = {**_valid_config(), "pg_major": 17}
    report_pg = validate_stand_config(config_pg, accepted_pins=_pins())
    assert ValidationCode.VERSION_NOT_ACCEPTED in _codes(report_pg)
    assert "pg_major" in _paths_for(report_pg, ValidationCode.VERSION_NOT_ACCEPTED)


def test_user_json_cannot_supply_or_replace_accepted_pins() -> None:
    injection = {"accepted_pins": {"iam": {"26.8.0": {"index_digest": OTHER_VALID_DIGEST}}}}
    report = validate_stand_config({**_valid_config(), **injection}, accepted_pins=_pins())
    assert "accepted_pins" in _paths_for(report, ValidationCode.UNKNOWN_FIELD)
    # A pinned digest is only accepted through the typed parameter:
    report2 = validate_stand_config(_valid_config(), accepted_pins=_pins())
    assert report2.errors == ()
    # A plain dict can never impersonate the trusted typed input:
    with pytest.raises(TypeError):
        validate_stand_config(_valid_config(), accepted_pins={"iam": {}})  # type: ignore[arg-type]


def test_accepted_pins_type_validates_itself() -> None:
    with pytest.raises((TypeError, ValueError)):
        AcceptedImagePin(KC_VERSION, "not-a-digest", KC_AMD64_MANIFEST)
    with pytest.raises((TypeError, ValueError)):
        AcceptedImagePin(KC_VERSION, KC_INDEX_DIGEST, KC_INDEX_DIGEST)
    with pytest.raises((TypeError, ValueError)):
        AcceptedPins(iam={"26.8.0": "not-a-pin"}, postgres={})  # type: ignore[dict-item]
    with pytest.raises((TypeError, ValueError)):
        AcceptedPins(
            iam={}, postgres={True: AcceptedImagePin("18", PG_INDEX_DIGEST, PG_AMD64_MANIFEST)}
        )  # type: ignore[dict-item]


# --------------------------------------------------------------------------- #
# report and code shape
# --------------------------------------------------------------------------- #


def test_validation_codes_are_stable_and_unique() -> None:
    values = [member.value for member in ValidationCode]
    assert len(values) == len(set(values))
    for value in values:
        assert value.startswith("CFG-2")
        assert len(value) == 8


def test_validation_issue_and_report_are_frozen_value_objects() -> None:
    issue = ValidationIssue("ports.pg", ValidationCode.OUT_OF_RANGE, "integer out of range")
    with pytest.raises(FrozenInstanceError):
        issue.message = "x"  # type: ignore[misc]
    report = ValidationReport((issue,), None)
    with pytest.raises(FrozenInstanceError):
        report.errors = ()  # type: ignore[misc]
    assert report.normalized is None
    assert not report.is_valid
    with pytest.raises(TypeError):
        ValidationReport(["not-an-issue"], None)  # type: ignore[list-item]


# --------------------------------------------------------------------------- #
# entities: frozen shape and immutable identity
# --------------------------------------------------------------------------- #


def test_entities_are_frozen() -> None:
    """Setting any real field on any entity must raise FrozenInstanceError."""
    cfg = validate_stand_config(_full_valid_config(), accepted_pins=_pins()).normalized
    assert cfg is not None
    env = _environment()
    for obj, field_name in (
        (cfg, "iam_version"),
        (cfg.ports["keycloak_http"], "port"),
        (env, "stand_dir"),
        (env.iam, "iam_digest"),
        (Project(UUID("00000000-0000-4000-8000-000000000009"), "demo"), "name"),
        (SecretRef("keyring:a/b"), "reference"),
    ):
        with pytest.raises(FrozenInstanceError):
            setattr(obj, field_name, "tampered")


def test_stand_config_field_set_is_pinned() -> None:
    assert {f.name for f in fields(StandConfig)} == {
        "iam_version",
        "iam_digest",
        "pg_major",
        "pg_digest",
        "ports",
        "container_env",
        "secret_refs",
    }


def test_environment_field_set_is_pinned() -> None:
    assert {f.name for f in fields(Environment)} == {
        "environment_id",
        "project_id",
        "installation_id",
        "iam",
        "stand_dir",
        "ports",
        "container_env",
        "secret_refs",
        "compose_project_name",
        "daemon_id",
        "daemon_root_dir",
        "docker_context",
        "daemon_rootless",
    }
    assert set(IMMUTABLE_ENVIRONMENT_FIELDS) == {
        "installation_id",
        "iam_version",
        "iam_digest",
        "pg_major",
        "pg_digest",
        "stand_dir",
        "compose_project_name",
        "daemon_id",
        "daemon_root_dir",
        "docker_context",
        "daemon_rootless",
    }


def test_no_entity_exposes_image_command_or_repo_fields() -> None:
    """Repository names are template constants; there is no override surface."""
    assert IAM_IMAGE_REPOSITORY == "quay.io/keycloak/keycloak"
    assert POSTGRES_IMAGE_REPOSITORY == "docker.io/library/postgres"
    for entity_cls in (StandConfig, Environment, IAMConfig):
        names = {f.name for f in fields(entity_cls)}
        assert not names & {
            "image",
            "repository",
            "repo",
            "tag",
            "command",
            "entrypoint",
            "compose_file",
            "compose_yaml",
        }


_IDENTITY_MUTATORS = {
    "installation_id": lambda env: _replace(env, installation_id=uuid4()),
    "iam_version": lambda env: _replace(env, iam=_replace(env.iam, iam_version="26.9.0")),
    "iam_digest": lambda env: _replace(env, iam=_replace(env.iam, iam_digest=OTHER_VALID_DIGEST)),
    "pg_major": lambda env: _replace(env, iam=_replace(env.iam, pg_major=17)),
    "pg_digest": lambda env: _replace(env, iam=_replace(env.iam, pg_digest=OTHER_VALID_DIGEST)),
    "stand_dir": lambda env: _replace(
        env, stand_dir=Path("/home/operator/.local/share/authsvc/stands/env-2")
    ),
    "compose_project_name": lambda env: _replace(env, compose_project_name="other-stand"),
    "daemon_id": lambda env: _replace(env, daemon_id="daemon-2"),
    "daemon_root_dir": lambda env: _replace(
        env, daemon_root_dir=Path("/home/operator/.local/share/docker-2")
    ),
    "docker_context": lambda env: _replace(env, docker_context="other-context"),
    "daemon_rootless": lambda env: _replace(env, daemon_rootless=False),
}


def _replace(obj: object, **changes: object) -> object:
    from dataclasses import replace

    return replace(obj, **changes)  # type: ignore[arg-type]


@pytest.mark.parametrize("field_name", sorted(_IDENTITY_MUTATORS))
def test_existing_environment_rejects_differing_pinned_field(field_name: str) -> None:
    """A differing import/PATCH value never silently adopts: it is a NEW environment."""
    existing = _environment(
        compose_project_name="stand-1",
        daemon_id="daemon-1",
        daemon_root_dir=Path("/home/operator/.local/share/docker"),
        docker_context="rootless",
        daemon_rootless=True,
    )
    incoming = _IDENTITY_MUTATORS[field_name](existing)
    assert isinstance(incoming, Environment)
    with pytest.raises(ConfigError, match=field_name):
        assert_pinned_identity_matches(existing, incoming)


def test_existing_environment_accepts_identical_identity() -> None:
    existing = _environment(
        compose_project_name="stand-1",
        daemon_id="daemon-1",
        daemon_root_dir=Path("/home/operator/.local/share/docker"),
        docker_context="rootless",
        daemon_rootless=True,
    )
    incoming = _environment(
        compose_project_name="stand-1",
        daemon_id="daemon-1",
        daemon_root_dir=Path("/home/operator/.local/share/docker"),
        docker_context="rootless",
        daemon_rootless=True,
    )
    assert_pinned_identity_matches(existing, incoming)


def test_identity_check_rejects_non_entities() -> None:
    with pytest.raises(TypeError):
        assert_pinned_identity_matches(_environment(), {"iam": "26.8.0"})  # type: ignore[arg-type]


def test_config_import_against_existing_environment_end_to_end() -> None:
    """validate -> entity -> identity check: same pins pass, tampered digest fails."""
    from dataclasses import replace

    existing = _environment()
    report = validate_stand_config(_valid_config(), accepted_pins=_pins())
    assert report.normalized is not None
    matching = replace(
        existing,
        iam=IAMConfig(
            report.normalized.iam_version,
            report.normalized.pg_major,
            report.normalized.iam_digest,
            report.normalized.pg_digest,
        ),
    )
    assert_pinned_identity_matches(existing, matching)

    tampered = replace(matching, iam=_replace(matching.iam, iam_digest=OTHER_VALID_DIGEST))
    with pytest.raises(ConfigError, match="iam_digest"):
        assert_pinned_identity_matches(existing, tampered)


def test_port_bind_and_iam_config_validate_their_invariants() -> None:
    with pytest.raises(ValueError, match="within 1"):
        PortBind(0)
    with pytest.raises(ValueError, match="within 1"):
        PortBind(65536)
    with pytest.raises(ValueError, match="loopback"):
        PortBind(8080, host="0.0.0.0")
    with pytest.raises(TypeError):
        PortBind(True)  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        IAMConfig("26.8.0", True, KC_INDEX_DIGEST, PG_INDEX_DIGEST)  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        IAMConfig("26.8.0", 18, "sha256:BAD", PG_INDEX_DIGEST)
    with pytest.raises(ValueError, match="name"):
        Project(UUID(int=1), "name with spaces")


# --------------------------------------------------------------------------- #
# application constants independent of user JSON
# --------------------------------------------------------------------------- #


def test_subprocess_env_allowlist_is_a_fixed_application_constant() -> None:
    assert {
        "PATH",
        "HOME",
        "XDG_RUNTIME_DIR",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
    } == SUBPROCESS_ENV_ALLOWLIST
    assert isinstance(SUBPROCESS_ENV_ALLOWLIST, frozenset)
    # It is not reachable from user JSON: any such key is unknown, and the
    # container allowlist never contains runner names:
    assert not set(CONTAINER_ENV_SCHEMA) & SUBPROCESS_ENV_ALLOWLIST
    config = {**_valid_config(), "subprocess_env": ["PATH", "HOME"]}
    report = validate_stand_config(config, accepted_pins=_pins())
    assert "subprocess_env" in _paths_for(report, ValidationCode.UNKNOWN_FIELD)


# --------------------------------------------------------------------------- #
# public JSON Schema file mirrors the module contract
# --------------------------------------------------------------------------- #


def _schema() -> dict[str, object]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def test_schema_file_exists_and_parses() -> None:
    assert SCHEMA_PATH.is_file()
    schema = _schema()
    assert schema["type"] == "object"


def test_schema_root_is_closed_and_matches_module_fields() -> None:
    schema = _schema()
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == {
        "iam_version",
        "iam_digest",
        "pg_major",
        "pg_digest",
        "ports",
        "container_env",
        "secret_refs",
    }
    assert set(schema["required"]) == {
        "iam_version",
        "iam_digest",
        "pg_major",
        "pg_digest",
        "ports",
    }
    assert "services" not in schema["properties"]
    assert not any(str(k).startswith("x-") for k in schema["properties"])


def _assert_object_nodes_closed(node: object) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, node
        for value in node.values():
            _assert_object_nodes_closed(value)
    elif isinstance(node, list):
        for value in node:
            _assert_object_nodes_closed(value)


def test_schema_closes_every_object_level() -> None:
    _assert_object_nodes_closed(_schema())


def test_schema_ports_match_module_constants() -> None:
    ports = _schema()["properties"]["ports"]
    assert ports["type"] == "object"
    assert set(ports["properties"]) == {"keycloak_http", "keycloak_https", "postgres"}
    assert set(ports["required"]) == set(REQUIRED_PORT_SERVICES)
    for name, spec in ports["properties"].items():
        assert spec["type"] == "integer"
        assert spec["minimum"] == STAND_PORT_MIN
        # keycloak_http + 1 is the Keycloak management port.
        assert spec["maximum"] == (
            STAND_PORT_MAX - 1 if name == "keycloak_http" else STAND_PORT_MAX
        )


def test_schema_container_env_matches_module_specs() -> None:
    node = _schema()["properties"]["container_env"]
    assert set(node["properties"]) == set(CONTAINER_ENV_SCHEMA)
    for name, spec in CONTAINER_ENV_SCHEMA.items():
        schema_spec = node["properties"][name]
        assert schema_spec["type"] == spec.value_type
        if spec.minimum is not None:
            assert schema_spec["minimum"] == spec.minimum
        if spec.maximum is not None:
            assert schema_spec["maximum"] == spec.maximum
        if spec.pattern is not None:
            assert schema_spec["pattern"] == f"^{spec.pattern}$"
        assert schema_spec.get("const") is (True if name in REQUIRED_ENABLED_ENV else None)


def test_schema_secret_refs_and_digests_match_module_patterns() -> None:
    schema = _schema()
    refs = schema["properties"]["secret_refs"]
    assert set(refs["properties"]) == set(SECRET_REF_NAMES)
    for spec in refs["properties"].values():
        assert spec["pattern"] == f"^{SECRET_REF_PATTERN.pattern}$"
    for name in ("iam_digest", "pg_digest"):
        assert schema["properties"][name]["pattern"] == f"^{DIGEST_PATTERN.pattern}$"


# --------------------------------------------------------------------------- #
# model package purity: no env reads, CLI, network, crypto, service effects
#
# Scope of this gate, stated exactly: it is a syntactic AST gate over the source
# text of src/authsvc/model. _imported_modules sees only static `import` and
# `from ... import ...` nodes, so the import allowlist and the foreign-authsvc
# segment check cover exactly the model's statically imported modules. FORBIDDEN_CALLS
# matches a call by its own last dotted segment, so it covers direct calls and calls
# through a dotted attribute chain spelled in the source; it does NOT cover a callable
# obtained dynamically - `getattr(os, "system")()`, a lookup through `os.__dict__`, or
# any callable fetched at run time and stored under another name - and `__import__` is
# deliberately not in FORBIDDEN_CALLS, so a dynamic import is not caught here either
# (the core hygiene gate in test_core_hygiene.py does forbid `__import__`, but only for
# src/authsvc/core). No current model source uses such a retrieval; that is a statement
# about the present bytes, not a whole-application or dynamic-enforcement guarantee.
# --------------------------------------------------------------------------- #


ALLOWED_MODEL_IMPORTS = {
    "__future__",
    "collections",
    "dataclasses",
    "errno",
    "enum",
    "json",
    "math",
    "pathlib",
    "re",
    "types",
    "typing",
    "uuid",
    "authsvc",
}
FORBIDDEN_CALLS = {
    "print",
    "exit",
    "quit",
    "eval",
    "exec",
    "compile",
    "input",
    "breakpoint",
    "getenv",
    "environ",
    "system",
    "popen",
    # pathlib I/O targets: content reads/writes and
    # filesystem mutations are forbidden in the model package; metadata
    # operations (resolve/is_dir/is_absolute/is_relative_to) stay allowed and
    # are documented as stat/readlink activity in paths.py.
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
    "mkdir",
    "rmdir",
    "unlink",
    "touch",
    "rename",
    "replace",
    "iterdir",
    "symlink_to",
    "hardlink_to",
}
FORBIDDEN_DOTTED = {
    "sys.exit",
    "os.environ",
    "os.getenv",
    "os.getcwd",
    "sys.argv",
    "subprocess.run",
    "socket.socket",
}


def _model_sources() -> dict[str, ast.Module]:
    sources = sorted(MODEL_DIR.glob("*.py"))
    assert sources, f"model hygiene scan found no source under {MODEL_DIR}"
    return {
        path.stem: ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for path in sources
    }


def _dotted(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _imported_modules(tree: ast.Module) -> list[str]:
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.append(node.module)
    return modules


def _foreign_authsvc_imports(tree: ast.Module) -> set[str]:
    """Segment-aware check: the model package may import
    only ``authsvc`` itself plus the ``authsvc.core`` and ``authsvc.model``
    segments (any depth below them); storage/api/adapters and lookalike
    siblings are rejected."""
    foreign: set[str] = set()
    for module in _imported_modules(tree):
        parts = module.split(".")
        if parts[0] != "authsvc":
            continue
        if len(parts) == 1 or parts[1] in {"core", "model"}:
            continue
        foreign.add(module)
    return foreign


def test_model_imports_only_declared_stdlib_modules() -> None:
    for tree in _model_sources().values():
        for module in _imported_modules(tree):
            root = module.split(".")[0]
            if not root.startswith("authsvc"):
                assert root in ALLOWED_MODEL_IMPORTS, f"undeclared import: {module}"


def test_model_import_roots_are_exactly_the_declared_set() -> None:
    """The declared allowlist is exact: no stale entries, no undeclared roots."""
    roots = {
        module.split(".")[0]
        for tree in _model_sources().values()
        for module in _imported_modules(tree)
    }
    assert roots == ALLOWED_MODEL_IMPORTS


def test_import_gate_rejects_foreign_authsvc_segments() -> None:
    """The gate itself is proven on synthetic sources, not just on the current
    clean tree: authsvc.storage/api must be flagged, allowed roots must not."""
    synthetic = ast.parse(
        "import authsvc.storage\n"
        "from authsvc.api import x\n"
        "import authsvc\n"
        "from authsvc.core.errors import ConfigError\n"
        "from authsvc.model.entities import StandConfig\n"
    )
    assert _foreign_authsvc_imports(synthetic) == {"authsvc.storage", "authsvc.api"}
    for tree in _model_sources().values():
        assert not _foreign_authsvc_imports(tree)


def test_model_never_calls_cli_exit_or_env_access() -> None:
    for name, tree in _model_sources().items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                target = _dotted(node.func)
                if target.split(".")[0] == "re":
                    continue  # pure stdlib regex helpers, matched by their own name only
                if name == "paths" and target == "open":
                    first = node.args[0] if node.args else None
                    assert isinstance(first, ast.Constant)
                    assert first.value == "/proc/mounts", (
                        f"{name}: open() is only allowed for the /proc/mounts metadata read"
                    )
                    continue
                assert target not in FORBIDDEN_DOTTED, f"{name}: {target}"
                assert target.split(".")[-1] not in FORBIDDEN_CALLS, f"{name}: {target}"
            elif isinstance(node, ast.Attribute):
                assert _dotted(node) not in FORBIDDEN_DOTTED, f"{name}: {_dotted(node)}"


def test_model_does_not_read_runner_local_toml() -> None:
    for tree in _model_sources().values():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(not alias.name.startswith("tomllib") for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                assert node.module != "tomllib"


def test_importing_model_package_pulls_no_forbidden_modules() -> None:
    """In-process check that restores sys.modules afterwards."""
    saved = {
        name: sys.modules[name] for name in list(sys.modules) if name.startswith("authsvc.model")
    }
    try:
        for name in saved:
            del sys.modules[name]
        before = set(sys.modules)
        import authsvc.model  # noqa: F401

        new = set(sys.modules) - before
        forbidden = {
            "argparse",
            "socket",
            "subprocess",
            "tkinter",
            "hashlib",
            "secrets",
            "http",
            "urllib.request",
            "tomllib",
        }
        assert not new & forbidden, sorted(new & forbidden)
    finally:
        for name in [m for m in sys.modules if m.startswith("authsvc.model")]:
            del sys.modules[name]
        sys.modules.update(saved)


def test_model_import_purity_in_a_fresh_interpreter() -> None:
    """Meaningful isolation: a clean interpreter importing the model
    package must not pull CLI/network/crypto/toml modules, independent of what
    pytest already imported in this process."""
    src_root = Path(__file__).resolve().parents[2] / "src"
    probe = (
        "import sys, json\n"
        f"sys.path.insert(0, {str(src_root)!r})\n"
        "import authsvc.model\n"
        "forbidden = {'argparse', 'socket', 'subprocess', 'tkinter', 'hashlib',\n"
        "             'secrets', 'http', 'urllib.request', 'tomllib', 'winreg'}\n"
        "pulled = sorted(forbidden & set(sys.modules))\n"
        "sys.stdout.write(json.dumps(pulled))\n"
        "sys.exit(1 if pulled else 0)\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONNOUSERSITE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"
