# ruff: noqa: RUF001
"""Independent client preview guard; authoritative validation remains on the server."""

from __future__ import annotations

import json
import math
import re


class ImportValidationError(ValueError):
    pass


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ImportValidationError("Повторное имя поля JSON.")
        result[key] = value
    return result


def parse_import(data):
    try:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(raw) > 256 * 1024:
            raise ImportValidationError("Файл превышает 256 КиБ.")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                ImportValidationError("Нечисловое значение.")
            ),
        )
    except UnicodeError, ValueError, TypeError, RecursionError:
        raise ImportValidationError(
            "Проверьте UTF-8, структуру JSON и уникальность полей."
        ) from None
    if not isinstance(value, dict) or set(value) - {
        "iam_version",
        "iam_digest",
        "pg_major",
        "pg_digest",
        "ports",
        "container_env",
        "secret_refs",
    }:
        raise ImportValidationError("Обнаружено неизвестное поле или неверная структура.")
    required = {"iam_version", "iam_digest", "pg_major", "pg_digest", "ports"}
    if not required <= value.keys():
        raise ImportValidationError("Не заполнены обязательные поля конфигурации.")
    if not isinstance(value["iam_version"], str) or not re.fullmatch(
        r"\d+\.\d+\.\d+", value["iam_version"]
    ):
        raise ImportValidationError("Версия IAM должна иметь вид 26.8.0.")
    for name in ("iam_digest", "pg_digest"):
        if not isinstance(value[name], str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", value[name]
        ):
            raise ImportValidationError("Укажите полный дайджест образа SHA-256.")
    if type(value["pg_major"]) is not int or value["pg_major"] < 1:
        raise ImportValidationError("Неверная версия PostgreSQL.")
    ports = value["ports"]
    if not isinstance(ports, dict) or set(ports) - {"keycloak_http", "keycloak_https", "postgres"}:
        raise ImportValidationError("В конфигурации есть неизвестный порт.")
    if not {"keycloak_http", "postgres"} <= ports.keys() or any(
        type(p) is not int or not 1 <= p <= 65535 for p in ports.values()
    ):
        raise ImportValidationError("Порты должны быть целыми числами от 1 до 65535.")
    if len(set(ports.values())) != len(ports):
        raise ImportValidationError("Порты не должны повторяться.")
    env = value.get("container_env", {})
    if not isinstance(env, dict) or set(env) - {
        "KC_HEALTH_ENABLED",
        "KC_HTTP_ENABLED",
        "KC_HOSTNAME",
        "PG_MAX_CONNECTIONS",
    }:
        raise ImportValidationError("Недопустимое имя переменной контейнера.")
    for key, entry in env.items():
        if key in ("KC_HEALTH_ENABLED", "KC_HTTP_ENABLED") and type(entry) is not bool:
            raise ImportValidationError("Параметр контейнера должен быть логическим.")
        if key == "PG_MAX_CONNECTIONS" and (type(entry) is not int or not 1 <= entry <= 10000):
            raise ImportValidationError("Неверный предел подключений PostgreSQL.")
        if key == "KC_HOSTNAME" and (
            not isinstance(entry, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", entry)
        ):
            raise ImportValidationError("Некорректное имя IAM.")
    refs = value.get("secret_refs", {})
    if (
        not isinstance(refs, dict)
        or set(refs) - {"iam_admin_bootstrap", "pg_password"}
        or any(
            not isinstance(ref, str) or not re.fullmatch(r"keyring:[A-Za-z0-9._:@/-]{1,112}", ref)
            for ref in refs.values()
        )
    ):
        raise ImportValidationError("Допускаются только ссылки на секреты, без значений.")

    def scan(node, depth=1):
        if depth > 8:
            raise ImportValidationError("Превышена глубина JSON.")
        if isinstance(node, dict):
            for child in node.values():
                scan(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                scan(child, depth + 1)
        elif isinstance(node, float) and not math.isfinite(node):
            raise ImportValidationError("Неконечное число.")

    scan(value)
    return value
