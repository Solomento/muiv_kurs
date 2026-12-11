# ruff: noqa: RUF001
"""Thin HTTP-only command interface for the controller's fixed API surface."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, urlencode

from authsvc.client.api_client import APIClient, ClientError
from authsvc.client.paths_guard import PathGuardError, resolve_allowed_path

COMMANDS = (
    "projects",
    "project-show",
    "project-create",
    "project-update",
    "project-archive",
    "environments",
    "environment-show",
    "environment-create",
    "environment-update",
    "environment-archive",
    "config-import",
    "iam-show",
    "iam-save",
    "plan-create",
    "plan-show",
    "plan-validate",
    "plan-approve",
    "plan-reject",
    "plan-supersede",
    "plan-apply",
    "run-show",
    "run-cancel",
    "run-resume",
    "stand-stop",
    "stand-remove",
    "environment-reconcile",
    "quarantine-release",
    "audit",
    "export",
    "users",
    "user-create",
    "user-disable",
    "user-enable",
    "user-password",
    "assignments",
    "assignment-grant",
    "assignment-revoke",
    "approvals",
    "secret-stage",
    "secret-rotate",
    "me",
    "help",
)


class CLIInputError(ValueError):
    pass


def _get(options, name, default=None):
    return getattr(options, name, default)


def _required(options, name):
    value = _get(options, name)
    if not isinstance(value, str) or not value:
        raise CLIInputError("Не заполнен обязательный параметр.")
    return value


def _path(options, name):
    return quote(_required(options, name), safe="")


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise CLIInputError("JSON содержит повторное имя поля.")
        result[key] = value
    return result


def _nonsecret(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str) or key.lower() in {
                "password",
                "value",
                "secret",
                "token",
                "client_secret",
                "access_token",
            }:
                raise CLIInputError("Файл параметров не может содержать значения секретов.")
            _nonsecret(value)
    elif isinstance(node, list):
        for value in node:
            _nonsecret(value)


def _payload(options):
    path = _get(options, "data")
    if not path:
        return {}
    selected = Path(path)
    if selected.name.startswith(".env") or selected.suffix.lower() != ".json":
        raise CLIInputError("Ожидается несекретный JSON-документ.")
    try:
        with selected.open("rb") as handle:
            raw = handle.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            raise CLIInputError("Документ превышает 256 КиБ.")
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        if not isinstance(result, dict):
            raise CLIInputError("Ожидается JSON-объект.")
        _nonsecret(result)
        return result
    except OSError, UnicodeError, ValueError:
        raise CLIInputError("Не удалось прочитать несекретный JSON-документ.") from None


def request_spec(command, options, payload=None, write_value=None):
    """Map one registered command to one fixed authenticated API request."""
    payload = {} if payload is None else payload
    if command == "projects":
        return "GET", "/projects", None, False
    if command in ("project-show", "project-update", "project-archive"):
        method = {"project-show": "GET", "project-update": "PATCH", "project-archive": "DELETE"}[
            command
        ]
        body = (
            {
                key: _get(options, key)
                for key in ("name", "description")
                if _get(options, key) is not None
            }
            if method == "PATCH"
            else None
        )
        return method, "/projects/" + _path(options, "id"), body, False
    if command == "project-create":
        return (
            "POST",
            "/projects",
            {"name": _required(options, "name"), "description": _get(options, "description") or ""},
            False,
        )
    if command in ("environments", "environment-create"):
        return (
            ("GET" if command == "environments" else "POST"),
            "/projects/" + _path(options, "project") + "/environments",
            (None if command == "environments" else payload),
            False,
        )
    if command in ("environment-show", "environment-update", "environment-archive"):
        method = {
            "environment-show": "GET",
            "environment-update": "PATCH",
            "environment-archive": "DELETE",
        }[command]
        return (
            method,
            "/environments/" + _path(options, "environment"),
            payload if method == "PATCH" else None,
            False,
        )
    env_actions = {
        "config-import": ("POST", "config:import"),
        "iam-show": ("GET", "iam-config"),
        "iam-save": ("PUT", "iam-config"),
        "plan-create": ("POST", "plans"),
        "stand-stop": ("POST", "stop"),
        "stand-remove": ("POST", "remove"),
        "environment-reconcile": ("POST", "reconcile"),
        "quarantine-release": ("POST", "quarantine:release"),
    }
    if command in env_actions:
        method, suffix = env_actions[command]
        body = payload if command in ("config-import", "iam-save") else {}
        if command == "plan-create":
            body = {
                "operation": _get(options, "operation", "deploy"),
                **({"config": payload} if payload else {}),
            }
        if command in ("stand-stop", "stand-remove"):
            body = {
                "plan_id": _required(options, "plan"),
                "explicit": bool(_get(options, "explicit", False)),
            }
            if command == "stand-remove" and not body["explicit"]:
                raise CLIInputError("Для удаления требуется --explicit.")
        return (
            method,
            "/environments/" + _path(options, "environment") + "/" + suffix,
            None if method == "GET" else body,
            False,
        )
    if command in (
        "plan-show",
        "plan-validate",
        "plan-approve",
        "plan-reject",
        "plan-supersede",
        "plan-apply",
    ):
        path = "/plans/" + _path(options, "plan")
        suffix = command.removeprefix("plan-")
        if suffix == "show":
            return "GET", path, None, False
        body = {"explicit": bool(_get(options, "explicit", False))} if suffix == "apply" else {}
        return "POST", path + "/" + suffix, body, False
    if command in ("run-show", "run-cancel"):
        path = "/runs/" + _path(options, "id")
        return (
            ("GET", path, None, False)
            if command == "run-show"
            else ("POST", path + "/cancel", {}, False)
        )
    if command == "run-resume":
        return (
            "POST",
            "/plans/" + _path(options, "plan") + "/apply",
            {
                "resume_of_run_id": _required(options, "id"),
                "explicit": bool(_get(options, "explicit", False)),
            },
            False,
        )
    if command == "audit":
        query = {
            key + "_id": _get(options, key)
            for key in ("project", "environment")
            if _get(options, key)
        }
        query["limit"] = str(_get(options, "limit", 100))
        return "GET", "/audit?" + urlencode(query), None, False
    if command == "export":
        return (
            "POST",
            "/exports",
            {
                "format": _get(options, "format", "docx"),
                **{
                    key + "_id": _get(options, key)
                    for key in ("project", "environment")
                    if _get(options, key)
                },
            },
            True,
        )
    if command == "users":
        return "GET", "/admin/users", None, False
    if command == "user-create":
        return (
            "POST",
            "/admin/users",
            {"username": _required(options, "name"), "password": write_value},
            False,
        )
    if command in ("user-disable", "user-enable", "user-password"):
        body = {"user_id": _required(options, "user")}
        if command == "user-enable":
            body["op"] = "enable"
        if command == "user-password":
            body.update(op="password", password=write_value)
        return ("DELETE" if command == "user-disable" else "POST"), "/admin/users", body, False
    if command == "assignments":
        return (
            "GET",
            "/admin/assignments?" + urlencode({"user_id": _required(options, "user")}),
            None,
            False,
        )
    if command == "assignment-grant":
        return (
            "POST",
            "/admin/assignments",
            {
                "user_id": _required(options, "user"),
                "role_code": _required(options, "role"),
                "scope_type": _get(options, "scope", "project"),
                **{
                    key + "_id": _get(options, key)
                    for key in ("project", "environment")
                    if _get(options, key)
                },
            },
            False,
        )
    if command == "assignment-revoke":
        return (
            "DELETE",
            "/admin/assignments",
            {
                "user_id": _required(options, "user"),
                "assignment_id": _required(options, "assignment"),
            },
            False,
        )
    if command == "approvals":
        return "GET", "/admin/approvals-queue", None, False
    if command == "secret-stage":
        return (
            "POST",
            "/admin/secrets",
            {
                "environment_id": _required(options, "environment"),
                "name": _required(options, "name"),
                "class": _get(options, "secret_class", "init_only"),
                "value": write_value,
            },
            False,
        )
    if command == "secret-rotate":
        return "POST", "/admin/secrets/" + _path(options, "ref") + "/rotate", {}, False
    if command in ("me", "help"):
        return "GET", "/" + command, None, False
    raise CLIInputError("Операция отсутствует в фиксированном интерфейсе.")


def execute(options, *, client=None, input_stream=None, output_stream=None, password_prompt=None):
    input_stream = input_stream or sys.stdin
    output_stream = output_stream or sys.stdout
    password_prompt = password_prompt or getpass.getpass
    logged_in = False
    try:
        client = client or APIClient(_get(options, "server", "http://127.0.0.1:8765"))
        credentials = {}
        if _get(options, "credentials_stdin", False):
            raw = input_stream.readline(16385)
            if len(raw.encode("utf-8")) > 16384:
                raise CLIInputError("Закрытый ввод превышает ограничение.")
            credentials = json.loads(raw, object_pairs_hook=_pairs)
            if not isinstance(credentials, dict):
                raise CLIInputError("Ожидается закрытый JSON-объект.")
        username = credentials.get("username") or _get(options, "username")
        if not isinstance(username, str) or not username:
            raise CLIInputError("Укажите --username или имя в закрытом вводе.")
        password = credentials.get("password")
        if password is None:
            password = password_prompt("Пароль пользователя: ")
        client.login(username, password)
        logged_in = True
        write_value = None
        if options.command in ("secret-stage", "user-create", "user-password"):
            write_value = credentials.get("write_value")
            if write_value is None:
                write_value = password_prompt("Новое значение (только запись): ")
            if not isinstance(write_value, str) or not write_value:
                raise CLIInputError("Не заполнено записываемое значение.")
        payload = _payload(options)
        method, path, body, binary = request_spec(options.command, options, payload, write_value)
        result = client.request(method, path, body, binary=binary)
        if binary:
            output = _required(options, "output")
            roots = [Path.home(), *(Path(root) for root in (_get(options, "allow_root", []) or []))]
            destination = resolve_allowed_path(roots, output)
            if not isinstance(result, bytes) or not result.startswith(b"PK"):
                raise CLIInputError("Сервис не вернул корректный офисный документ.")
            with tempfile.NamedTemporaryFile(
                dir=destination.parent, prefix=".authsvc-cli-", delete=False
            ) as handle:
                temporary = handle.name
                handle.write(result)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, destination)
            result = {"saved": str(destination)}
        output_stream.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        return 0
    except ClientError as error:
        output_stream.write(
            json.dumps(
                {"status": "error", "http_status": error.status, "message": str(error)},
                ensure_ascii=False,
            )
            + "\n"
        )
        return 1
    except CLIInputError, PathGuardError, ValueError, OSError:
        output_stream.write(
            json.dumps(
                {
                    "status": "error",
                    "message": "Проверьте параметры, закрытый ввод и разрешённые папки.",
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        return 2
    finally:
        if logged_in:
            with contextlib.suppress(Exception):
                client.logout()


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("command", choices=COMMANDS)
    value.add_argument("--server", default="http://127.0.0.1:8765")
    value.add_argument("--username")
    value.add_argument("--credentials-stdin", action="store_true")
    for name in (
        "id",
        "project",
        "environment",
        "plan",
        "user",
        "assignment",
        "name",
        "ref",
        "output",
    ):
        value.add_argument("--" + name)
    value.add_argument("--description")
    value.add_argument(
        "--operation",
        choices=("deploy", "create", "start", "stop", "destroy", "configure", "verify"),
        default="deploy",
    )
    value.add_argument("--role", choices=("administrator", "operator", "observer"))
    value.add_argument("--scope", choices=("all", "project", "environment"), default="project")
    value.add_argument(
        "--class", dest="secret_class", choices=("init_only", "runtime"), default="init_only"
    )
    value.add_argument("--explicit", action="store_true")
    value.add_argument("--data", type=Path)
    value.add_argument("--format", choices=("docx", "xlsx"), default="docx")
    value.add_argument("--limit", type=int, default=100)
    value.add_argument("--allow-root", action="append", default=[])
    return value


def main(argv=None):
    return execute(parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
