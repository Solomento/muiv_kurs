"""Explicitly provision three public teaching accounts through the local HTTP API."""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path
from typing import NamedTuple
from uuid import UUID


class DemoAccount(NamedTuple):
    username: str
    password: str
    role: str


# Public, non-secret teaching fixtures; they are never server defaults.
DEMO_ACCOUNTS = (
    DemoAccount("demo_administrator", "Demo-Admin-2026-Only!", "administrator"),
    DemoAccount("demo_operator", "Demo-Operator-2026-Only!", "operator"),
    DemoAccount("demo_observer", "Demo-Observer-2026-Only!", "observer"),
)
DEMO_PROJECT_NAME = "Учебный проект: три роли"


class DemoPreparationError(Exception):
    """A fixed, safe diagnostic that contains no server response or credential."""


def _collection(value, name_field):
    if not isinstance(value, list) or any(
        not isinstance(row, dict)
        or not isinstance(row.get(name_field), str)
        or not isinstance(row.get("id"), str)
        for row in value
    ):
        raise DemoPreparationError("Сервис вернул неверный список; подготовка остановлена.")
    for row in value:
        UUID(row["id"])
    return value


def prepare_demo_users(api):
    """Preflight all names, then create one project and exactly three scoped users.

    The API commits each request independently. Writes are never retried or rolled
    back by changing accounts; after an uncertain response the operator inspects
    the server state instead of rerunning the command automatically.
    """
    users = _collection(api.request("GET", "/admin/users"), "username")
    existing_names = {row["username"] for row in users}
    if any(account.username in existing_names for account in DEMO_ACCOUNTS):
        raise DemoPreparationError("Учебное имя уже существует; создание не выполнялось.")
    projects = _collection(api.request("GET", "/projects"), "name")
    if any(row["name"] == DEMO_PROJECT_NAME for row in projects):
        raise DemoPreparationError("Учебный проект уже существует; создание не выполнялось.")
    existing_ids = {str(UUID(row["id"])) for row in users}
    project = api.request(
        "POST",
        "/projects",
        {
            "name": DEMO_PROJECT_NAME,
            "description": "Отдельный проект для проверки трёх учебных ролей.",
        },
    )
    project_id = str(UUID(project["id"]))
    if any(project_id == str(UUID(row["id"])) for row in projects):
        raise DemoPreparationError("Сервис не подтвердил новый проект; подготовка остановлена.")
    created = []
    for account in DEMO_ACCOUNTS:
        user = api.request(
            "POST",
            "/admin/users",
            {"op": "create", "username": account.username, "password": account.password},
        )
        user_id = str(UUID(user["id"]))
        if user.get("username") != account.username or user_id in existing_ids:
            raise DemoPreparationError(
                "Сервис не подтвердил новую запись; назначение не выполнялось."
            )
        existing_ids.add(user_id)
        assignment = {
            "user_id": user_id,
            "role_code": account.role,
            "scope_type": "project",
            "project_id": project_id,
        }
        granted = api.request("POST", "/admin/assignments", assignment)
        if not isinstance(granted, dict) or any(
            granted.get(key) != value for key, value in assignment.items()
        ):
            raise DemoPreparationError("Сервис не подтвердил назначение; подготовка остановлена.")
        created.append({"username": account.username, **assignment})
    return {"status": "CREATED", "project_id": project_id, "accounts": created}


def _make_client(base_url):
    source = Path(__file__).resolve().parents[1] / "src"
    if source.is_dir() and str(source) not in sys.path:
        sys.path.insert(0, str(source))
    from authsvc.client.api_client import APIClient

    return APIClient(base_url)


def main(argv=None, *, client_factory=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create",))
    parser.add_argument("--admin-user", required=True, help="Имя действующего администратора")
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    arguments = parser.parse_args(argv)
    api = None
    logged_in = False
    try:
        api = (client_factory or _make_client)(arguments.base_url)
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Пароль действующего администратора: ")
        api.login(arguments.admin_user, password)
        del password
        logged_in = True
        result = prepare_demo_users(api)
        sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        return 0
    except DemoPreparationError as error:
        sys.stderr.write(str(error) + "\n")
        return 1
    except EOFError, KeyboardInterrupt:
        sys.stderr.write("Ввод прерван; подготовка остановлена.\n")
        return 1
    except Exception:
        sys.stderr.write(
            "Подготовка остановлена. Проверьте локальный API и журнал сервиса; "
            "после начала записи возможен неполный набор. Автоматического повтора нет.\n"
        )
        return 1
    finally:
        if logged_in:
            try:
                api.logout()
            except Exception:
                sys.stderr.write("Сервис не подтвердил завершение административной сессии.\n")


if __name__ == "__main__":
    raise SystemExit(main())
