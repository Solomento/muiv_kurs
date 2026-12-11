import importlib.util
import io
import warnings
from pathlib import Path
from uuid import UUID

import pytest

pytestmark = pytest.mark.unit


def module():
    path = Path(__file__).resolve().parents[2] / "tools/prepare_demo_users.py"
    spec = importlib.util.spec_from_file_location("prepare_demo_users", path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


class API:
    def __init__(self, users=None, projects=None, fail_username=None):
        self.users = users or [{"id": str(UUID(int=1)), "username": "existing_admin"}]
        self.projects = projects or []
        self.fail_username = fail_username
        self.calls = []

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "GET":
            return self.users if path == "/admin/users" else self.projects
        if path == "/projects":
            return {"id": str(UUID(int=20)), **body}
        if path == "/admin/users":
            if body["username"] == self.fail_username:
                raise OSError("Untrusted failure might include private information.")
            return {"id": str(UUID(int=100 + len(self.calls))), "username": body["username"]}
        if path == "/admin/assignments":
            return {"id": str(UUID(int=200 + len(self.calls))), **body}
        raise AssertionError((method, path))

    def login(self, username, password):
        self.calls.append(("LOGIN", username, password))
        return {"token": "private-token-not-for-output"}

    def logout(self):
        self.calls.append(("LOGOUT",))


def test_contract_creates_three_new_users_and_project_scoped_roles_only():
    command = module()
    api = API()
    result = command.prepare_demo_users(api)
    assert api.calls[:2] == [("GET", "/admin/users", None), ("GET", "/projects", None)]
    writes = api.calls[2:]
    assert len(writes) == 7
    assert writes[0][:2] == ("POST", "/projects")
    users = [body for method, path, body in writes if path == "/admin/users"]
    assert users == [
        {"op": "create", "username": row.username, "password": row.password}
        for row in command.DEMO_ACCOUNTS
    ]
    grants = [body for method, path, body in writes if path == "/admin/assignments"]
    assert [row["role_code"] for row in grants] == ["administrator", "operator", "observer"]
    assert all(row["scope_type"] == "project" for row in grants)
    assert all(row["project_id"] == str(UUID(int=20)) for row in grants)
    assert all(row["user_id"] != str(UUID(int=1)) for row in grants)
    assert all(method == "POST" for method, _, _ in writes)
    assert len(result["accounts"]) == 3
    assert "password" not in str(result)


@pytest.mark.parametrize("index", [0, 1, 2])
def test_any_existing_demo_name_refuses_before_project_or_user_mutation(index):
    command = module()
    existing = {"id": str(UUID(int=2)), "username": command.DEMO_ACCOUNTS[index].username}
    api = API(users=[existing])
    with pytest.raises(command.DemoPreparationError, match="уже существует"):
        command.prepare_demo_users(api)
    assert all(call[0] == "GET" for call in api.calls)


def test_existing_demo_project_is_not_reused_or_modified():
    command = module()
    api = API(projects=[{"id": str(UUID(int=2)), "name": command.DEMO_PROJECT_NAME}])
    with pytest.raises(command.DemoPreparationError, match="проект уже существует"):
        command.prepare_demo_users(api)
    assert all(call[0] == "GET" for call in api.calls)


def test_failed_write_is_not_retried_and_existing_accounts_are_not_reset():
    command = module()
    api = API(fail_username=command.DEMO_ACCOUNTS[1].username)
    with pytest.raises(OSError, match="Untrusted failure"):
        command.prepare_demo_users(api)
    assert api.calls[-1][2]["username"] == command.DEMO_ACCOUNTS[1].username
    assert sum(path == "/admin/users" and method == "POST" for method, path, _ in api.calls) == 2
    assert not any(method in {"PATCH", "DELETE"} for method, _, _ in api.calls)
    assert not any((body or {}).get("op") in {"password", "enable"} for _, _, body in api.calls)


def test_cli_reads_admin_password_via_getpass_and_logs_out_without_printing_it(monkeypatch):
    command = module()
    api = API()
    output, error = io.StringIO(), io.StringIO()
    prompts = []
    monkeypatch.setattr(command.sys, "stdout", output)
    monkeypatch.setattr(command.sys, "stderr", error)
    monkeypatch.setattr(
        command, "getpass", lambda prompt: prompts.append(prompt) or "private-admin"
    )
    result = command.main(
        ["create", "--admin-user", "existing_admin"], client_factory=lambda _: api
    )
    assert result == 0
    assert len(prompts) == 1
    assert api.calls[0] == ("LOGIN", "existing_admin", "private-admin")
    assert api.calls[-1] == ("LOGOUT",)
    assert "private-admin" not in output.getvalue() + error.getvalue()
    assert "private-token-not-for-output" not in output.getvalue() + error.getvalue()


def test_cli_reports_failure_without_echoing_server_exception_or_credentials(monkeypatch):
    command = module()
    api = API(fail_username=command.DEMO_ACCOUNTS[1].username)
    output, error = io.StringIO(), io.StringIO()
    monkeypatch.setattr(command.sys, "stdout", output)
    monkeypatch.setattr(command.sys, "stderr", error)
    monkeypatch.setattr(command, "getpass", lambda _: "private-admin")
    assert (
        command.main(["create", "--admin-user", "existing_admin"], client_factory=lambda _: api)
        == 1
    )
    assert "private" not in output.getvalue() + error.getvalue()
    assert "Untrusted failure" not in output.getvalue() + error.getvalue()
    assert api.calls[-1] == ("LOGOUT",)


def test_public_fixtures_cover_three_roles_with_long_passwords():
    command = module()
    assert {account.role for account in command.DEMO_ACCOUNTS} == {
        "administrator",
        "operator",
        "observer",
    }
    for account in command.DEMO_ACCOUNTS:
        assert len(account.password) >= 15


def test_getpass_without_hidden_input_refuses_before_authentication(monkeypatch):
    command = module()
    api = API()
    output, error = io.StringIO(), io.StringIO()
    monkeypatch.setattr(command.sys, "stdout", output)
    monkeypatch.setattr(command.sys, "stderr", error)

    def unavailable(_prompt):
        warnings.warn("Unsafe fallback must not run", command.GetPassWarning, stacklevel=1)
        raise AssertionError("getpass continued after its warning")

    monkeypatch.setattr(command, "getpass", unavailable)
    assert (
        command.main(["create", "--admin-user", "existing_admin"], client_factory=lambda _: api)
        == 1
    )
    assert api.calls == []
    assert "Unsafe fallback" not in output.getvalue() + error.getvalue()
