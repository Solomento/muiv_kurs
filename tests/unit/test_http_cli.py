import ast
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.unit


def test_cli_resume_and_remove_requests_are_explicit_http_routes():
    from authsvc.cli.main import request_spec

    options = SimpleNamespace(id="run-id", plan="plan-id", explicit=True)
    assert request_spec("run-resume", options) == (
        "POST",
        "/plans/plan-id/apply",
        {"resume_of_run_id": "run-id", "explicit": True},
        False,
    )
    assert request_spec(
        "stand-remove", SimpleNamespace(environment="env-id", plan="plan-id", explicit=True)
    ) == ("POST", "/environments/env-id/remove", {"plan_id": "plan-id", "explicit": True}, False)


def test_cli_never_imports_execution_core_or_storage():
    from authsvc.cli import main

    tree = ast.parse(Path(main.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith(
                ("authsvc.core", "authsvc.storage", "authsvc.adapters", "authsvc.runsvc")
            )
        if isinstance(node, ast.Name):
            assert node.id != "Executor"


def test_cli_write_only_secret_and_login_token_do_not_reach_output():
    from authsvc.cli.main import execute

    calls = []

    class Client:
        def login(self, username, password):
            calls.append(("login", username, password))
            return {"token": "private-token"}

        def request(self, method, path, body=None, **kwargs):
            calls.append((method, path, body))
            return {"state": "active", "version": 1}

        def logout(self):
            calls.append(("logout",))

    options = SimpleNamespace(
        command="secret-stage",
        username=None,
        credentials_stdin=True,
        environment="env-id",
        name="pg_password",
        secret_class="init_only",
        server="http://127.0.0.1:8765",
    )
    output = io.StringIO()
    code = execute(
        options,
        client=Client(),
        input_stream=io.StringIO(
            '{"username":"admin","password":"login-private","write_value":"write-private"}\n'
        ),
        output_stream=output,
    )
    assert code == 0
    assert calls[1][2]["value"] == "write-private"
    assert all(
        value not in output.getvalue()
        for value in ("private-token", "login-private", "write-private")
    )
