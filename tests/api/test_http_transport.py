import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.auth.permissions import PermissionService
from authsvc.auth.sessions import AuthRateLimited
from authsvc.storage.repo_assignments import AssignmentRow

pytestmark = pytest.mark.api


@pytest.fixture
def app(monkeypatch):
    import authsvc.api.router as mod

    project_id, env_id, user_id = uuid4(), uuid4(), uuid4()
    assignment = AssignmentRow(
        uuid4(),
        user_id,
        2,
        "operator",
        "environment",
        project_id,
        env_id,
        datetime(2026, 11, 5, tzinfo=UTC),
    )
    principal = SimpleNamespace(
        user_id=user_id,
        username="operator",
        session_id=uuid4(),
        assignments=(assignment,),
        expires_at=datetime(2026, 11, 5, tzinfo=UTC) + timedelta(hours=8),
    )

    class Auth:
        permissions = PermissionService()
        clock = SimpleNamespace(now=lambda: datetime(2026, 11, 5, tzinfo=UTC))

        def execute(self, token, action, scope, callback):
            assert token == "unit-session"
            uow = SimpleNamespace(session=None)
            resolved = scope(uow, principal) if callable(scope) else scope
            self.permissions.require(principal, action, resolved)
            return callback(uow, principal)

        def session(self, token, touch=True):
            assert token == "unit-session"
            return principal

        def login(self, username, password, remote_ip="127.0.0.1"):
            if username == "limited":
                raise AuthRateLimited("Login admission limit reached.")
            return SimpleNamespace(
                token="unit-session",
                expires_at=principal.expires_at,
                user={"id": str(user_id), "username": username},
            )

    project = SimpleNamespace(id=project_id, name="P", description=None)
    env = SimpleNamespace(id=env_id, project_id=project_id)
    run = SimpleNamespace(id=uuid4(), environment_id=env_id, submitted_by_user_id=uuid4())
    monkeypatch.setattr(mod, "ProjectRepo", lambda uow: SimpleNamespace(get=lambda uid: project))
    monkeypatch.setattr(
        mod,
        "EnvironmentRepo",
        lambda uow: SimpleNamespace(
            get=lambda uid: env if uid == env_id else SimpleNamespace(id=uid, project_id=uuid4())
        ),
    )
    monkeypatch.setattr(mod, "RunRepo", lambda uow: SimpleNamespace(get=lambda uid: run))
    instance = mod.APIApp(None, Auth(), None, None, None, None, None, None)
    return instance, project_id, env_id, run


def request(app, method, path, body=None, **headers):
    raw = b"" if body is None else json.dumps(body).encode()
    return app.handle(
        method,
        path,
        {
            "Host": "localhost:8088",
            "Authorization": "Bearer unit-session",
            "Content-Type": "application/json",
            **headers,
        },
        raw,
    )


def test_login_host_contenttype_size_rate_and_cookie_contract(app):
    api, _project_id, _env_id, _run = app
    assert (
        request(api, "POST", "/api/v1/auth/login", {"username": "operator", "password": "x"}).status
        == 200
    )
    assert (
        request(api, "POST", "/api/v1/auth/login", {"username": "limited", "password": "x"}).status
        == 429
    )
    assert request(api, "POST", "/api/v1/auth/login", {}, Host="evil.example").status == 403
    assert (
        request(api, "POST", "/api/v1/auth/login", {}, **{"Content-Type": "text/plain"}).status
        == 415
    )
    response = api.handle(
        "POST",
        "/api/v1/auth/login",
        {"Host": "localhost", "Content-Type": "application/json"},
        b"X" * 16385,
    )
    assert response.status == 413
    assert (
        request(
            api, "GET", "/api/v1/projects", Authorization="", Cookie="token=unit-session"
        ).status
        == 401
    )
    assert request(api, "GET", "/api/v1/unknown").status == 403


def test_operator_projectpatch_crossenv_cancelother_and_audit_crossproject_denied(app):
    api, project_id, _env_id, run = app
    assert request(api, "PATCH", f"/api/v1/projects/{project_id}", {"name": "change"}).status == 403
    assert (
        request(api, "PATCH", f"/api/v1/environments/{uuid4()}", {"container_env": {}}).status
        == 403
    )
    assert request(api, "POST", f"/api/v1/runs/{run.id}/cancel", {}).status == 403
    assert request(api, "GET", f"/api/v1/audit?project_id={uuid4()}").status == 403


def test_transport_errors_do_not_echo_request_secrets(app):
    api, _project_id, _env_id, _run = app
    response = api.handle(
        "POST",
        "/api/v1/auth/login",
        {"Host": "localhost", "Content-Type": "application/json"},
        b'{"password":"planted-private-value",broken',
    )
    assert response.status == 400
    assert "planted-private-value" not in json.dumps(response.data)
    assert not any(key.lower().startswith("access-control-") for key in response.headers)


def test_nonloopback_bind_refused():
    from authsvc.api.server import create_server
    from authsvc.core.errors import ConfigError

    with pytest.raises(ConfigError):
        create_server(None, host="0.0.0.0", port=8088)


def test_sql_environment_ports_keep_accepted_numeric_storage_contract(app, monkeypatch):
    import authsvc.api.router as mod

    api, project_id, env_id, _run = app
    env = SimpleNamespace(
        id=env_id,
        project_id=project_id,
        iam_version="26.8.0",
        pg_major=18,
        iam_digest="sha256:" + "a" * 64,
        pg_digest="sha256:" + "b" * 64,
        ports={"keycloak_http": 8180, "postgres": 5433},
        container_env={},
        active_run_id=None,
        removed_at=None,
        quarantined=False,
    )
    # The row read before the workflow lock may be stale; the locked row is current.
    stale = SimpleNamespace(**vars(env))
    manifests = []
    statements = []
    session = SimpleNamespace(execute=lambda statement: statements.append(statement))
    monkeypatch.setattr(
        mod,
        "EnvironmentRepo",
        lambda uow: SimpleNamespace(get=lambda uid: stale, lock_environment=lambda uid: env),
    )
    monkeypatch.setattr(
        mod,
        "OwnershipManifestRepo",
        lambda uow: SimpleNamespace(get_latest=lambda uid: manifests[-1] if manifests else None),
    )
    monkeypatch.setattr(mod, "lock_environment_workflow", lambda *args: None)
    monkeypatch.setattr(api, "_invalidate_approvals", lambda *args: None)
    monkeypatch.setattr(api, "_audit", lambda *args, **kwargs: None)
    principal = api.auth.session("unit-session")

    def execute(token, action, scope, callback):
        uow = SimpleNamespace(session=session)
        api.auth.permissions.require(principal, action, scope(uow, principal))
        return callback(uow, principal)

    monkeypatch.setattr(api.auth, "execute", execute)
    api._environment_write(
        "unit-session",
        "PATCH",
        env_id,
        {"ports": {"keycloak_http": {"host": "127.0.0.1", "port": 8280}, "postgres": 5533}},
    )
    values = statements[-1].compile().params
    assert values["ports"] == {"keycloak_http": 8280, "postgres": 5533}

    # A request that waited for the workflow lock merges its change into the
    # settings saved meanwhile instead of writing back the ports it read before.
    env.ports = {"keycloak_http": 8280, "postgres": 5533}
    api._environment_write(
        "unit-session", "PATCH", env_id, {"container_env": {"KC_HOSTNAME": "localhost"}}
    )
    values = statements[-1].compile().params
    assert values["ports"] == {"keycloak_http": 8280, "postgres": 5533}
    assert values["container_env"] == {"KC_HOSTNAME": "localhost"}

    # Settings of an environment occupied by a run, quarantined or already removed
    # stay as they are, and so do those of a created stand, which keeps its ports.
    from authsvc.api.middleware import RequestError

    for field, value in (
        ("active_run_id", env_id),
        ("removed_at", "2026-11-08"),
        ("quarantined", True),
        ("manifest", object()),
    ):
        statements.clear()
        if field == "manifest":
            manifests.append(value)
        else:
            setattr(env, field, value)
        with pytest.raises(RequestError) as refused:
            api._environment_write("unit-session", "PATCH", env_id, {"ports": {"postgres": 5633}})
        assert refused.value.status == 409
        assert statements == []
        if field == "manifest":
            manifests.clear()
        else:
            setattr(env, field, False if field == "quarantined" else None)

    # A save based on settings that changed after the client read them (an import
    # whose answer was lost, for example) is refused; a save based on the saved
    # settings passes, whichever form of a port binding the client sends back.
    statements.clear()
    read_before = {"ports": {"keycloak_http": 8180, "postgres": 5433}, "container_env": {}}
    for expected in (read_before, {"container_env": {"KC_HOSTNAME": "localhost"}}):
        with pytest.raises(RequestError) as refused:
            api._environment_write(
                "unit-session",
                "PATCH",
                env_id,
                {"ports": {"keycloak_http": 8180, "postgres": 5433}, "expected": expected},
            )
        assert refused.value.status == 409
        assert statements == []
    with pytest.raises(RequestError) as refused:
        api._environment_write("unit-session", "PATCH", env_id, {"expected": {"ports": []}})
    assert refused.value.status == 400
    shown = {
        "ports": {"keycloak_http": {"host": "127.0.0.1", "port": 8280}, "postgres": 5533},
        "container_env": {},
    }
    api._environment_write(
        "unit-session",
        "PATCH",
        env_id,
        {"ports": {"keycloak_http": 8380, "postgres": 5533}, "expected": shown},
    )
    assert statements[-1].compile().params["ports"] == {"keycloak_http": 8380, "postgres": 5533}


def test_environment_import_error_keeps_the_validator_code(app, monkeypatch):
    from pathlib import Path

    from authsvc.core.errors import ConfigError

    api, project_id, _env_id, _run = app
    pins_path = Path(__file__).resolve().parents[2] / "config" / "accepted-pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    api.deployment = SimpleNamespace(pins=pins)
    monkeypatch.setattr(api.auth, "execute", lambda token, action, scope, callback: None)
    iam = pins["iam"]["26.8.0"]
    postgres = pins["postgres"]["18"]
    body = {
        "iam_version": "26.8.0",
        "iam_digest": iam["linux_amd64_manifest_digest"],
        "pg_major": 18,
        "pg_digest": postgres["index_digest"],
        "ports": {"keycloak_http": 18080, "postgres": 15432},
    }
    with pytest.raises(ConfigError) as caught:
        api._create_environment("unit-session", project_id, body)
    assert caught.value.message.startswith("CFG-2012 iam_digest:")
    assert caught.value.to_payload()["error_code"] == "CFG-1001"


def test_apply_never_turns_a_blank_or_malformed_resume_into_a_first_run(app):
    api, _project_id, _env_id, _run = app
    calls = []
    api.planner = SimpleNamespace(
        submit_plan=lambda token, plan_id, explicit=False: calls.append("submit") or {},
        resume_plan=lambda token, plan_id, run_id, explicit=False: calls.append(run_id) or {},
    )
    path = f"/api/v1/plans/{uuid4()}/apply"
    # F09 sends the run field as typed; a continuation must name a valid run.
    for value in ("", None, False, "run-1"):
        response = request(api, "POST", path, {"resume_of_run_id": value, "explicit": True})
        assert response.status == 400
    assert calls == []
    run_id = uuid4()
    assert request(api, "POST", path, {"resume_of_run_id": str(run_id)}).status == 200
    assert request(api, "POST", path, {"explicit": False}).status == 200
    assert calls == [run_id, "submit"]
