import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit


def test_http_client_refuses_remote_endpoint():
    from authsvc.client.api_client import APIClient, ClientError

    for url in ("http://example.org:8765", "https://127.0.0.1:8765", "http://127.0.0.1:8765/evil"):
        with pytest.raises(ClientError):
            APIClient(url)


def test_session_token_is_memory_only_and_repr_redacted():
    from authsvc.client.session_store import SessionStore

    store = SessionStore()
    store.set("opaque-token", "later", {"username": "demo"})
    assert store.token == "opaque-token"
    assert "opaque-token" not in repr(store)
    store.clear()
    assert store.token is None

    # Only the session a request or a logout started from is cleared: a login made
    # meanwhile keeps its token, and signing in alone installs nothing.
    store.set("opaque-token", "later", {"username": "demo"})
    assert store.clear_if("older-token") is False
    assert store.token == "opaque-token"
    assert store.clear_if("opaque-token") is True
    assert store.token is None
    import io
    import json
    import urllib.error

    from authsvc.client.api_client import APIClient, ClientError

    client = APIClient("http://127.0.0.1:8765", session=store)
    sent = []

    class Opener:
        def open(self, request, timeout):
            sent.append((request.get_method(), request.full_url.rsplit("/", 1)[-1]))
            sent.append(request.get_header("Authorization"))
            if request.get_method() == "POST" and b'"refused"' not in request.data:
                body = {"token": "new-token", "expires_at": "later", "user": {"username": "b"}}
                return io.BytesIO(json.dumps(body).encode())
            if request.get_method() == "DELETE":
                # Another user signs in while this logout is under way.
                store.set("newer-token", "later", {"username": "b"})
                return io.BytesIO(b"")
            raise urllib.error.HTTPError(request.full_url, 401, "", {}, io.BytesIO(b""))

    client.opener = Opener()
    assert client.authenticate("b", "pw")["token"] == "new-token"
    assert store.token is None
    store.set("old-token", "later", {"username": "a"})
    client.logout()
    assert sent[-1] == "Bearer old-token"
    assert store.token == "newer-token"
    # The sign-in carries no session token, and a refused one keeps the session.
    with pytest.raises(ClientError):
        client.authenticate("refused", "pw")
    assert (sent[-1], store.token) == (None, "newer-token")
    # A logout requested in an earlier session ends that session only.
    client.logout("old-token")
    assert (sent[-1], store.token) == ("Bearer old-token", "newer-token")
    with pytest.raises(ClientError):
        client.request("GET", "/me", token="old-token")
    assert sent[-1] == "Bearer old-token"
    assert store.token == "newer-token"
    with pytest.raises(ClientError):
        client.request("GET", "/me")
    assert store.token is None


def test_path_guard_refuses_symlink_escape(tmp_path):
    from authsvc.client.paths_guard import PathGuardError, resolve_allowed_path

    base = tmp_path / "base"
    base.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (base / "escape").symlink_to(outside, target_is_directory=True)
    with pytest.raises(PathGuardError):
        resolve_allowed_path((base,), base / "escape" / "report.docx")
    assert resolve_allowed_path((base,), base / "report.docx") == base / "report.docx"


def test_import_rejects_secret_values_unknown_fields_and_duplicates(monkeypatch):
    from authsvc.client.import_validation import ImportValidationError, parse_import

    for text in (
        '{"password":"x"}',
        '{"iam_version":"26.8.0","iam_version":"26.8.0"}',
        '{"command":"touch x"}',
    ):
        with pytest.raises(ImportValidationError):
            parse_import(text)

    # Saving F05 after an import keeps what the form does not edit: the imported
    # container variables and the HTTPS port of the saved environment.
    from types import SimpleNamespace

    from authsvc.client.forms import f05_environment_edit as f05

    imported = {
        "id": "env-1",
        "ports": {"keycloak_http": 18080, "postgres": 15432, "keycloak_https": 18443},
        "container_env": {"KC_HOSTNAME": "localhost"},
    }
    fields = {
        "id": "env-1",
        "project_id": "project-1",
        "iam_version": "26.8.0",
        "iam_digest": "sha256:" + "a" * 64,
        "pg_major": "18",
        "pg_digest": "sha256:" + "b" * 64,
        "http_port": "18090",
        "pg_port": "15432",
    }
    sent = []

    class Form:
        app = SimpleNamespace(context={"environment": imported})
        notice = SimpleNamespace(set=lambda _text: None)
        save = f05.Form.save

        def value(self, key):
            return fields[key]

        def integer(self, key):
            return int(fields[key])

        def path_id(self, key):
            return fields[key]

        def request(self, method, path, body=None, *, done=None, binary=False):
            sent.append((method, path, body))

        def saved(self, row):
            raise AssertionError("not called in this test")

    Form().save()
    method, path, body = sent[-1]
    assert (method, path) == ("PATCH", "/environments/env-1")
    assert "container_env" not in body
    assert body["ports"] == {"keycloak_http": 18090, "postgres": 15432, "keycloak_https": 18443}
    # The save names the settings the form showed, so the service can refuse it
    # when they changed meanwhile.
    assert body["expected"] == {
        "ports": imported["ports"],
        "container_env": imported["container_env"],
    }
    # A new environment starts with the two ports of the form and no variables.
    fields["id"] = ""
    Form().save()
    method, path, body = sent[-1]
    assert (method, path) == ("POST", "/projects/project-1/environments")
    assert body["ports"] == {"keycloak_http": 18090, "postgres": 15432}
    assert body["container_env"] == {}
    assert "expected" not in body

    # An import while F05 is open refreshes the form, so a later save without
    # edits sends the imported ports, not the ones shown before the import.
    from authsvc.client.dialogs.import_dialog import ImportDialog

    class Var:
        def __init__(self, value):
            self.text = str(value)

        def set(self, value):
            self.text = str(value)

        def get(self):
            return self.text

    shown = dict(imported, ports={"keycloak_http": 18080, "postgres": 15432})
    app = SimpleNamespace(
        context={"environment": shown}, session=SimpleNamespace(role="operator"), forms={}
    )

    class Open(Form):
        activate = f05.Form.activate

        def __init__(self):
            self.app = app
            self.fields = {key: Var(value) for key, value in fields.items()}
            self.fields.update(id=Var("env-1"), http_port=Var(18080), pg_port=Var(15432))
            self.save_button = SimpleNamespace(state=lambda _flags: None)

        def value(self, key):
            return self.fields[key].get()

        def integer(self, key):
            return int(self.fields[key].get())

        def path_id(self, key):
            return self.fields[key].get()

    form = app.forms["F05"] = Open()
    dialog = SimpleNamespace(app=app, notice=SimpleNamespace(set=lambda _text: None))
    row = dict(imported, ports={"keycloak_http": 19080, "postgres": 16432})
    ImportDialog.display(dialog, row)
    assert app.context["environment"] is row
    form.save()
    assert sent[-1][2]["ports"] == {"keycloak_http": 19080, "postgres": 16432}
    assert sent[-1][2]["expected"]["ports"] == row["ports"]
    # An import answer for another environment changes neither the open form nor
    # the environment opened meanwhile.
    other = {"id": "env-2", "ports": {"keycloak_http": 20080, "postgres": 17432}}
    app.context["environment"] = other
    ImportDialog.display(dialog, dict(row, ports={"keycloak_http": 21080, "postgres": 18432}))
    assert app.context["environment"] is other
    assert form.value("http_port") == "19080"
    # The answer of a closed window is dropped, so the import window stays open
    # until the service has answered; afterwards it closes as usual.
    closed = []
    waiting = SimpleNamespace(
        app=SimpleNamespace(busy=lambda _source: True),
        notice=Var(""),
        destroy=lambda: closed.append(True),
    )
    ImportDialog.close(waiting)
    assert closed == []
    assert "Дождитесь ответа сервиса" in waiting.notice.get()
    waiting.app.busy = lambda _source: False
    ImportDialog.close(waiting)
    assert closed == [True]
    # The application reports a request as pending until its answer is drained.
    from authsvc.client.app import ClientApp

    source = object()
    assert ClientApp.busy(SimpleNamespace(_busy={id(source)}), source) is True
    assert ClientApp.busy(SimpleNamespace(_busy=set()), source) is False

    # The import window belongs to the session. Logout and a new login close the
    # forms and dialogs of the ended session and drop the answers it still awaits,
    # so an answer authorized for one user never reaches the next user's session.
    import queue

    from authsvc.client.dialogs import import_dialog

    monkeypatch.setattr(import_dialog, "ImportDialog", lambda _app, env: ("import", env))
    owner = SimpleNamespace(app=SimpleNamespace(dialogs=[]), value=lambda _key: "env-1")
    f05.Form.import_json(owner)
    assert owner.app.dialogs == [("import", "env-1")]
    closed = []

    def window(name):
        return SimpleNamespace(
            winfo_exists=lambda: name not in closed, destroy=lambda: closed.append(name)
        )

    ended = SimpleNamespace(
        _generation=3,
        _busy={id(source)},
        forms={"F05": window("F05")},
        dialogs=[window("import")],
        context={"environment": row},
        current_form="F05",
    )
    ClientApp._end_session(ended)
    assert closed == ["F05", "import"]
    assert (ended.forms, ended.dialogs, ended.context, ended.current_form) == ({}, [], {}, None)
    assert (ended._generation, ended._busy) == (4, set())
    delivered = []
    late = SimpleNamespace(winfo_exists=lambda: True, buttons=[], notice=Var(""))
    ended._closed, ended._queue, ended._drain = False, queue.Queue(), None
    ended.root = SimpleNamespace(after=lambda *_args: None)
    ended.status = Var("")
    ended.invoke = lambda _source, command: command()
    ended._queue.put((3, late, delivered.append, {"id": "env-1"}, None))
    ClientApp._drain(ended)
    assert delivered == []
    ended._queue.put((4, late, delivered.append, {"id": "env-2"}, None))
    ClientApp._drain(ended)
    assert delivered == [{"id": "env-2"}]
    steps = []
    switching = SimpleNamespace(
        session=SimpleNamespace(
            clear=lambda: steps.append("clear"),
            set=lambda token, _expires, who: steps.append(("set", token, who["username"])),
        ),
        _end_session=lambda: steps.append("end"),
        rebuild_navigation=lambda: None,
        show=lambda _form: None,
        status=Var(""),
    )
    ClientApp._logged_out(switching, True)
    signed_in = {"token": "second-token", "expires_at": "later", "user": {"username": "x"}}
    ClientApp._logged_in(switching, (signed_in, {"username": "second"}))
    assert steps == ["clear", "end", ("set", "second-token", "second"), "end"]
    # Signing in reads the principal with the new token without installing it: if
    # the second stage fails, no token is left; logout clears nothing by itself.
    from authsvc.client.api_client import ClientError

    calls = []
    denied = []

    def me(method, path, body=None, *, token=None):
        calls.append((method, path, token))
        if denied:
            raise ClientError("Недостаточно прав для этой операции.", 403)
        return {"username": "second"}

    jobs = []
    signing = SimpleNamespace(
        forms={"F01": object()},
        api=SimpleNamespace(authenticate=lambda _user, _password: signed_in, request=me),
        session=SimpleNamespace(),
        background=lambda _source, work, done: jobs.append((work, done)),
        _logged_in="installs",
    )
    ClientApp.login(signing, "second", "pw")
    work, done = jobs[-1]
    assert done == "installs"
    assert work() == (signed_in, {"username": "second"})
    assert calls == [("GET", "/me", "second-token")]
    denied.append(True)
    with pytest.raises(ClientError):
        work()
    assert vars(signing.session) == {}

    ended_tokens = []

    def refused(token):
        ended_tokens.append(token)
        raise ClientError("Сервис недоступен.")

    signing.api.logout = refused
    signing.current_form = "F01"
    signing._logged_out = "ends"
    # Requests and logout take the token of the session they were made in, even if
    # their worker starts only after another login.
    asked = []

    def ask(method, path, body=None, *, binary=False, token=None):
        asked.append((method, path, token))

    signing.api.request = ask
    for current, later in (("token-a", "token-b"), (None, "token-c")):
        signing.session.token = current
        ClientApp.logout(signing)
        ClientApp.request(signing, None, "POST", "/projects", {"name": "x"}, done="shown")
        signing.session.token = later
        (logout_work, logout_done), (request_work, shown) = jobs[-2:]
        assert (logout_work(), logout_done, shown) == (False, "ends", "shown")
        request_work()
    assert ended_tokens == ["token-a", ""]
    assert asked == [("POST", "/projects", "token-a"), ("POST", "/projects", "")]
    assert vars(signing.session) == {"token": "token-c"}
    # A 401 ends the session's windows unless it answers the login form itself.
    login_form = SimpleNamespace(winfo_exists=lambda: True, buttons=[], notice=Var(""))
    other_form = SimpleNamespace(winfo_exists=lambda: True, buttons=[], notice=Var(""))
    expired = []
    ended._queue = queue.Queue()
    ended.forms = {"F01": login_form}
    ended.session = SimpleNamespace(token=None)
    ended._end_session = lambda: expired.append("end")
    ended.rebuild_navigation = lambda: None
    ended.show = lambda form: expired.append(form)
    for source in (login_form, other_form):
        ended._queue.put((4, source, None, None, ClientError("Сессия завершена.", 401)))
        ClientApp._drain(ended)
    assert expired == ["F01", "end", "F01"]
    # The connection check keeps a 401 of an ended session for that common path.
    from authsvc.client.forms import f06_connections_settings as f06

    sent = []

    def expired_help(method, path, body=None, *, token=None):
        sent.append((method, path, token))
        raise ClientError("Сессия завершена. Войдите снова.", 401)

    checks = []
    checking = SimpleNamespace(
        display=None,
        app=SimpleNamespace(
            session=SimpleNamespace(token=None),
            api=SimpleNamespace(request=expired_help),
            background=lambda _source, work, _done: checks.append(work),
        ),
    )
    f06.Form.check(checking)
    assert checks[-1]() == {"соединение": "Сервис доступен. Требуется вход."}
    checking.app.session.token = "ended-token"
    f06.Form.check(checking)
    with pytest.raises(ClientError):
        checks[-1]()
    assert sent == [("GET", "/help", ""), ("GET", "/help", "ended-token")]


def test_menu_hides_admin_for_observer_and_operator():
    from authsvc.client.menu import menu_groups

    assert len(menu_groups("observer")) == 5
    assert len(menu_groups("operator")) == 5
    assert len(menu_groups("administrator")) == 6


def test_client_has_no_core_storage_or_adapter_imports():
    root = Path(__file__).parents[2] / "src/authsvc/client"
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith(
                    (
                        "authsvc.core",
                        "authsvc.storage",
                        "authsvc.adapters",
                        "authsvc.auth",
                        "authsvc.runsvc",
                    )
                )


def test_approval_response_keeps_plan_id_for_apply_route():
    from authsvc.client.presentation import plan_identity

    assert plan_identity(
        {"id": "approval-id", "plan_id": "plan-id", "snapshot_sha256": "hash"}
    ) == ("plan-id", "approved")
    assert plan_identity({"id": "plan-id", "state": "validated"}) == ("plan-id", "validated")


def test_resume_asks_before_confirming_a_removal_plan(monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4

    from authsvc.client.forms import f09_run_control as f09

    plan_a, run_a, plan_b, run_b = (str(uuid4()) for _ in range(4))
    # The plan is typed in upper case; the service answers with the canonical id.
    typed = {"plan_id": plan_a.upper(), "run_id": run_a}
    fields = dict(typed)
    answers, asked, sent, notices = [], [], [], []

    def askyesno(title, message, parent=None):
        asked.append(title)
        return answers.pop(0)

    class Form:
        app = SimpleNamespace(root=None)
        notice = SimpleNamespace(set=notices.append)
        resume = f09.Form.resume
        resume_plan = f09.Form.resume_plan

        def submitted(self, row):
            raise AssertionError("not called in this test")

        def value(self, key):
            return fields[key]

        def request(self, method, path, body=None, *, done=None, binary=False):
            sent.append((method, path, body, done))

    monkeypatch.setattr(f09, "messagebox", SimpleNamespace(askyesno=askyesno))
    form = Form()
    removal = {"id": plan_a, "steps": [{"seq": 1, "adapter_action": "stand.destroy"}]}

    def click():
        fields.update(typed)
        form.resume()
        method, path, _body, done = sent[-1]
        assert (method, path) == ("GET", "/plans/" + plan_a.upper())
        return done

    # The fields change while the plan is being read: the answer about plan A
    # must not confirm a request for another plan or another run.
    for changed in ({"plan_id": plan_b, "run_id": run_b}, {"run_id": run_b}):
        done = click()
        fields.update(changed)
        done(removal)
    # A reply about another plan is not taken for the plan that was clicked.
    click()(dict(removal, id=plan_b))
    assert asked == []
    assert [method for method, *_ in sent] == ["GET", "GET", "GET"]
    assert len(notices) == 3

    answers.append(False)
    click()(removal)
    assert asked == ["Удаление среды"]
    assert sent[-1][0] == "GET"

    answers.append(True)
    click()(removal)
    method, path, body, done = sent[-1]
    assert (method, path, body) == (
        "POST",
        "/plans/" + plan_a.upper() + "/apply",
        {"resume_of_run_id": run_a, "explicit": True},
    )
    assert done == form.submitted

    click()({"id": plan_a, "steps": [{"seq": 1, "adapter_action": "stand.start"}]})
    assert len(asked) == 2
    assert sent[-1][2] == {"resume_of_run_id": run_a, "explicit": False}
