import pytest

from authsvc.core.errors import ConfigError

pytestmark = pytest.mark.unit


def test_pkce_rfc7636_s256_vector():
    from authsvc.adapters.iam.pkce import challenge_s256

    assert (
        challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


def test_desired_client_is_public_pkce_and_password_grant_disabled():
    from authsvc.adapters.iam.diff import desired_configuration

    desired = desired_configuration({})
    assert desired["client"]["publicClient"] is True
    assert desired["client"]["directAccessGrantsEnabled"] is False
    assert desired["client"]["attributes"]["pkce.code.challenge.method"] == "S256"
    with pytest.raises(ConfigError):
        desired_configuration({"redirect_uri": "https://evil.example/cb"})


def test_managed_diff_ignores_server_internal_metadata():
    from authsvc.adapters.iam.diff import managed_diff

    assert managed_diff({"enabled": True}, {"enabled": True, "id": "internal"}) == {}
    assert managed_diff({"enabled": True}, {"enabled": False}) == {
        "enabled": {"desired": True, "actual": False}
    }


def test_login_form_cannot_send_password_to_other_origin():
    from authsvc.adapters.iam.form_login import login_form

    html = (
        '<form id="kc-form-login" action="https://evil.example">'
        '<input name="credentialId" value=""></form>'
    )
    with pytest.raises(ConfigError):
        login_form(html, "http://127.0.0.1:18080/auth")


def test_probe_client_and_user_are_disjoint_from_working_identity():
    from authsvc.adapters.iam.diff import desired_configuration

    desired = desired_configuration({})
    assert desired["probe_client"]["clientId"] == "authsvc-probe"
    assert desired["probe_client"]["clientId"] != desired["client"]["clientId"]
    assert desired["probe_user"]["username"] != desired["user"]["username"]
    assert desired["probe_client"]["directAccessGrantsEnabled"] is False


def test_failed_readiness_keeps_separate_safe_layer_diagnostics():
    from authsvc.adapters.iam.readiness import ReadinessReport, require_ready
    from authsvc.core.errors import AuthSvcError

    with pytest.raises(AuthSvcError) as caught:
        require_ready(ReadinessReport(True, False, False, False).to_dict())
    assert caught.value.diagnostics == (
        "DB_NOT_READY",
        "IAM_HEALTH_NOT_READY",
        "FUNCTIONAL_LOGIN_NOT_READY",
    )


def test_foreign_health_endpoint_cannot_trigger_login_when_owned_process_is_stopped(monkeypatch):
    from types import SimpleNamespace

    from authsvc.adapters.iam.admin_client import HTTPResult
    from authsvc.adapters.iam.service import IAMAdapter

    deployment = SimpleNamespace(
        probe_state=lambda env: {
            "consistent": True,
            "state": "stopped",
            "process": False,
            "db": False,
        }
    )
    transport = SimpleNamespace(
        request=lambda *args, **kwargs: HTTPResult(200, {}, b'{"status":"UP"}')
    )
    adapter = IAMAdapter(secret_backend=object(), deployment=deployment, transport=transport)
    calls = []
    monkeypatch.setattr(
        adapter,
        "login_code_pkce",
        lambda *args: calls.append("secret-login") or {"functional_login": True},
    )
    result = adapter.probe_state(SimpleNamespace(ports={"keycloak_http": 18080}), {})
    assert calls == []
    assert result["functional_login"] is False
