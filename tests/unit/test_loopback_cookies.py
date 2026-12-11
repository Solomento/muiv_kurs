import http.cookiejar
from urllib.request import Request

import pytest

pytestmark = pytest.mark.unit


def _cookie():
    return http.cookiejar.Cookie(
        version=0,
        name="AUTH_SESSION_ID",
        value="synthetic-private-cookie",
        port=None,
        port_specified=False,
        domain="127.0.0.1",
        domain_specified=False,
        domain_initial_dot=False,
        path="/realms/authsvc/",
        path_specified=True,
        secure=True,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={},
        rfc2109=False,
    )


def test_secure_cookie_is_sent_to_literal_loopback_http_login():
    from authsvc.adapters.iam.admin_client import HTTPTransport

    transport = HTTPTransport()
    transport.cookies.set_cookie(_cookie())
    request = Request("http://127.0.0.1:18080/realms/authsvc/login-actions/authenticate")
    transport.cookies.add_cookie_header(request)
    assert request.has_header("Cookie")


def test_loopback_exception_preserves_domain_and_path_cookie_boundaries():
    from authsvc.adapters.iam.admin_client import HTTPTransport

    transport = HTTPTransport()
    transport.cookies.set_cookie(_cookie())
    for url in (
        "http://localhost:18080/realms/authsvc/login-actions/authenticate",
        "http://example.org/realms/authsvc/login-actions/authenticate",
        "http://127.0.0.1:18080/another-realm/login",
    ):
        request = Request(url)
        transport.cookies.add_cookie_header(request)
        assert not request.has_header("Cookie")
