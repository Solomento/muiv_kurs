"""Bound loopback HTTP transport and Keycloak 26.8 Admin API client.

Primary reference: https://www.keycloak.org/docs-api/26.8.0/rest-api/index.html
Remote error bodies and auth material never escape this adapter.
"""

from __future__ import annotations

import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from authsvc.core.errors import AuthSvcError, ConfigError


class _LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Match browser localhost secure-context behavior for this bound HTTP probe.

    The transport itself permits only explicit 127.0.0.1 HTTP endpoints.
    Domain, expiry and path checks remain the standard CookieJar checks.
    """

    def return_ok_secure(self, cookie, request):
        target = urllib.parse.urlsplit(request.get_full_url())
        if cookie.secure and target.scheme == "http" and target.hostname == "127.0.0.1":
            return True
        return super().return_ok_secure(cookie, request)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


@dataclass(frozen=True, slots=True)
class HTTPResult:
    status: int
    headers: dict
    body: bytes

    def json(self):
        try:
            return json.loads(self.body) if self.body else None
        except ValueError, UnicodeError:
            raise AuthSvcError("IAM returned malformed JSON.") from None


class HTTPTransport:
    def __init__(self, timeout_s=10):
        self.timeout_s = timeout_s
        self.cookies = http.cookiejar.CookieJar(policy=_LoopbackCookiePolicy())
        self.opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )

    def request(self, method, url, *, headers=None, json_body=None, form=None):
        parsed = urllib.parse.urlsplit(url)
        try:
            port = parsed.port
        except ValueError:
            raise ConfigError("IAM HTTP endpoint port is invalid.") from None
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or not port
            or parsed.username
            or parsed.password
        ):
            raise ConfigError("IAM transport is restricted to an explicit loopback HTTP endpoint.")
        request_headers = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body, separators=(",", ":")).encode()
            request_headers["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form).encode()
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
        try:
            response = self.opener.open(request, timeout=self.timeout_s)
        except urllib.error.HTTPError as exc:
            response = exc
        except OSError, ValueError:
            raise AuthSvcError("IAM HTTP transport is unavailable.") from None
        with response:
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise AuthSvcError("IAM response exceeds the accepted limit.")
            return HTTPResult(response.code, dict(response.headers.items()), raw)


class AdminClient:
    def __init__(self, base_url, token, transport=None, cancel=None):
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.transport = transport or HTTPTransport()
        self.cancel = cancel

    def request(self, method, path, body=None, *, allowed=(200, 201, 204)):
        if method not in ("GET", "HEAD") and self.cancel is not None:
            self.cancel.before_effect()
            # From here the request may change the IAM state.
            started = getattr(self.cancel, "effect_started", None)
            if started is not None:
                started()
        result = self.transport.request(
            method,
            self.base_url + path,
            headers={"Authorization": "Bearer " + self._token},
            json_body=body,
        )
        if result.status not in allowed:
            raise AuthSvcError("IAM Admin API refused the managed operation.")
        return result.json()


def token_request(transport, base_url, realm, form):
    result = transport.request(
        "POST",
        base_url
        + "/realms/"
        + urllib.parse.quote(realm, safe="")
        + "/protocol/openid-connect/token",
        form=form,
    )
    if result.status != 200:
        raise AuthSvcError("IAM credentials were refused.")
    token = result.json().get("access_token")
    if not isinstance(token, str) or not token:
        raise AuthSvcError("IAM token response is incomplete.")
    return token
