"""Run the real OIDC probe in the existing private service D-Bus session.

Output is restricted to static stage names, exception types and HTTP statuses.
No password, authorization code, token, cookie, form value or URL query is output.
"""

from __future__ import annotations

import argparse
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import authsvc.adapters.iam.oidc_probe as oidc
from authsvc.adapters.iam.admin_client import HTTPTransport
from authsvc.launcher.runtime import build_runtime
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_runs import RunRepo

_STAGES = {
    "OIDC authorization page was not available.": "AUTHORIZATION_PAGE",
    "IAM did not return the supported login form.": "LOGIN_FORM",
    "IAM login form action left the bound origin.": "LOGIN_FORM_ORIGIN",
    "OIDC interactive login did not produce an authorization code.": "LOGIN_CODE_REDIRECT",
    "OIDC callback state or code is invalid.": "CALLBACK_STATE",
    "OIDC login redirect left the bound origin.": "REDIRECT_ORIGIN",
    "OIDC redirect limit exceeded.": "REDIRECT_LIMIT",
    "OIDC code and proof key were refused.": "TOKEN_EXCHANGE",
    "OIDC token response omitted required tokens.": "TOKEN_FIELDS",
    "OIDC provider signature or required identity claims did not verify.": "ID_TOKEN_VERIFY",
    "OIDC identity nonce differs from the authorization request.": "NONCE",
    "OIDC authenticated userinfo does not match the requested user.": "USERINFO",
    "The public client unexpectedly accepted Direct Access Grants.": "DIRECT_GRANT_NEGATIVE",
    "IAM HTTP transport is unavailable.": "HTTP_CONNECTION",
}
_KNOWN_FORMS = {
    "kc-form-login",
    "kc-register-profile-form",
    "kc-update-password-form",
    "kc-totp-settings-form",
    "kc-register-form",
}


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []

    def handle_starttag(self, tag, attrs):
        value = dict(attrs).get("id")
        if tag == "form":
            self.forms.append(value if value in _KNOWN_FORMS else "OTHER_FORM")


class TraceTransport(HTTPTransport):
    def __init__(self, events):
        super().__init__()
        self.events = events

    def request(self, method, url, **kwargs):
        known_cookies = {
            "AUTH_SESSION_ID",
            "AUTH_SESSION_ID_LEGACY",
            "KC_RESTART",
            "KEYCLOAK_IDENTITY",
            "KEYCLOAK_SESSION",
            "KC_AUTH_SESSION_HASH",
        }
        request = Request(url)
        self.cookies.add_cookie_header(request)
        cookie_header = request.get_header("Cookie", "")
        sent_names = {
            part.strip().split("=", 1)[0] for part in cookie_header.split(";") if "=" in part
        }
        jar_flags = {
            cookie.name: cookie.secure for cookie in self.cookies if cookie.name in known_cookies
        }
        response = super().request(method, url, **kwargs)
        path = urlsplit(url).path
        endpoint = next(
            (name for name in ("auth", "token", "userinfo", "certs") if path.endswith("/" + name)),
            "LOGIN_ACTION",
        )
        event = {
            "method": method,
            "endpoint": endpoint,
            "status": response.status,
            "known_cookie_secure_flags": jar_flags,
            "known_cookies_sent": sorted(sent_names & known_cookies),
        }
        if response.status >= 400:
            body = response.body.decode("utf-8", "replace").lower()
            categories = {
                "COOKIE_NOT_FOUND": (
                    "cookie not found",
                    "cookie_not_found",
                    "cookies are disabled",
                ),
                "SESSION_EXPIRED": (
                    "session has expired",
                    "login timeout",
                    "session expired",
                    "authentication expired",
                ),
                "INVALID_CODE": ("invalid code", "invalid_code"),
                "ORIGIN_REFUSED": ("invalid origin", "origin not allowed", "origin is not allowed"),
                "INVALID_REQUEST": ("invalid request", "invalid_request"),
            }
            event["static_error_categories"] = [
                name
                for name, patterns in categories.items()
                if any(pattern in body for pattern in patterns)
            ]
        if endpoint == "LOGIN_ACTION":
            event["origin_header_present"] = "Origin" in kwargs.get("headers", {})
            event["referer_header_present"] = "Referer" in kwargs.get("headers", {})
            event["expected_query_keys_present"] = sorted(
                set(parse_qs(urlsplit(url).query))
                & {"session_code", "execution", "client_id", "tab_id", "client_data"}
            )
        if response.status == 200 and b"<form" in response.body:
            parser = Forms()
            parser.feed(response.body.decode("utf-8", "replace"))
            event["forms"] = parser.forms
        self.events.append(event)
        return response


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    runtime = None
    events = []
    result = {"status": "FAIL", "stage": "RUNTIME_SETUP"}
    try:
        runtime = build_runtime(args.config)

        def load(uow):
            run = RunRepo(uow).get(UUID(args.run))
            env = EnvironmentRepo(uow).get(run.environment_id)
            snapshot = ApprovalRepo(uow).get(run.approval_id).snapshot
            step = next(row for row in snapshot["steps"] if row["adapter_action"] == "iam.verify")
            return env, step["args"]

        env, probe_args = runtime.tx.run_db_tx(load)
        oidc.HTTPTransport = lambda: TraceTransport(events)
        result = {"status": "FAIL", "stage": "OIDC_PROBE"}
        runtime.iam.login_code_pkce(env, probe_args)
        result = {"status": "PASS", "stage": "COMPLETE"}
    except Exception as error:
        result.update(
            stage=_STAGES.get(getattr(error, "message", ""), result["stage"]),
            exception_type=type(error).__name__,
        )
    finally:
        if runtime is not None:
            runtime.close()
    result["http_trace"] = events
    print(json.dumps(result))  # noqa: T201
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
