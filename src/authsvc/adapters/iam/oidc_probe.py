"""Actual authorization code plus PKCE S256 through the real HTML login form."""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

from authsvc.adapters.iam.admin_client import HTTPTransport
from authsvc.adapters.iam.form_login import login_form
from authsvc.adapters.iam.pkce import challenge_s256, new_verifier
from authsvc.core.errors import AuthSvcError, ConfigError


def probe_authorization_code(
    base_url,
    realm,
    client_id,
    redirect_uri,
    username,
    password,
    *,
    transport=None,
    working_client_id=None,
):
    transport = transport or HTTPTransport()
    verifier = new_verifier()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    realm_path = "/realms/" + quote(realm, safe="") + "/protocol/openid-connect"
    auth = (
        base_url
        + realm_path
        + "/auth?"
        + urlencode(
            {
                "client_id": client_id,
                "response_type": "code",
                "scope": "openid profile",
                "redirect_uri": redirect_uri,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge_s256(verifier),
                "code_challenge_method": "S256",
                "prompt": "login",
            }
        )
    )
    result = transport.request("GET", auth)
    if result.status != 200:
        raise AuthSvcError("OIDC authorization page was not available.")
    action, hidden = login_form(result.body.decode("utf-8"), auth)
    hidden.update(username=username, password=password, credentialId="")
    result = transport.request("POST", action, form=hidden)
    # Follow only same-origin intermediate redirects; capture the actual loopback callback.
    for _ in range(8):
        if result.status not in (302, 303):
            raise AuthSvcError("OIDC interactive login did not produce an authorization code.")
        location = result.headers.get("Location", result.headers.get("location", ""))
        target = urljoin(action, location)
        callback = urlsplit(target)
        expected = urlsplit(redirect_uri)
        if (callback.scheme, callback.netloc, callback.path) == (
            expected.scheme,
            expected.netloc,
            expected.path,
        ):
            query = parse_qs(callback.query)
            if query.get("state") != [state] or len(query.get("code", [])) != 1:
                raise ConfigError("OIDC callback state or code is invalid.")
            code = query["code"][0]
            break
        base = urlsplit(base_url)
        if (callback.scheme, callback.netloc) != (base.scheme, base.netloc):
            raise ConfigError("OIDC login redirect left the bound origin.")
        action = target
        result = transport.request("GET", target)
    else:
        raise AuthSvcError("OIDC redirect limit exceeded.")
    result = transport.request(
        "POST",
        base_url + realm_path + "/token",
        form={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    if result.status != 200:
        raise AuthSvcError("OIDC code and proof key were refused.")
    payload = result.json()
    access = payload.get("access_token")
    identity = payload.get("id_token")
    if not isinstance(access, str) or not isinstance(identity, str):
        raise AuthSvcError("OIDC token response omitted required tokens.")
    # Verify the provider signature against its live JWKS; accepting decoded claims
    # without signature verification would not validate the ID token.
    import jwt

    try:
        header = jwt.get_unverified_header(identity)
        if header.get("alg") != "RS256":
            raise ValueError("Unsupported provider signature algorithm.")
        jwks = transport.request("GET", base_url + realm_path + "/certs")
        keys = [
            key
            for key in jwks.json().get("keys", [])
            if key.get("kid") == header.get("kid") and key.get("kty") == "RSA"
        ]
        if jwks.status != 200 or len(keys) != 1:
            raise ValueError("No unique provider signing key.")
        key = jwt.PyJWK.from_dict(keys[0], algorithm="RS256").key
        claims = jwt.decode(
            identity,
            key,
            algorithms=["RS256"],
            issuer=base_url + "/realms/" + realm,
            audience=client_id,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            leeway=30,
        )
    except jwt.PyJWTError, ValueError, TypeError, KeyError:
        raise AuthSvcError(
            "OIDC provider signature or required identity claims did not verify."
        ) from None
    if claims.get("nonce") != nonce:
        raise ConfigError("OIDC identity nonce differs from the authorization request.")
    user = transport.request(
        "GET", base_url + realm_path + "/userinfo", headers={"Authorization": "Bearer " + access}
    )
    if (
        user.status != 200
        or user.json().get("preferred_username") != username
        or user.json().get("sub") != claims.get("sub")
    ):
        raise AuthSvcError("OIDC authenticated userinfo does not match the requested user.")
    # Direct grant is a separate real negative check on the working application client.
    direct = transport.request(
        "POST",
        base_url + realm_path + "/token",
        form={
            "grant_type": "password",
            "client_id": working_client_id or client_id,
            "username": username,
            "password": password,
        },
    )
    if direct.status not in (400, 401) or direct.json().get("error") != "unauthorized_client":
        raise ConfigError("The public client unexpectedly accepted Direct Access Grants.")
    return {
        "functional_login": True,
        "authorization_code_pkce_s256": True,
        "userinfo_verified": True,
        "direct_access_grants_rejected": True,
    }
