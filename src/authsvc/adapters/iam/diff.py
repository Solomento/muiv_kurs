"""Desired/actual comparison touches managed fields, never server internals."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from authsvc.core.errors import ConfigError


def desired_configuration(args):
    realm = args.get("realm", "authsvc")
    client_id = args.get("client_id", "authsvc-public")
    username = args.get("username", "demo")
    for value in (realm, client_id, username):
        if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value) is None:
            raise ConfigError("IAM managed identifier has an invalid format.")
    redirect = args.get("redirect_uri", "http://127.0.0.1:18443/callback")
    url = urlsplit(redirect)
    try:
        port = url.port
    except ValueError:
        raise ConfigError("OIDC redirect port is invalid.") from None
    if (
        url.scheme != "http"
        or url.hostname != "127.0.0.1"
        or not port
        or url.username
        or url.password
        or url.query
        or url.fragment
        or url.path != "/callback"
    ):
        raise ConfigError("OIDC redirect must identify the fixed loopback callback path.")
    desired = {
        "realm": {
            "realm": realm,
            "enabled": True,
            "registrationAllowed": False,
            "resetPasswordAllowed": False,
            "sslRequired": "none",
        },
        "client": {
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "implicitFlowEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": [redirect],
            "webOrigins": [],
            "attributes": {"pkce.code.challenge.method": "S256"},
        },
        "user": {
            "username": username,
            "enabled": True,
            "emailVerified": True,
            "firstName": "Demo",
            "lastName": "User",
            "email": username + "@localhost.local",
            "requiredActions": [],
        },
    }

    from copy import deepcopy

    desired["probe_client"] = deepcopy(desired["client"])
    desired["probe_client"]["clientId"] = "authsvc-probe"
    desired["probe_user"] = deepcopy(desired["user"])
    desired["probe_user"].update(
        username="authsvc-probe-user", email="authsvc-probe@localhost.local"
    )
    if client_id == "authsvc-probe" or username == "authsvc-probe-user":
        raise ConfigError("Working IAM identity must differ from the isolated probe identity.")
    return desired


def managed_projection(desired, actual):
    return {
        key: managed_projection(value, actual.get(key, {}))
        if isinstance(value, dict)
        else actual.get(key)
        for key, value in desired.items()
    }


def managed_diff(desired, actual):
    differences = {}
    for key, value in desired.items():
        found = actual.get(key)
        if isinstance(value, dict):
            nested = managed_diff(value, found if isinstance(found, dict) else {})
            if nested:
                differences[key] = nested
        elif found != value:
            differences[key] = {"desired": value, "actual": found}
    return differences
