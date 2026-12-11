"""RFC 7636 S256 proof key. Secrets stay local to an individual probe."""

import base64
import hashlib
import secrets


def new_verifier():
    return secrets.token_urlsafe(48)


def challenge_s256(verifier):
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
