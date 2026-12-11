"""Secrets-store foundation: standard Linux Secret Service backend.

This package provides the SecretBackend port and an explicit
``keyring.backends.SecretService.Keyring`` implementation. The low-level store
may be injected so unit tests exercise the real backend class without accessing
a user keyring.

``delete_staged`` remains fail-closed because SQL staging and activation are not
implemented. Runtime-secret operations require the CAP-SECRET-BACKEND-T2 gate.
"""

from __future__ import annotations
