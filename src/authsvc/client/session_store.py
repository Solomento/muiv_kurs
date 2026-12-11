"""Session credential exists only in process memory."""

from __future__ import annotations

import threading


class SessionStore:
    def __init__(self):
        self._token = None
        self.expires_at = None
        self.principal = {}
        self._lock = threading.Lock()

    @property
    def token(self):
        with self._lock:
            return self._token

    def set(self, token, expires_at, principal):
        with self._lock:
            self._token = token
            self.expires_at = expires_at
            self.principal = dict(principal)

    def set_principal(self, principal):
        with self._lock:
            self.principal = dict(principal)

    def clear(self):
        with self._lock:
            self._token = None
            self.expires_at = None
            self.principal = {}

    def clear_if(self, token):
        """Clear the session only while it still holds ``token``; a newer login stays."""
        with self._lock:
            if self._token is None or self._token != token:
                return False
            self._token = None
            self.expires_at = None
            self.principal = {}
            return True

    def __repr__(self):
        return "SessionStore(token=<redacted>, memory_only=True)"

    @property
    def role(self):
        roles = {row.get("role_code") for row in self.principal.get("assignments", [])}
        for role in ("administrator", "operator", "observer"):
            if role in roles:
                return role
        return "observer"
