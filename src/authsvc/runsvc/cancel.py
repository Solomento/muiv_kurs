"""Cancellation/fencing checks are fresh before every external mutation."""

from __future__ import annotations

import time

from authsvc.core.errors import AuthSvcError, LeaseLost


class RunCancelledError(AuthSvcError):
    """Cancellation was requested and seen before the next external effect started."""


class ExecutionGuard:
    def __init__(self, check, heartbeat):
        self.check = check
        self.heartbeat = heartbeat
        self._cancelled = False
        self._last = 0.0
        # External changes the adapters started under this guard; the executor
        # compares the count around a step to know whether the step changed anything.
        self.started = 0

    def before_effect(self):
        if self.heartbeat.lost.is_set():
            raise LeaseLost("Independent heartbeat lost execution authority.")
        self._cancelled = bool(self.check())
        self._last = time.monotonic()
        # The database check takes time; a lease lost meanwhile is reported as such.
        if self.heartbeat.lost.is_set():
            raise LeaseLost("Independent heartbeat lost execution authority.")
        if self._cancelled:
            raise RunCancelledError("Run cancellation was requested before the next effect.")

    def effect_started(self):
        self.started += 1

    def is_set(self):
        if self.heartbeat.lost.is_set():
            return True
        if time.monotonic() - self._last >= 0.5:
            self._cancelled = bool(self.check())
            self._last = time.monotonic()
        return self._cancelled
