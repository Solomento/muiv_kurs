"""Cancellation token: the standalone boundary at which a run may be stopped.

Single responsibility: deliver a one-shot cancellation signal to a step loop. The
token carries no policy, no state machine and no side effects; the owner of the loop
decides what a cancellation means for the step that is in flight.

Pure by contract: in-process coordination only, no I/O and no application
imports. The public shape is ``is_set() -> bool``, ``wait(timeout)`` and ``set()``.
"""

from __future__ import annotations

import threading

__all__ = ["CancellationToken"]


class CancellationToken:
    """One-shot cancellation flag shared between a requester and a step loop."""

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def set(self) -> None:
        """Request cancellation. Idempotent; a token is never un-set."""
        self._event.set()

    def is_set(self) -> bool:
        """Report whether cancellation has been requested."""
        return self._event.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        """Wait up to ``timeout`` seconds for cancellation.

        Returns ``True`` as soon as cancellation is requested, ``False`` when the
        timeout elapses first. ``timeout=None`` waits indefinitely. A step loop calls
        this once per check interval, which is what bounds how long a running step can
        keep going after a cancellation request.
        """
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise TypeError(f"timeout must be a number or None, got {type(timeout).__name__}")
            if timeout < 0:
                raise ValueError("timeout must not be negative")
        return self._event.wait(timeout)
