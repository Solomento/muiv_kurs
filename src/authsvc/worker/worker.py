"""Single serial worker, OS-held process lock, and graceful signal handling."""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
import signal
import threading
from pathlib import Path

from authsvc.core.errors import ConfigError


class WorkerLock:
    def __init__(self, path):
        self.path = Path(path)
        self._fd = None

    def __enter__(self):
        if not self.path.is_absolute():
            raise ConfigError("Worker lock path must be absolute.")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            descriptor = os.open(
                self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
            )
        except OSError:
            raise ConfigError("Worker process lock is unavailable.") from None
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(descriptor)
            raise ConfigError("Another worker already owns the execution process lock.") from None
        os.ftruncate(descriptor, 0)
        os.write(descriptor, str(os.getpid()).encode("ascii"))
        os.fsync(descriptor)
        self._fd = descriptor
        return self

    def __exit__(self, *_args):
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None


class Worker:
    def __init__(self, executor, *, lock_path, poll_interval_s=0.5, stop_event=None):
        if isinstance(poll_interval_s, bool) or not 0 < poll_interval_s <= 60:
            raise ConfigError(
                "Worker poll interval must be greater than zero and at most 60 seconds."
            )
        self.executor = executor
        self.lock_path = Path(lock_path)
        self.poll_interval_s = poll_interval_s
        self.stop_event = stop_event or threading.Event()
        self.completed_iterations = 0

    def stop(self, *_args):
        self.stop_event.set()

    def run(self, *, handle_signals=True):
        previous = {}
        if handle_signals:
            if threading.current_thread() is not threading.main_thread():
                raise ConfigError("Worker signal handling requires its process main thread.")
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous[signum] = signal.getsignal(signum)
                signal.signal(signum, self.stop)
        try:
            with WorkerLock(self.lock_path):
                while not self.stop_event.is_set():
                    try:
                        run_id = self.executor.process_next()
                        self.completed_iterations += 1
                    except Exception:
                        # External error strings are never written to logs.
                        logging.getLogger("authsvc.worker").error(
                            "Worker iteration failed; stored state requires reconciliation."
                        )
                        run_id = None
                    if run_id is None:
                        self.stop_event.wait(self.poll_interval_s)
        finally:
            for signum, handler in previous.items():
                with contextlib.suppress(OSError, ValueError):
                    signal.signal(signum, handler)

    run_forever = run
