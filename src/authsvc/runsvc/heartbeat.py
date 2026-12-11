"""Heartbeat owns no session; each beat starts its own short transaction."""

from __future__ import annotations

import threading


class Heartbeat:
    def __init__(self, beat, *, interval_s=480):
        if interval_s <= 0:
            raise ValueError("Heartbeat interval must be positive.")
        self.beat = beat
        self.interval_s = interval_s
        self.lost = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="authsvc-heartbeat", daemon=True)

    def _loop(self):
        while not self._stop.wait(self.interval_s):
            try:
                okay = self.beat()
            except Exception:
                okay = False
            if not okay:
                self.lost.set()
                return

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
