"""Linux executor identity. PID reuse never proves an owner is alive."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from authsvc.core.errors import ConfigError


def parse_proc_stat_start_ticks(text):
    end = text.rfind(")")
    if end < 0:
        raise ConfigError("Process identity record is malformed.")
    fields = text[end + 1 :].split()
    try:
        ticks = int(fields[19])
    except ValueError, IndexError:
        raise ConfigError("Process start ticks are unreadable.") from None
    if ticks < 0:
        raise ConfigError("Process start ticks are invalid.")
    return ticks


@dataclass(frozen=True, slots=True)
class OwnerIdentity:
    host: str
    pid: int
    pid_start_ticks: int
    boot_id: UUID

    @classmethod
    def current(cls):
        pid = os.getpid()
        return cls(
            socket.gethostname(),
            pid,
            parse_proc_stat_start_ticks(Path(f"/proc/{pid}/stat").read_text()),
            UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
        )


def owner_status(run, current=None):
    """Return dead/alive/indeterminate, with conservative host and permission handling."""
    current = current or OwnerIdentity.current()
    if run.owner_host != current.host:
        return "indeterminate"
    if run.owner_boot_id != current.boot_id:
        return "dead"
    try:
        text = Path(f"/proc/{run.owner_pid}/stat").read_text()
    except FileNotFoundError:
        return "dead"
    except OSError:
        return "indeterminate"
    try:
        return "alive" if parse_proc_stat_start_ticks(text) == run.owner_pid_start_ticks else "dead"
    except ConfigError:
        return "indeterminate"
