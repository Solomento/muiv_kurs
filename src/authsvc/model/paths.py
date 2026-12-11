"""Server-side runtime-state path guard (the Windows client checks junctions itself).

Single responsibility: ``resolve_allowed_path(base, candidate)`` decides
whether ``candidate`` may live under ``base`` for runtime state (stand dirs,
PGDATA, socket dir, keyring, rootless Docker data root). The guard is applied
on the Linux server side only; the Windows client-side junction check lives
independently in ``client/`` and is out of scope here.

Rules, applied in order after type checks:

1. ``base`` and ``candidate`` must not contain NUL bytes, control characters
   or unpaired surrogates (text not representable in strict UTF-8) - rejected
   up front so that no later diagnostic can ever depend on unsafe supplied
   text and no raw ``UnicodeEncodeError`` can escape the boundary;
2. ``base`` must be an absolute, existing directory (after symlink
   resolution) - an invalid base is a configuration error, not a crash;
3. neither resolved path may be at or below ``/mnt``. The check compares
   whole path components;
4. symlinks are resolved by the OS first; containment is checked on the
   *resolved* path, so relative escapes (``..``), absolute escapes and symlink
   escapes (single link or chain) are all rejected. A candidate that cannot
   actually resolve - an unresolved symlink cycle (ELOOP) or a path component
   that is a regular file (ENOTDIR) - is rejected as well, while a legitimate
   nonexistent intended child (including a dangling in-base link whose target
   is a future path inside the base) stays allowed;
5. the actual mounted filesystem of the resolved path is detected from the OS
   after resolution and must be ext4 or tmpfs. Detection identifies the
   *effective* mount: longest prefix wins and, at equal depth, the last
   matching entry wins (mounts are listed in mount order, so a stacked mount
   or a leading ``rootfs /`` line must not shadow the top mount). A missing,
   unreadable or undecodable mount table fails closed through a fixed
   ConfigError. There is NO public filesystem override: the production
   signature is exactly ``(base, candidate) -> Path`` and always consults
   real OS mount metadata. Tests that must simulate a
   filesystem substitute private module-level readers via monkeypatching -
   a private test seam, never a production input channel.

Diagnostics are fixed safe text: rejection messages describe the rule that
was violated and never echo supplied path content, so a hostile or oversized
path cannot smuggle control characters or bulk data into a ``ConfigError``.

I/O performed by this module, stated truthfully: the one direct file read is
``/proc/mounts`` at call time (never at import); path resolution
(``resolve``/``is_dir``) additionally issues OS stat and readlink operations
through pathlib. No environment reads, no network, no console.
"""

from __future__ import annotations

import errno
import re
from pathlib import Path
from typing import Final

from authsvc.core.errors import ConfigError

__all__ = [
    "ALLOWED_RUNTIME_FILESYSTEMS",
    "RUNTIME_STATE_REJECTED_PREFIX",
    "native_filesystem_type",
    "resolve_allowed_path",
]

RUNTIME_STATE_REJECTED_PREFIX: Final = "/mnt"
ALLOWED_RUNTIME_FILESYSTEMS: Final[frozenset[str]] = frozenset({"ext4", "tmpfs"})

_SAFE_FSTYPE_PATTERN: Final = re.compile(r"[A-Za-z0-9+.-]{1,16}")
_CONTROL_CHARACTER_PATTERN: Final = re.compile(r"[\x00-\x1f\x7f]")
_MOUNT_OCTAL_ESCAPE: Final = re.compile(r"\\([0-7]{3})")


def _read_mounts_text() -> str:
    with open("/proc/mounts", encoding="utf-8") as handle:
        return handle.read()


def _unescape_mount_point(raw: str) -> str:
    """Decode the octal escapes /proc/mounts uses (\\040 space, \\011 tab,
    \\012 newline, \\134 backslash, ...)."""
    return _MOUNT_OCTAL_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), raw)


def _parse_mount_table(text: str) -> tuple[tuple[Path, str], ...]:
    """Parse mount-table text into (mount point, fstype) entries in order."""
    entries: list[tuple[Path, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            entries.append((Path(_unescape_mount_point(parts[1])), parts[2]))
    return tuple(entries)


def _mount_table() -> tuple[tuple[Path, str], ...]:
    """Read and parse the real mount table, failing closed through the domain
    error: a missing, unreadable or undecodable table is a fixed safe
    ConfigError, never a raw OSError/UnicodeDecodeError."""
    try:
        return _parse_mount_table(_read_mounts_text())
    except OSError as exc:
        raise ConfigError("filesystem mount metadata could not be read") from exc
    except ValueError as exc:
        raise ConfigError("filesystem mount metadata is not decodable") from exc


def _detect(table: tuple[tuple[Path, str], ...], path: Path) -> str:
    """Detect the *effective* filesystem of ``path`` from a mount table.

    Longest prefix wins; at equal depth the LAST matching entry wins, because
    /proc/mounts lists mounts in mount order and a stacked mount (or a leading
    ``rootfs /`` line) must not shadow the top, currently-effective mount.
    Returns ``""`` when no entry matches.
    """
    best_point: Path | None = None
    best_fstype = ""
    for mount_point, fstype in table:
        if path.is_relative_to(mount_point) and (
            best_point is None or len(mount_point.parts) >= len(best_point.parts)
        ):
            best_point = mount_point
            best_fstype = fstype
    return best_fstype


def native_filesystem_type(path: Path) -> str:
    """Detect the actual mounted filesystem type of ``path`` from the OS.

    Uses the real mount table (see ``_mount_table``) and the effective-mount
    selection rules of ``_detect``. A caller-provided filesystem label is
    never accepted; there is no public override.
    """
    return _detect(_mount_table(), path)


def _reject_mnt(what: str) -> None:
    raise ConfigError(
        f"{what} is under {RUNTIME_STATE_REJECTED_PREFIX}; runtime state must "
        "live on a native Linux filesystem, never on the drvfs exposure"
    )


def _describe_fstype(fstype: str) -> str:
    """Render a detected filesystem type so it cannot carry unsafe text."""
    return fstype if _SAFE_FSTYPE_PATTERN.fullmatch(fstype) else "unknown"


def _check_plain_text(name: str, value: Path | str) -> None:
    """Reject path text that could poison diagnostics or the OS encoding call.

    Control characters are rejected so no later diagnostic can carry them.
    Text that cannot be represented in strict UTF-8 - an unpaired high
    or low surrogate - is rejected up front with fixed wording, because the
    OS path encoding would otherwise surface a raw ``UnicodeEncodeError``
    instead of a ``ConfigError``. The supplied text is never echoed.
    """
    text = str(value)
    if _CONTROL_CHARACTER_PATTERN.search(text):
        raise ConfigError(f"{name} must not contain control characters")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ConfigError(
            f"{name} must be valid Unicode text representable in strict UTF-8"
        ) from exc


def resolve_allowed_path(base: Path | str, candidate: Path | str) -> Path:
    """Resolve ``candidate`` under ``base`` and enforce the runtime-state guard.

    Returns the fully resolved path. Raises :class:`ConfigError` - always with
    fixed safe diagnostics - when either side contains control characters,
    when the base is invalid, when either side sits under ``/mnt``, when the
    candidate cannot actually resolve (unresolved symlink cycle, path through
    a regular file), when the resolved candidate escapes ``base`` (including
    through symlinks), or when the actual filesystem of the resolved path is
    not ext4/tmpfs. Non path-like arguments are a :class:`TypeError`.

    The filesystem verdict always comes from real OS mount metadata: this
    public function exposes no caller-supplied filesystem label.
    """
    for name, value in (("base", base), ("candidate", candidate)):
        if isinstance(value, bool) or not isinstance(value, (Path, str)):
            raise TypeError(f"{name} must be a Path or str, got {type(value).__name__}")
    for name, value in (("base", base), ("candidate", candidate)):
        if "\x00" in str(value):
            raise ConfigError("base and candidate must not contain NUL bytes")
        _check_plain_text(name, value)
    if isinstance(candidate, str) and not candidate.strip():
        raise ConfigError("candidate must not be empty or whitespace-only")

    base_path = Path(base)
    if not base_path.is_absolute():
        raise ConfigError("base must be an absolute path")
    try:
        base_resolved = base_path.resolve(strict=True)
    except OSError as exc:
        raise ConfigError("base does not resolve to an existing path") from exc
    except RuntimeError as exc:
        raise ConfigError("base resolves through a symlink loop") from exc
    if not base_resolved.is_dir():
        raise ConfigError("base must be an existing directory")
    if base_resolved.parts[:2] == ("/", "mnt"):
        _reject_mnt("base")

    candidate_path = Path(candidate)
    joined = candidate_path if candidate_path.is_absolute() else base_resolved / candidate_path

    # A strict probe tells an actually-resolvable path from one that cannot
    # resolve at all. FileNotFoundError is the legitimate nonexistent intended
    # child (including a dangling in-base symlink) and is decided by the
    # containment rule below; ELOOP and ENOTDIR can never denote a real
    # runtime-state path and are rejected here.
    try:
        joined.resolve(strict=True)
    except FileNotFoundError:
        pass
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError("candidate resolves through an unresolved symlink cycle") from exc
        if exc.errno == errno.ENOTDIR:
            raise ConfigError(
                "candidate passes through a path component that is not a directory"
            ) from exc
        raise ConfigError("candidate path could not be resolved") from exc
    except RuntimeError as exc:
        raise ConfigError("candidate resolves through an unresolved symlink cycle") from exc

    resolved = joined.resolve(strict=False)
    if resolved.parts[:2] == ("/", "mnt"):
        _reject_mnt("path")
    if not resolved.is_relative_to(base_resolved):
        raise ConfigError("resolved path is outside the allowed base after symlink resolution")

    fstype = native_filesystem_type(resolved)
    if fstype not in ALLOWED_RUNTIME_FILESYSTEMS:
        raise ConfigError(
            f"resolved path is on an unsupported filesystem (detected {_describe_fstype(fstype)}); "
            f"runtime state requires one of {sorted(ALLOWED_RUNTIME_FILESYSTEMS)}"
        )
    return resolved
