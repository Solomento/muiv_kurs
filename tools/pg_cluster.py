"""Ownership-aware PostgreSQL 18.6 cluster lifecycle.

The module implements filesystem, initialization, and process lifecycle only.
SQL role creation and migrations are deliberately outside this increment.

A bootstrap password is retained in a mutable ``bytearray`` and cleared after
use, failure, or cleanup.  Python cannot erase immutable strings or arbitrary
copies retained by a consumer, and this module cannot provide universal
zero-leak or hostile-same-UID race-proof guarantees.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final, TypeVar

from authsvc.core.errors import AuthSvcError, ConfigError, OwnershipError

__all__ = [
    "AuthSvcError",
    "ConfigError",
    "LifecycleConfig",
    "LifecycleError",
    "OneShotCredential",
    "OwnershipError",
    "PostgresLifecycle",
    "ProcIdentity",
]

LifecycleError = AuthSvcError

_BIN_DIR: Final = Path("/usr/lib/postgresql/18/bin")
_REQUIRED_VERSION: Final = "18.6"
_SAFE_PATH_RE: Final = re.compile(r"^[A-Za-z0-9_./-]+$")
_SAFE_RELATIVE_RE: Final = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_LEDGER_NAME: Final = ".pg-cluster-ledger.json"
_LOCK_NAME: Final = ".pg-cluster.lock"
_LEDGER_VERSION: Final = 1
_DEFAULT_TIMEOUT: Final = 30.0
_INITDB_TIMEOUT: Final = 300.0
_MANAGED_NAMES: Final = ("pgdata", "sockets", "runtime", "backups")
_ALLOWED_PHASES: Final = frozenset(
    {
        "creating",
        "directories_ready",
        "capturing_inventory",
        "initializing",
        "initialized",
        "command_in_progress",
        "running",
        "stopping",
        "cleanup",
        "termination_unproved",
    }
)
_ALLOWED_RESOURCE_STATES: Final = frozenset({"planned", "creating", "created", "accepted"})
_ALLOWED_ARTIFACT_NAMES: Final = frozenset({"postgresql.log", "postmaster.pid"})
_PASSWORD_ARTIFACT_RE: Final = re.compile(r"^\.initdb-pw-[0-9a-f]{32}$")

_T = TypeVar("_T")
CommandRunner = Callable[[list[str], float], subprocess.CompletedProcess[bytes]]
PortChecker = Callable[[int], None]
FaultInjector = Callable[[str], None]


@dataclass(frozen=True, slots=True)
class LifecycleConfig:
    """Immutable configuration for one private cluster root."""

    private_root: Path
    port: int = 55432
    service_uid: int | None = None
    encoding: str = "UTF8"
    command_timeout: float = _DEFAULT_TIMEOUT
    initdb_timeout: float = _INITDB_TIMEOUT

    def __post_init__(self) -> None:
        object.__setattr__(self, "private_root", Path(self.private_root))
        object.__setattr__(
            self,
            "service_uid",
            os.getuid() if self.service_uid is None else self.service_uid,
        )
        if type(self.port) is not int:
            raise ConfigError("PostgreSQL port must be an integer")
        for name, timeout in (
            ("command_timeout", self.command_timeout),
            ("initdb_timeout", self.initdb_timeout),
        ):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout)
                or timeout <= 0
            ):
                raise ConfigError(f"{name} must be finite and positive")

    @property
    def pgdata(self) -> Path:
        return self.private_root / "pgdata"

    @property
    def sockets(self) -> Path:
        return self.private_root / "sockets"

    @property
    def runtime(self) -> Path:
        return self.private_root / "runtime"

    @property
    def backups(self) -> Path:
        return self.private_root / "backups"

    @property
    def managed_paths(self) -> tuple[Path, ...]:
        return self.pgdata, self.sockets, self.runtime, self.backups


@dataclass(frozen=True, slots=True)
class ProcIdentity:
    """Identity and executable evidence for a Linux postmaster process."""

    pid: int
    start_time: int
    uid: int
    command_line: tuple[str, ...]
    executable: Path


class OneShotCredential:
    """A single-use, text-safe bootstrap credential."""

    def __init__(self, value: bytearray) -> None:
        if not isinstance(value, bytearray):
            raise TypeError("value must be a bytearray")
        self._value = value
        self._consumed = False

    def consume(self, consumer: Callable[[bytearray], _T]) -> _T:
        """Pass the credential once and clear both retained copies."""

        if self._consumed:
            raise AuthSvcError("bootstrap credential was already consumed")
        self._consumed = True
        temporary = bytearray(self._value)
        try:
            return consumer(temporary)
        finally:
            temporary[:] = b"\x00" * len(temporary)
            self.clear()

    def clear(self) -> None:
        """Clear the retained mutable credential."""

        self._value[:] = b"\x00" * len(self._value)
        self._consumed = True

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.clear()


def _run_command(argv: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    """Execute a command in a bounded, independent process group."""

    if not math.isfinite(timeout) or timeout <= 0:
        raise AuthSvcError("command timeout must be finite and positive")
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise AuthSvcError("unable to execute lifecycle command") from exc

    def terminate_process_group() -> bool:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        try:
            process.communicate(timeout=5)
        except BaseException:
            return False
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return False

    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        if not terminate_process_group():
            error = AuthSvcError("lifecycle command termination is unproved")
            error.lifecycle_termination_unproved = True
            raise error from exc
        raise AuthSvcError("lifecycle command timed out") from exc
    except BaseException as exc:
        if not terminate_process_group():
            exc.lifecycle_termination_unproved = True
        raise

    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _read_proc_identity(pid: int) -> ProcIdentity:
    """Read a process identity without following its executable pathname."""

    try:
        raw_stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        raw_status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
        raw_command = Path(f"/proc/{pid}/cmdline").read_bytes()
        executable = Path(os.readlink(f"/proc/{pid}/exe"))
    except FileNotFoundError as exc:
        raise FileNotFoundError("postmaster process is absent") from exc
    except PermissionError as exc:
        raise PermissionError("postmaster process identity is not readable") from exc
    except OSError as exc:
        raise AuthSvcError("postmaster identity is unavailable") from exc

    close = raw_stat.rfind(")")
    if close < 0:
        raise AuthSvcError("postmaster proc identity is malformed")
    fields = raw_stat[close + 2 :].split()
    try:
        start_time = int(fields[19])
    except (IndexError, ValueError) as exc:
        raise AuthSvcError("postmaster start identity is malformed") from exc

    uid: int | None = None
    for line in raw_status.splitlines():
        if line.startswith("Uid:"):
            try:
                uid = int(line.split()[1])
            except (IndexError, ValueError) as exc:
                raise AuthSvcError("postmaster uid is malformed") from exc
            break
    if uid is None:
        raise AuthSvcError("postmaster uid is unavailable")

    command = tuple(part.decode("utf-8", "replace") for part in raw_command.split(b"\x00") if part)
    return ProcIdentity(pid, start_time, uid, command, executable)


ProcReader = Callable[[int], ProcIdentity]


def _write_all(descriptor: int, payload: bytes) -> None:
    """Write all bytes or fail without accepting a short write."""

    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise OSError("short write")
        written += count


def _identity(info: os.stat_result) -> dict[str, int]:
    return {
        "dev": info.st_dev,
        "ino": info.st_ino,
        "mode": stat.S_IFMT(info.st_mode),
    }


def _same_identity(path: Path, expected: dict[str, Any]) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (
        info.st_dev == expected["dev"]
        and info.st_ino == expected["ino"]
        and stat.S_IFMT(info.st_mode) == expected["mode"]
    )


def _canonical_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or _SAFE_RELATIVE_RE.fullmatch(value) is None:
        raise AuthSvcError("ledger contains an invalid relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise AuthSvcError("ledger contains a non-canonical relative path")
    if path.as_posix() != value:
        raise AuthSvcError("ledger contains a non-canonical relative path")
    return value


class PostgresLifecycle:
    """Manage one PostgreSQL cluster beneath one validated private root."""

    def __init__(
        self,
        config: LifecycleConfig,
        *,
        command_runner: CommandRunner = _run_command,
        port_checker: PortChecker | None = None,
        proc_reader: ProcReader = _read_proc_identity,
        credential_factory: Callable[[], str] | None = None,
        fault: FaultInjector | None = None,
    ) -> None:
        self.config = config
        self._run = command_runner
        self._check_port = port_checker if port_checker is not None else self._default_port_check
        self._read_proc = proc_reader
        self._credential_factory = credential_factory
        self._fault = fault if fault is not None else lambda _stage: None
        self._credential: OneShotCredential | None = None
        self._termination_unproved = False
        self._private_root_identity: dict[str, int] | None = None

    @staticmethod
    def _default_port_check(port: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            listener.bind(("127.0.0.1", port))

    @property
    def _ledger_path(self) -> Path:
        return self.config.private_root / _LEDGER_NAME

    @property
    def _lock_path(self) -> Path:
        return self.config.private_root / _LOCK_NAME

    def _fault_at(self, stage: str) -> None:
        self._fault(stage)

    def _validate_location(self) -> None:
        root = self.config.private_root
        if not root.is_absolute():
            raise ConfigError("private root must be absolute")
        if str(root) == "/":
            raise ConfigError("private root must not be the filesystem root")
        if _SAFE_PATH_RE.fullmatch(str(root)) is None:
            raise ConfigError("private root contains an unsafe path character")
        if ".." in root.parts or root != Path(os.path.abspath(root)):
            raise ConfigError("private root must be a canonical absolute path")
        parts = root.parts
        if "mnt" in parts or "main" in parts or "deliverables" in parts:
            raise ConfigError("private root is in a forbidden location")
        self._validate_ancestors(root)
        try:
            info = root.lstat()
        except FileNotFoundError as exc:
            raise ConfigError("private root does not exist") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise ConfigError("private root is not a directory")
        if info.st_uid != self.config.service_uid:
            raise OwnershipError("private root is not owned by the service user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise OwnershipError("private root must have mode 0700")

    def _validate_ancestors(self, path: Path) -> None:
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current /= part
            try:
                info = current.lstat()
            except FileNotFoundError as exc:
                raise ConfigError("private root ancestor does not exist") from exc
            if stat.S_ISLNK(info.st_mode):
                raise ConfigError("private root ancestor must not be a symlink")
            if not stat.S_ISDIR(info.st_mode):
                raise ConfigError("private root ancestor is not a directory")
            mode = stat.S_IMODE(info.st_mode)
            sticky = bool(mode & stat.S_ISVTX)
            if mode & (stat.S_IWGRP | stat.S_IWOTH) and not sticky:
                raise ConfigError("private root ancestor is writable by another user")
            if info.st_uid not in (0, self.config.service_uid):
                raise ConfigError("private root ancestor has an unsafe owner")

    def _validate_managed_path(self, path: Path) -> None:
        if _SAFE_PATH_RE.fullmatch(str(path)) is None:
            raise ConfigError("managed path contains an unsafe path character")
        relative = path.relative_to(self.config.private_root)
        if len(relative.parts) != 1:
            raise ConfigError("managed path must be a direct child of the private root")
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            raise ConfigError("managed path must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise ConfigError("managed path is not a directory")
        if info.st_uid != self.config.service_uid:
            raise OwnershipError("managed path is not owned by the service user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise OwnershipError("managed path must have mode 0700")

    def _validate_configuration(self) -> None:
        self._validate_location()
        for path in self.config.managed_paths:
            self._validate_managed_path(path)
        if not 1024 <= self.config.port <= 65535 or self.config.port == 5432:
            raise ConfigError("a non-default unprivileged high port is required")
        if self.config.command_timeout <= 0 or self.config.initdb_timeout <= 0:
            raise ConfigError("command timeouts must be positive")
        if _SAFE_PATH_RE.fullmatch(self.config.encoding) is None:
            raise ConfigError("invalid database encoding")

    def _check_binaries(self) -> None:
        for name in ("initdb", "pg_ctl", "postgres"):
            if not os.access(_BIN_DIR / name, os.R_OK):
                raise AuthSvcError(f"required PostgreSQL binary is not readable: {name}")

    def _check_version(self, name: str) -> None:
        result = self._run([str(_BIN_DIR / name), "--version"], self.config.command_timeout)
        output = result.stdout.decode("utf-8", "replace")
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        pattern = re.compile(
            rf"^{re.escape(name)} \(PostgreSQL\) {re.escape(_REQUIRED_VERSION)}"
            r"(?: \([^()\r\n]+\))?$"
        )
        if (
            result.returncode != 0
            or result.stderr.strip()
            or len(lines) != 1
            or pattern.fullmatch(lines[0]) is None
        ):
            raise AuthSvcError(f"{name} is not PostgreSQL {_REQUIRED_VERSION}")

    def _check_filesystem(self) -> None:
        for path in self.config.managed_paths:
            probe = path if path.exists() else path.parent
            result = self._run(
                ["findmnt", "-n", "-o", "FSTYPE", "-T", str(probe)],
                self.config.command_timeout,
            )
            if result.returncode != 0 or result.stdout.strip() != b"ext4":
                raise AuthSvcError("managed path is not on native ext4")
        identities: set[tuple[int, int]] = set()
        for path in self.config.managed_paths:
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            identity = (info.st_dev, info.st_ino)
            if identity in identities:
                raise ConfigError("managed paths alias the same filesystem object")
            identities.add(identity)

    def _pgdata_is_empty(self) -> None:
        try:
            with os.scandir(self.config.pgdata) as entries:
                if next(entries, None) is not None:
                    raise AuthSvcError("existing non-empty PGDATA is never reused")
        except FileNotFoundError:
            return

    def preflight(self) -> None:
        """Validate the complete production location and toolchain contract."""

        self._validate_configuration()
        self._check_binaries()
        self._check_version("initdb")
        self._check_version("pg_ctl")
        self._check_version("postgres")
        self._check_filesystem()
        try:
            self._check_port(self.config.port)
        except OSError as exc:
            raise AuthSvcError("candidate PostgreSQL port is not free") from exc
        self._pgdata_is_empty()

    @contextlib.contextmanager
    def _lifecycle_lock(self, *, create: bool = True) -> Iterator[bool]:
        """Acquire the lifecycle lock without waiting or changing a foreign file.

        When an ownership ledger already exists, its recorded private root
        identity is bound before any lock file is created, so a reconstructed
        instance never creates a lock inside an unproved replacement root.
        Read-only invocations without an owned ledger do not create a lock and
        yield False so callers cannot mutate without the exclusive flock.
        """

        try:
            root_identity = _identity(self.config.private_root.lstat())
        except FileNotFoundError as exc:
            raise AuthSvcError("private root is missing") from exc
        if self._private_root_identity is None:
            if self._ledger_path.exists():
                ledger, _ = self._read_ledger()
                self._private_root_identity = dict(ledger["private_root"])
            else:
                self._private_root_identity = root_identity
        if self._private_root_identity != root_identity:
            raise OwnershipError("private root identity mismatch")

        flags = os.O_RDWR | os.O_NOFOLLOW
        try:
            descriptor = os.open(self._lock_path, flags)
            created = False
        except FileNotFoundError:
            if not create:
                yield False
                return
            flags |= os.O_CREAT | os.O_EXCL
            try:
                descriptor = os.open(self._lock_path, flags, 0o600)
            except FileExistsError as exc:
                raise AuthSvcError("lifecycle lock appeared concurrently") from exc
            created = True
        except OSError as exc:
            raise AuthSvcError("unable to open lifecycle lock") from exc

        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise OwnershipError("lifecycle lock is not a regular file")
            if info.st_uid != self.config.service_uid:
                raise OwnershipError("lifecycle lock is not owned by the service user")
            if created:
                os.fchmod(descriptor, 0o600)
            elif stat.S_IMODE(info.st_mode) != 0o600:
                raise OwnershipError("lifecycle lock must have mode 0600")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise AuthSvcError("lifecycle lock is contended") from exc
            yield True
        finally:
            os.close(descriptor)

    def _validate_identity_value(self, value: Any) -> dict[str, int]:
        if not isinstance(value, dict) or set(value) != {"dev", "ino", "mode"}:
            raise AuthSvcError("ledger contains an invalid identity")
        if any(type(value[key]) is not int or value[key] < 0 for key in value):
            raise AuthSvcError("ledger contains an invalid identity")
        if value["mode"] not in {
            stat.S_IFDIR,
            stat.S_IFREG,
            stat.S_IFLNK,
            stat.S_IFIFO,
            stat.S_IFSOCK,
            stat.S_IFCHR,
            stat.S_IFBLK,
        }:
            raise AuthSvcError("ledger contains an invalid identity type")
        return value

    def _validate_ledger(self, data: Any) -> dict[str, Any]:
        expected_keys = {
            "version",
            "instance_id",
            "private_root",
            "phase",
            "resources",
            "inventory",
            "runtime_artifacts",
            "postmaster",
            "attempt",
        }
        if not isinstance(data, dict) or set(data) != expected_keys:
            raise AuthSvcError("ledger schema is invalid")
        if data["version"] != _LEDGER_VERSION:
            raise AuthSvcError("ledger version is unsupported")
        if not isinstance(data["instance_id"], str) or not data["instance_id"]:
            raise AuthSvcError("ledger instance identity is invalid")
        if data["phase"] not in _ALLOWED_PHASES:
            raise AuthSvcError("ledger phase is invalid")

        private_root = data["private_root"]
        self._validate_identity_value(private_root)
        if private_root["mode"] != stat.S_IFDIR:
            raise AuthSvcError("ledger private root identity is invalid")

        resources = data["resources"]
        if not isinstance(resources, dict) or set(resources) != set(_MANAGED_NAMES):
            raise AuthSvcError("ledger resources are invalid")
        for name, item in resources.items():
            if not isinstance(item, dict) or set(item) != {
                "name",
                "state",
                "created",
                "identity",
            }:
                raise AuthSvcError("ledger resource entry is invalid")
            if item["name"] != name or item["state"] not in _ALLOWED_RESOURCE_STATES:
                raise AuthSvcError("ledger resource entry is invalid")
            if type(item["created"]) is not bool:
                raise AuthSvcError("ledger resource entry is invalid")
            if item["identity"] is not None:
                self._validate_identity_value(item["identity"])

        inventory = data["inventory"]
        if not isinstance(inventory, list):
            raise AuthSvcError("ledger inventory is invalid")
        relatives: set[str] = set()
        inventory_by_path: dict[str, dict[str, Any]] = {}
        for item in inventory:
            if not isinstance(item, dict) or set(item) != {"relative", "dev", "ino", "mode"}:
                raise AuthSvcError("ledger inventory entry is invalid")
            relative = _canonical_relative(item["relative"])
            if relative in relatives:
                raise AuthSvcError("ledger inventory contains a duplicate path")
            relatives.add(relative)
            identity = self._validate_identity_value(
                {"dev": item["dev"], "ino": item["ino"], "mode": item["mode"]}
            )
            inventory_by_path[relative] = identity
        for relative in relatives:
            parent = PurePosixPath(relative).parent.as_posix()
            if parent != ".":
                if parent not in inventory_by_path:
                    raise AuthSvcError("ledger inventory has a missing parent")
                if inventory_by_path[parent]["mode"] != stat.S_IFDIR:
                    raise AuthSvcError("ledger inventory has an invalid parent")

        artifacts = data["runtime_artifacts"]
        if not isinstance(artifacts, list):
            raise AuthSvcError("ledger runtime artifacts are invalid")
        artifact_names: set[str] = set()
        for item in artifacts:
            if not isinstance(item, dict) or set(item) != {"name", "dev", "ino", "mode"}:
                raise AuthSvcError("ledger runtime artifact is invalid")
            if (
                item["name"] not in _ALLOWED_ARTIFACT_NAMES
                and _PASSWORD_ARTIFACT_RE.fullmatch(item["name"]) is None
            ):
                raise AuthSvcError("ledger runtime artifact name is invalid")
            if item["name"] in artifact_names:
                raise AuthSvcError("ledger runtime artifact name is invalid")
            artifact_names.add(item["name"])
            self._validate_identity_value(
                {"dev": item["dev"], "ino": item["ino"], "mode": item["mode"]}
            )

        postmaster = data["postmaster"]
        if postmaster is not None:
            if not isinstance(postmaster, dict) or set(postmaster) != {
                "pid",
                "start_time",
                "uid",
            }:
                raise AuthSvcError("ledger postmaster identity is invalid")
            if any(type(postmaster[key]) is not int for key in postmaster):
                raise AuthSvcError("ledger postmaster identity is invalid")
            if postmaster["pid"] <= 1:
                raise AuthSvcError("ledger postmaster identity is invalid")

        attempt = data["attempt"]
        if attempt is not None:
            if not isinstance(attempt, dict) or set(attempt) != {"id", "pgdata_dev", "pgdata_ino"}:
                raise AuthSvcError("ledger start attempt is invalid")
            if not isinstance(attempt["id"], str) or not attempt["id"]:
                raise AuthSvcError("ledger start attempt is invalid")
            if any(type(attempt[key]) is not int for key in ("pgdata_dev", "pgdata_ino")):
                raise AuthSvcError("ledger start attempt is invalid")
        return data

    def _read_ledger(self) -> tuple[dict[str, Any], dict[str, int]]:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        try:
            descriptor = os.open(self._ledger_path, flags)
        except FileNotFoundError as exc:
            raise OwnershipError("ownership ledger is missing") from exc
        except OSError as exc:
            raise AuthSvcError("ownership ledger cannot be opened") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise OwnershipError("ownership ledger is not a regular file")
            if info.st_uid != self.config.service_uid or stat.S_IMODE(info.st_mode) != 0o600:
                raise OwnershipError("ownership ledger has unsafe ownership or mode")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read()
        except (OSError, json.JSONDecodeError) as exc:
            raise AuthSvcError("ownership ledger is unreadable") from exc
        finally:
            os.close(descriptor)
        try:
            data = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthSvcError("ownership ledger is invalid") from exc
        return self._validate_ledger(data), _identity(info)

    def _write_ledger(
        self,
        data: dict[str, Any],
        expected_identity: dict[str, int] | None = None,
    ) -> dict[str, int]:
        self._validate_ledger(data)
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        root_identity = _identity(self.config.private_root.lstat())
        if not _same_identity(self.config.private_root, data["private_root"]):
            raise OwnershipError("private root was replaced")
        if self._private_root_identity is None:
            self._private_root_identity = dict(data["private_root"])
        if expected_identity is None:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            try:
                descriptor = os.open(self._ledger_path, flags, 0o600)
            except FileExistsError as exc:
                raise OwnershipError("an ownership ledger already exists") from exc
            info = os.fstat(descriptor)
            try:
                os.fchmod(descriptor, 0o600)
                _write_all(descriptor, payload)
                os.fsync(descriptor)
            except BaseException:
                os.close(descriptor)
                if _same_identity(self._ledger_path, _identity(info)):
                    with contextlib.suppress(FileNotFoundError):
                        self._ledger_path.unlink()
                raise
            else:
                os.close(descriptor)
            self._fsync_directory(self.config.private_root)
            return _identity(self._ledger_path.lstat())

        if not _same_identity(self._ledger_path, expected_identity):
            raise OwnershipError("ownership ledger was replaced")
        temporary = self.config.private_root / f".ledger-{uuid.uuid4().hex}.tmp"
        descriptor = -1
        temporary_identity: dict[str, int] | None = None
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            temporary_identity = _identity(os.fstat(descriptor))
            os.fchmod(descriptor, 0o600)
            _write_all(descriptor, payload)
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            if not _same_identity(self.config.private_root, root_identity):
                raise OwnershipError("private root was replaced")
            if not _same_identity(self._ledger_path, expected_identity):
                raise OwnershipError("ownership ledger was replaced")
            self._fault_at("ledger_before_replace")
            if temporary_identity is None or not _same_identity(
                temporary,
                temporary_identity,
            ):
                raise OwnershipError("temporary ownership ledger was replaced")
            os.replace(temporary, self._ledger_path)
            self._fsync_directory(self.config.private_root)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_identity is not None and _same_identity(temporary, temporary_identity):
                with contextlib.suppress(FileNotFoundError):
                    temporary.unlink()
        return _identity(self._ledger_path.lstat())

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _initial_ledger(self) -> dict[str, Any]:
        return {
            "version": _LEDGER_VERSION,
            "instance_id": uuid.uuid4().hex,
            "private_root": _identity(self.config.private_root.lstat()),
            "phase": "creating",
            "resources": {
                name: {
                    "name": name,
                    "state": "planned",
                    "created": False,
                    "identity": None,
                }
                for name in _MANAGED_NAMES
            },
            "inventory": [],
            "runtime_artifacts": [],
            "postmaster": None,
            "attempt": None,
        }

    def _pgdata_identity(self, ledger: dict[str, Any]) -> dict[str, int] | None:
        return ledger["resources"]["pgdata"]["identity"]

    def _assert_private_root_identity(self, ledger: dict[str, Any]) -> None:
        expected = ledger["private_root"]
        if not _same_identity(self.config.private_root, expected):
            raise OwnershipError("private root identity does not match the ownership ledger")

    def _assert_pgdata_identity(self, ledger: dict[str, Any]) -> None:
        expected = self._pgdata_identity(ledger)
        if expected is None:
            raise OwnershipError("PGDATA has no recorded ownership identity")
        if not _same_identity(self.config.pgdata, expected):
            raise OwnershipError("PGDATA identity does not match the ownership ledger")

    def _assert_managed_identities(
        self,
        ledger: dict[str, Any],
        names: tuple[str, ...] = _MANAGED_NAMES,
        *,
        allow_missing: bool = False,
    ) -> None:
        """Require every root used by a mutation to be the recorded inode."""

        self._assert_private_root_identity(ledger)
        for name in names:
            item = ledger["resources"][name]
            expected = item["identity"]
            path = self.config.private_root / name
            if expected is None:
                if allow_missing and item["state"] == "planned" and not item["created"]:
                    try:
                        path.lstat()
                    except FileNotFoundError:
                        continue
                raise OwnershipError(f"managed root {name} has no recorded ownership identity")
            if expected["mode"] != stat.S_IFDIR:
                raise OwnershipError(f"managed root {name} is not recorded as a directory")
            try:
                path.lstat()
            except FileNotFoundError:
                if allow_missing:
                    continue
                raise OwnershipError(
                    f"managed root {name} identity does not match the ownership ledger"
                ) from None
            if not _same_identity(path, expected):
                raise OwnershipError(
                    f"managed root {name} identity does not match the ownership ledger"
                )

    def _create_managed_directories(
        self,
        ledger: dict[str, Any],
        ledger_identity: dict[str, int],
    ) -> dict[str, int]:
        for name in _MANAGED_NAMES:
            item = ledger["resources"][name]
            if item["state"] == "creating" and item["identity"] is None:
                raise OwnershipError(f"managed root {name} ownership is unresolved")
            if item["state"] in {"accepted", "created"}:
                continue

            parent_fd = os.open(
                self.config.private_root,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
            try:
                parent_info = os.fstat(parent_fd)
                if (
                    parent_info.st_dev != ledger["private_root"]["dev"]
                    or parent_info.st_ino != ledger["private_root"]["ino"]
                ):
                    raise OwnershipError("private parent identity changed")

                def open_child(
                    name: str = name,
                    parent_fd: int = parent_fd,
                ) -> os.stat_result:
                    try:
                        child_fd = os.open(
                            name,
                            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=parent_fd,
                        )
                    except FileNotFoundError:
                        raise
                    except OSError as exc:
                        raise OwnershipError(
                            f"managed root {name} is not a real directory"
                        ) from exc
                    try:
                        info = os.fstat(child_fd)
                    finally:
                        os.close(child_fd)
                    if not stat.S_ISDIR(info.st_mode):
                        raise OwnershipError(f"managed root {name} is not a directory")
                    if info.st_uid != self.config.service_uid:
                        raise OwnershipError(
                            f"managed root {name} is not owned by the service user"
                        )
                    if stat.S_IMODE(info.st_mode) != 0o700:
                        raise OwnershipError(f"managed root {name} must have mode 0700")
                    return info

                try:
                    child_info = open_child()
                except FileNotFoundError:
                    child_info = None
                if child_info is not None:
                    item["identity"] = _identity(child_info)
                    item["state"] = "accepted"
                    item["created"] = False
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                    self._fault_at(f"mkdir_after:{name}")
                    continue

                item["state"] = "creating"
                item["created"] = True
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                try:
                    os.mkdir(name, 0o700, dir_fd=parent_fd)
                    os.chmod(name, 0o700, dir_fd=parent_fd, follow_symlinks=False)
                except FileExistsError as exc:
                    raise OwnershipError(
                        f"managed root {name} appeared while it was being created"
                    ) from exc

                created_info = open_child()
                captured_identity = _identity(created_info)
                item["identity"] = captured_identity
                item["state"] = "creating"
                item["created"] = True
                ledger_identity = self._write_ledger(ledger, ledger_identity)

                try:
                    self._fault_at(f"mkdir_before_identity:{name}")
                except BaseException as original:
                    try:
                        current_info = open_child()
                    except BaseException:
                        current_info = None
                    if current_info is None or _identity(current_info) != captured_identity:
                        if isinstance(original, Exception):
                            original.add_note(
                                "managed root creation identity could not be revalidated; "
                                "leaving ownership unresolved for manual reconciliation"
                            )
                        item["identity"] = None
                        item["state"] = "creating"
                        item["created"] = True
                        ledger_identity = self._write_ledger(ledger, ledger_identity)
                        raise original
                    item["identity"] = captured_identity
                    item["state"] = "creating"
                    item["created"] = True
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                    raise

                created_info = open_child()
                item["identity"] = _identity(created_info)
                item["state"] = "created"
                item["created"] = True
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                self._fault_at(f"mkdir_after:{name}")
            finally:
                os.close(parent_fd)
        self._assert_managed_identities(ledger)
        return ledger_identity

    def _capture_inventory(self) -> list[dict[str, Any]]:
        inventory: list[dict[str, Any]] = []

        def visit(directory: Path, relative: str) -> None:
            with os.scandir(directory) as entries:
                for entry in entries:
                    child_relative = f"{relative}/{entry.name}" if relative else entry.name
                    child_info = entry.stat(follow_symlinks=False)
                    inventory.append(
                        {
                            "relative": child_relative,
                            "dev": child_info.st_dev,
                            "ino": child_info.st_ino,
                            "mode": stat.S_IFMT(child_info.st_mode),
                        }
                    )
                    if stat.S_ISDIR(child_info.st_mode):
                        visit(Path(entry.path), child_relative)

        visit(self.config.pgdata, "")
        return inventory

    def _write_postgresql_conf(self, ledger: dict[str, Any]) -> None:
        expected = next(
            (item for item in ledger["inventory"] if item["relative"] == "postgresql.conf"),
            None,
        )
        if expected is None or expected["mode"] != stat.S_IFREG:
            raise OwnershipError("postgresql.conf has no owned regular-file identity")
        path = self.config.pgdata / "postgresql.conf"
        settings = (
            "\n# authsvc lifecycle settings\n"
            "listen_addresses = '127.0.0.1'\n"
            f"unix_socket_directories = '{self.config.sockets}'\n"
            "password_encryption = 'scram-sha-256'\n"
            f"port = {self.config.port}\n"
            "fsync = on\n"
            "full_page_writes = on\n"
            "synchronous_commit = on\n"
            "log_statement = 'none'\n"
            "log_min_error_statement = 'error'\n"
            "log_connections = on\n"
            "log_disconnections = on\n"
            f"external_pid_file = '{self.config.runtime / 'postmaster.pid'}'\n"
        ).encode("ascii")
        flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise AuthSvcError("unable to open postgresql.conf safely") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise OwnershipError("postgresql.conf is not a regular file")
            if (
                info.st_dev != expected["dev"]
                or info.st_ino != expected["ino"]
                or stat.S_IFMT(info.st_mode) != expected["mode"]
            ):
                raise OwnershipError("postgresql.conf was replaced")
            self._fault_at("config_write")
            _write_all(descriptor, settings)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _new_password(self) -> OneShotCredential:
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        if self._credential_factory is None:
            text = "".join(secrets.choice(alphabet) for _ in range(64))
        else:
            text = self._credential_factory()
        if (
            not isinstance(text, str)
            or not text
            or len(text) > 512
            or any(character in text for character in "\x00\r\n")
            or not text.isascii()
        ):
            raise AuthSvcError("bootstrap credential is not safe single-line text")
        return OneShotCredential(bytearray(text.encode("ascii")))

    def _create_password_file(
        self,
        ledger: dict[str, Any],
    ) -> tuple[Path, dict[str, int]]:
        runtime_identity = ledger["resources"]["runtime"]["identity"]
        if runtime_identity is None:
            raise OwnershipError("runtime root has no recorded ownership identity")
        runtime_fd = os.open(
            self.config.runtime,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            info = os.fstat(runtime_fd)
            if info.st_dev != runtime_identity["dev"] or info.st_ino != runtime_identity["ino"]:
                raise OwnershipError("runtime root identity does not match the ledger")
            name = f".initdb-pw-{uuid.uuid4().hex}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            try:
                descriptor = os.open(name, flags, 0o600, dir_fd=runtime_fd)
            except FileExistsError as exc:
                raise OwnershipError(
                    "refusing to replace an existing initdb password file"
                ) from exc
            identity = _identity(os.fstat(descriptor))
            os.close(descriptor)
            if not _same_identity(self.config.runtime, runtime_identity):
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=runtime_fd)
                raise OwnershipError("runtime root was replaced during password creation")
            return self.config.runtime / name, identity
        finally:
            os.close(runtime_fd)

    def _prepare_password_file(
        self,
        path: Path,
        expected: dict[str, int],
    ) -> None:
        runtime_fd = os.open(
            self.config.runtime,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            descriptor = os.open(
                path.name,
                os.O_WRONLY | os.O_NOFOLLOW,
                dir_fd=runtime_fd,
            )
            try:
                if _identity(os.fstat(descriptor)) != expected:
                    raise OwnershipError("initdb password file was replaced")
                self._fault_at("password_fchmod")
                os.fchmod(descriptor, 0o600)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            os.close(runtime_fd)

    def _write_password_file(
        self,
        path: Path,
        password: bytearray,
        expected: dict[str, int],
    ) -> None:
        runtime_fd = os.open(
            self.config.runtime,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            descriptor = os.open(
                path.name,
                os.O_WRONLY | os.O_NOFOLLOW,
                dir_fd=runtime_fd,
            )
            try:
                if _identity(os.fstat(descriptor)) != expected:
                    raise OwnershipError("initdb password file was replaced")
                self._fault_at("password_write")
                _write_all(descriptor, bytes(password))
                self._fault_at("password_fsync")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            os.close(runtime_fd)
        self._fault_at("password_close")

    def _remove_password_file(
        self,
        ledger: dict[str, Any],
        path: Path,
        expected: dict[str, int],
    ) -> None:
        runtime_identity = ledger["resources"]["runtime"]["identity"]
        if runtime_identity is None or not _same_identity(
            self.config.runtime,
            runtime_identity,
        ):
            raise OwnershipError("runtime root identity does not match the ledger")
        try:
            runtime_fd = os.open(
                self.config.runtime,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
        except FileNotFoundError as exc:
            raise OwnershipError("runtime root identity does not match the ledger") from exc
        try:
            runtime_info = os.fstat(runtime_fd)
            if (
                runtime_info.st_dev != runtime_identity["dev"]
                or runtime_info.st_ino != runtime_identity["ino"]
            ):
                raise OwnershipError("runtime root identity does not match the ledger")
            for attempt in range(3):
                try:
                    path.lstat()
                except FileNotFoundError:
                    return
                if not _same_identity(path, expected):
                    raise OwnershipError("initdb password file was replaced")
                try:
                    os.unlink(path.name, dir_fd=runtime_fd)
                except OSError as exc:
                    if attempt == 2:
                        raise AuthSvcError("cleanup is incomplete") from exc
                    continue
                self._fsync_directory(path.parent)
                try:
                    path.lstat()
                except FileNotFoundError:
                    return
                raise AuthSvcError("initdb password file removal was not proved")
        finally:
            os.close(runtime_fd)
        raise AuthSvcError("initdb password file removal was not proved")

    def initdb(self) -> OneShotCredential:
        """Create one new cluster and return its retained one-shot credential."""

        self._validate_configuration()
        with self._lifecycle_lock():
            if self._ledger_path.exists():
                raise AuthSvcError("an initialized or partially initialized cluster exists")
            self.preflight()
            ledger = self._initial_ledger()
            ledger_identity = self._write_ledger(ledger)
            credential = self._new_password()
            self._credential = credential
            password_path: Path | None = None
            password_identity: dict[str, int] | None = None
            try:
                ledger_identity = self._create_managed_directories(ledger, ledger_identity)
                self._assert_managed_identities(ledger)
                self._fault_at("before_password_file")
                self._assert_managed_identities(ledger, ("runtime",))
                password_path, password_identity = self._create_password_file(ledger)
                ledger["runtime_artifacts"].append(
                    {"name": password_path.name, **password_identity}
                )
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                self._prepare_password_file(password_path, password_identity)
                self._write_password_file(password_path, credential._value, password_identity)
                ledger["phase"] = "command_in_progress"
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                argv = [
                    str(_BIN_DIR / "initdb"),
                    "-D",
                    str(self.config.pgdata),
                    "-U",
                    "authsvc_bootstrap",
                    f"--pwfile={password_path}",
                    "--auth-local=scram-sha-256",
                    "--auth-host=scram-sha-256",
                    "-E",
                    self.config.encoding,
                    "--locale-provider=builtin",
                    "--locale=C",
                    "-c",
                    "fsync=on",
                    "-c",
                    "full_page_writes=on",
                    "-c",
                    "synchronous_commit=on",
                ]
                try:
                    result = self._run(argv, self.config.initdb_timeout)
                except BaseException as exc:
                    if getattr(exc, "lifecycle_termination_unproved", False):
                        self._termination_unproved = True
                        ledger["phase"] = "termination_unproved"
                        try:
                            ledger_identity = self._write_ledger(ledger, ledger_identity)
                        except BaseException as ledger_error:
                            exc.add_note("unproved command termination could not be persisted")
                            raise exc from ledger_error
                        raise
                    ledger["phase"] = "capturing_inventory"
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                    ledger["inventory"] = self._capture_inventory()
                    ledger["phase"] = "initializing"
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                    raise
                ledger["phase"] = "capturing_inventory"
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                if result.returncode != 0:
                    ledger["inventory"] = self._capture_inventory()
                    ledger["phase"] = "initializing"
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                    raise AuthSvcError("initdb failed")
                self._remove_password_file(ledger, password_path, password_identity)
                ledger["runtime_artifacts"] = [
                    item
                    for item in ledger["runtime_artifacts"]
                    if item["name"] != password_path.name
                ]
                password_path = None
                password_identity = None
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                self._fault_at("inventory_capture")
                ledger["inventory"] = self._capture_inventory()
                ledger["phase"] = "initializing"
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                self._write_postgresql_conf(ledger)
                ledger["phase"] = "initialized"
                ledger_identity = self._write_ledger(ledger, ledger_identity)
                self._fault_at("initdb_complete")
                return credential
            except BaseException as original:
                credential.clear()
                if password_path is not None and password_identity is not None:
                    try:
                        self._remove_password_file(ledger, password_path, password_identity)
                    except BaseException as cleanup_error:
                        if isinstance(original, Exception):
                            original.add_note("password cleanup remains unresolved")
                        del cleanup_error
                    else:
                        ledger["runtime_artifacts"] = [
                            item
                            for item in ledger["runtime_artifacts"]
                            if item["name"] != password_path.name
                        ]
                        try:
                            ledger_identity = self._write_ledger(ledger, ledger_identity)
                        except BaseException as ledger_error:
                            if isinstance(original, Exception):
                                original.add_note("password cleanup record was not updated")
                            del ledger_error
                raise

    def _load_owned_ledger(self) -> tuple[dict[str, Any], dict[str, int]]:
        ledger, identity = self._read_ledger()
        return ledger, identity

    def _read_pid_file(self, path: Path) -> int:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise AuthSvcError("postmaster PID file is unavailable") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise AuthSvcError("postmaster PID file is not regular")
            with os.fdopen(descriptor, "r", encoding="ascii", closefd=False) as stream:
                first = stream.readline().strip()
            pid = int(first)
        except (OSError, UnicodeError, ValueError) as exc:
            raise AuthSvcError("postmaster PID file is invalid") from exc
        finally:
            os.close(descriptor)
        if pid <= 1:
            raise AuthSvcError("postmaster PID file is invalid")
        return pid

    def _expected_postgres_executable(self) -> Path:
        return Path(os.path.realpath(_BIN_DIR / "postgres"))

    def _validate_postmaster_process(
        self,
        identity: ProcIdentity,
        pgdata: dict[str, int],
    ) -> None:
        if identity.uid != self.config.service_uid:
            raise OwnershipError("postmaster is not owned by the service user")
        if identity.executable != self._expected_postgres_executable():
            raise OwnershipError("postmaster executable identity does not match PostgreSQL")
        command = identity.command_line
        exact_pair = any(
            command[index] == "-D" and command[index + 1] == str(self.config.pgdata)
            for index in range(len(command) - 1)
        )
        exact_combined = f"-D{self.config.pgdata}" in command
        if not exact_pair and not exact_combined:
            raise OwnershipError("postmaster does not identify this PGDATA exactly")
        if pgdata["dev"] < 0 or pgdata["ino"] < 0:
            raise OwnershipError("postmaster PGDATA identity is invalid")

    def _observe_postmaster(
        self,
        ledger: dict[str, Any],
        recorded: bool,
    ) -> ProcIdentity:
        pgdata = self._pgdata_identity(ledger)
        if pgdata is None:
            raise OwnershipError("postmaster has no owned PGDATA")
        self._assert_pgdata_identity(ledger)
        pg_pid = self._read_pid_file(self.config.pgdata / "postmaster.pid")
        external_path = self.config.runtime / "postmaster.pid"
        try:
            external_info = external_path.lstat()
        except OSError as exc:
            raise AuthSvcError("postmaster PID file is unavailable") from exc
        external_pid = self._read_pid_file(external_path)
        if pg_pid != external_pid:
            raise AuthSvcError("PGDATA and external PID files disagree")
        if recorded:
            expected_pid = next(
                (item for item in ledger["runtime_artifacts"] if item["name"] == "postmaster.pid"),
                None,
            )
            if expected_pid is None:
                raise OwnershipError("runtime PID file has no recorded ownership identity")
            if (
                external_info.st_dev != expected_pid["dev"]
                or external_info.st_ino != expected_pid["ino"]
                or stat.S_IFMT(external_info.st_mode) != expected_pid["mode"]
            ):
                raise OwnershipError("runtime PID file was replaced")
        identity = self._read_proc(pg_pid)
        self._validate_postmaster_process(identity, pgdata)
        if recorded:
            expected = ledger["postmaster"]
            if expected is None:
                raise OwnershipError("no postmaster identity is recorded")
            if (
                expected["pid"] != identity.pid
                or expected["start_time"] != identity.start_time
                or expected["uid"] != identity.uid
            ):
                raise OwnershipError("postmaster identity does not match the ledger")
        return identity

    def _pgctl_status(self) -> subprocess.CompletedProcess[bytes]:
        result = self._run(
            [str(_BIN_DIR / "pg_ctl"), "-D", str(self.config.pgdata), "status"],
            self.config.command_timeout,
        )
        if result.returncode not in (0, 3):
            return subprocess.CompletedProcess(result.args, 4, result.stdout, result.stderr)
        return result

    def _recorded_process_alive(self, recorded: dict[str, Any]) -> bool:
        try:
            identity = self._read_proc(recorded["pid"])
        except FileNotFoundError:
            return False
        except (AuthSvcError, PermissionError, OSError) as exc:
            raise AuthSvcError("postmaster identity is indeterminate") from exc
        return identity.start_time == recorded["start_time"] and identity.uid == recorded["uid"]

    def status(self) -> int:
        """Return 0 for owned running, 3 for definitely stopped, otherwise 4."""

        self._validate_configuration()
        with self._lifecycle_lock(create=self._ledger_path.exists()):
            if not self._ledger_path.exists():
                if not self.config.pgdata.exists():
                    return 3
                try:
                    result = self._pgctl_status()
                except AuthSvcError:
                    return 4
                return 3 if result.returncode == 3 else 4
            ledger, _ = self._load_owned_ledger()
            recorded = ledger["postmaster"]
            if ledger["attempt"] is not None and recorded is None:
                return 4
            if recorded is None:
                try:
                    result = self._pgctl_status()
                except AuthSvcError:
                    return 4
                return 3 if result.returncode == 3 else 4
            try:
                alive = self._recorded_process_alive(recorded)
            except AuthSvcError:
                return 4
            if alive:
                return 0
            try:
                result = self._pgctl_status()
            except AuthSvcError:
                return 4
            if result.returncode != 3:
                return 4
            try:
                self._read_pid_file(self.config.pgdata / "postmaster.pid")
            except AuthSvcError:
                pass
            else:
                return 4
            try:
                self._read_pid_file(self.config.runtime / "postmaster.pid")
            except AuthSvcError:
                return 3
            return 4

    def _stop_recorded(self, ledger: dict[str, Any]) -> None:
        recorded = ledger["postmaster"]
        if recorded is None:
            raise OwnershipError("no postmaster identity is recorded")
        self._assert_private_root_identity(ledger)
        self._assert_managed_identities(ledger, ("pgdata", "runtime"))
        if not self._recorded_process_alive(recorded):
            result = self._pgctl_status()
            if result.returncode == 3:
                return
            raise AuthSvcError("postmaster termination state is indeterminate")
        identity = self._observe_postmaster(ledger, recorded=True)
        result = self._run(
            [
                str(_BIN_DIR / "pg_ctl"),
                "-D",
                str(self.config.pgdata),
                "-m",
                "immediate",
                "-w",
                "-t",
                str(max(1, int(self.config.command_timeout))),
                "stop",
            ],
            self.config.command_timeout,
        )
        if result.returncode != 0:
            raise AuthSvcError("pg_ctl stop failed")
        if self._recorded_process_alive(recorded):
            raise AuthSvcError("postmaster remains alive after stop")
        final = self._pgctl_status()
        if final.returncode != 3:
            raise AuthSvcError("postmaster termination could not be proved")
        del identity

    def _rollback_start(self, ledger: dict[str, Any]) -> None:
        if ledger["postmaster"] is not None:
            self._stop_recorded(ledger)
            return
        attempt = ledger["attempt"]
        if attempt is None:
            raise AuthSvcError("startup rollback has no attributable attempt")
        pgdata = self._pgdata_identity(ledger)
        if pgdata is None:
            raise AuthSvcError("startup rollback has no PGDATA identity")
        if attempt["pgdata_dev"] != pgdata["dev"] or attempt["pgdata_ino"] != pgdata["ino"]:
            raise OwnershipError("startup attempt is not bound to this PGDATA")
        self._assert_private_root_identity(ledger)
        self._assert_managed_identities(ledger, ("pgdata", "runtime"))
        try:
            identity = self._observe_postmaster(ledger, recorded=False)
        except AuthSvcError as exc:
            raise AuthSvcError(
                "startup rollback cannot identify the postmaster; attempt remains unresolved"
            ) from exc
        ledger["postmaster"] = {
            "pid": identity.pid,
            "start_time": identity.start_time,
            "uid": identity.uid,
        }
        self._stop_recorded(ledger)

    def _prepare_runtime_for_start(
        self,
        ledger: dict[str, Any],
        ledger_identity: dict[str, int],
    ) -> dict[str, int]:
        """Prepare only identity-verified runtime artifacts before startup."""

        self._assert_private_root_identity(ledger)
        self._assert_managed_identities(ledger, ("runtime",))
        runtime_identity = ledger["resources"]["runtime"]["identity"]
        if runtime_identity is None:
            raise OwnershipError("runtime root has no recorded ownership identity")
        runtime_fd = os.open(
            self.config.runtime,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            runtime_info = os.fstat(runtime_fd)
            if (
                runtime_info.st_dev != runtime_identity["dev"]
                or runtime_info.st_ino != runtime_identity["ino"]
            ):
                raise OwnershipError("runtime root identity does not match the ledger")

            artifacts = {item["name"]: item for item in ledger["runtime_artifacts"]}
            log_item = artifacts.get("postgresql.log")
            if log_item is None:
                try:
                    os.stat("postgresql.log", dir_fd=runtime_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise OwnershipError("runtime log path is not owned by this lifecycle")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                descriptor = os.open(
                    "postgresql.log",
                    flags,
                    0o600,
                    dir_fd=runtime_fd,
                )
                try:
                    identity = _identity(os.fstat(descriptor))
                    os.fchmod(descriptor, 0o600)
                    os.fsync(descriptor)
                except BaseException:
                    os.close(descriptor)
                    with contextlib.suppress(OSError):
                        os.unlink("postgresql.log", dir_fd=runtime_fd)
                    raise
                else:
                    os.close(descriptor)
                self._fsync_directory(self.config.runtime)
                log_item = {"name": "postgresql.log", **identity}
                ledger["runtime_artifacts"].append(log_item)
                try:
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink("postgresql.log", dir_fd=runtime_fd)
                    raise
            else:
                try:
                    log_info = os.stat(
                        "postgresql.log",
                        dir_fd=runtime_fd,
                        follow_symlinks=False,
                    )
                except OSError as exc:
                    raise OwnershipError("owned runtime log was replaced") from exc
                if (
                    log_info.st_dev != log_item["dev"]
                    or log_info.st_ino != log_item["ino"]
                    or stat.S_IFMT(log_info.st_mode) != log_item["mode"]
                ):
                    raise OwnershipError("owned runtime log was replaced")

            pid_item = artifacts.get("postmaster.pid")
            try:
                pid_info = os.stat(
                    "postmaster.pid",
                    dir_fd=runtime_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                pass
            else:
                if pid_item is None:
                    raise OwnershipError("runtime PID path is not owned by this lifecycle")
                if (
                    pid_info.st_dev != pid_item["dev"]
                    or pid_info.st_ino != pid_item["ino"]
                    or stat.S_IFMT(pid_info.st_mode) != pid_item["mode"]
                ):
                    raise OwnershipError("owned runtime PID file was replaced")
                os.unlink("postmaster.pid", dir_fd=runtime_fd)
                self._fsync_directory(self.config.runtime)
                ledger["runtime_artifacts"] = [
                    item for item in ledger["runtime_artifacts"] if item["name"] != "postmaster.pid"
                ]
                ledger_identity = self._write_ledger(ledger, ledger_identity)
        finally:
            os.close(runtime_fd)
        self._assert_managed_identities(ledger, ("runtime",))
        return ledger_identity

    def start(self) -> None:
        """Start the owned cluster; failed starts roll back before raising."""

        self._validate_configuration()
        with self._lifecycle_lock():
            ledger, ledger_identity = self._load_owned_ledger()
            if ledger["phase"] != "initialized" or ledger["postmaster"] is not None:
                raise AuthSvcError("cluster is not in an initialized stopped state")
            self._assert_private_root_identity(ledger)
            self._assert_managed_identities(
                ledger,
                ("pgdata", "runtime", "sockets", "backups"),
            )
            current = self._pgctl_status()
            if current.returncode == 0:
                raise AuthSvcError("a postmaster is already present")
            if current.returncode != 3:
                raise AuthSvcError("current postmaster state is indeterminate")
            pgdata = self._pgdata_identity(ledger)
            if pgdata is None:
                raise OwnershipError("PGDATA has no recorded identity")
            ledger_identity = self._prepare_runtime_for_start(ledger, ledger_identity)
            ledger["attempt"] = {
                "id": uuid.uuid4().hex,
                "pgdata_dev": pgdata["dev"],
                "pgdata_ino": pgdata["ino"],
            }
            ledger["phase"] = "command_in_progress"
            ledger_identity = self._write_ledger(ledger, ledger_identity)
            try:
                result = self._run(
                    [
                        str(_BIN_DIR / "pg_ctl"),
                        "-D",
                        str(self.config.pgdata),
                        "-l",
                        str(self.config.runtime / "postgresql.log"),
                        "-o",
                        f"-p {self.config.port} -k {self.config.sockets}",
                        "-w",
                        "-t",
                        str(max(1, int(self.config.command_timeout))),
                        "start",
                    ],
                    self.config.command_timeout,
                )
                if result.returncode != 0:
                    raise AuthSvcError("pg_ctl start failed")
                identity = self._observe_postmaster(ledger, recorded=False)
                ledger["postmaster"] = {
                    "pid": identity.pid,
                    "start_time": identity.start_time,
                    "uid": identity.uid,
                }
                self._track_started_artifacts(ledger)
                ledger["attempt"] = None
                ledger["phase"] = "running"
                self._write_ledger(ledger, ledger_identity)
            except BaseException as original:
                try:
                    self._track_started_artifacts(ledger)
                    ledger_identity = self._write_ledger(ledger, ledger_identity)
                except BaseException as evidence_error:
                    if isinstance(original, Exception):
                        original.add_note("startup artifact ownership could not be recorded")
                    del evidence_error
                try:
                    self._rollback_start(ledger)
                except BaseException as rollback_error:
                    if isinstance(original, Exception):
                        original.add_note("owned startup rollback was not proved")
                    raise AuthSvcError(
                        "startup failed and owned rollback was not proved"
                    ) from rollback_error
                ledger["postmaster"] = None
                ledger["attempt"] = None
                ledger["phase"] = "initialized"
                self._write_ledger(ledger, ledger_identity)
                raise

    def _track_started_artifacts(self, ledger: dict[str, Any]) -> None:
        """Record the external PID file created during this start attempt."""

        existing = {item["name"] for item in ledger["runtime_artifacts"]}
        if "postmaster.pid" in existing:
            return
        path = self.config.runtime / "postmaster.pid"
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISREG(info.st_mode):
            ledger["runtime_artifacts"].append({"name": "postmaster.pid", **_identity(info)})

    def stop(self) -> None:
        """Stop only a postmaster whose actual identity is recorded."""

        self._validate_configuration()
        with self._lifecycle_lock():
            ledger, ledger_identity = self._load_owned_ledger()
            if ledger["postmaster"] is None:
                raise OwnershipError("no postmaster identity is recorded")
            self._assert_private_root_identity(ledger)
            self._assert_managed_identities(ledger, ("pgdata", "runtime"))
            self._stop_recorded(ledger)
            ledger["postmaster"] = None
            ledger["attempt"] = None
            ledger["phase"] = "initialized"
            ledger["runtime_artifacts"] = self._remaining_runtime_artifacts(
                ledger["runtime_artifacts"]
            )
            self._write_ledger(ledger, ledger_identity)

    def _remaining_runtime_artifacts(
        self,
        artifacts: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        remaining: list[dict[str, Any]] = []
        for item in artifacts:
            path = self.config.runtime / item["name"]
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if (
                info.st_dev == item["dev"]
                and info.st_ino == item["ino"]
                and stat.S_IFMT(info.st_mode) == item["mode"]
            ):
                remaining.append(item)
        return remaining

    def _delete_pgdata_contents(self, ledger: dict[str, Any]) -> None:
        """Delete contents beneath the positively bound PGDATA root.

        The ledger binds the PGDATA directory inode to this initialization.  Once
        that root was exclusively bound, PostgreSQL may create or replace normal
        relation, WAL, option, and PID files inside it.  Cleanup therefore
        removes the current contents recursively instead of relying on a frozen
        file inventory.  Directory descriptors and no-follow operations prevent
        symlink traversal.  A cross-device directory or a replaced PGDATA root
        stops cleanup.  Same-filesystem bind mounts are not detected by this device
        check.  This is not a hostile-root or hostile-same-UID race-proof guarantee.
        """

        expected = self._pgdata_identity(ledger)
        if expected is None:
            return
        self._assert_private_root_identity(ledger)
        try:
            root_info = self.config.pgdata.lstat()
        except FileNotFoundError:
            return
        if not _same_identity(self.config.pgdata, expected):
            raise OwnershipError("PGDATA identity does not match the ownership ledger")
        root_device = root_info.st_dev

        def assert_root_identity() -> None:
            if not _same_identity(self.config.pgdata, expected):
                raise OwnershipError("PGDATA root was replaced during cleanup")

        def remove_contents(directory_fd: int) -> None:
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    assert_root_identity()
                    name = entry.name
                    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        if info.st_dev != root_device:
                            raise OwnershipError("PGDATA contains a mounted directory")
                        child_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                        child_fd = os.open(name, child_flags, dir_fd=directory_fd)
                        try:
                            child_info = os.fstat(child_fd)
                            if child_info.st_dev != info.st_dev or child_info.st_ino != info.st_ino:
                                raise OwnershipError("PGDATA child was replaced during cleanup")
                            remove_contents(child_fd)
                            assert_root_identity()
                            os.rmdir(name, dir_fd=directory_fd)
                        finally:
                            os.close(child_fd)
                    else:
                        os.unlink(name, dir_fd=directory_fd)

        root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        root_fd = os.open(self.config.pgdata, root_flags)
        try:
            opened = os.fstat(root_fd)
            if opened.st_dev != expected["dev"] or opened.st_ino != expected["ino"]:
                raise OwnershipError("PGDATA identity changed before cleanup")
            remove_contents(root_fd)
            assert_root_identity()
        finally:
            os.close(root_fd)

    def _delete_runtime_artifacts(self, ledger: dict[str, Any]) -> None:
        self._assert_private_root_identity(ledger)
        runtime_identity = ledger["resources"]["runtime"]["identity"]
        if runtime_identity is None:
            runtime_item = ledger["resources"]["runtime"]
            if (
                runtime_item["state"] == "planned"
                and not runtime_item["created"]
                and not ledger["runtime_artifacts"]
            ):
                try:
                    self.config.runtime.lstat()
                except FileNotFoundError:
                    return
            raise OwnershipError("runtime root has no recorded ownership identity")
        try:
            runtime_fd = os.open(
                self.config.runtime,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
        except FileNotFoundError:
            return
        try:
            runtime_info = os.fstat(runtime_fd)
            if (
                runtime_info.st_dev != runtime_identity["dev"]
                or runtime_info.st_ino != runtime_identity["ino"]
            ):
                raise OwnershipError("runtime root identity does not match the ledger")
            for item in ledger["runtime_artifacts"]:
                try:
                    info = os.stat(
                        item["name"],
                        dir_fd=runtime_fd,
                        follow_symlinks=False,
                    )
                except FileNotFoundError:
                    continue
                if (
                    info.st_dev != item["dev"]
                    or info.st_ino != item["ino"]
                    or stat.S_IFMT(info.st_mode) != item["mode"]
                ):
                    raise OwnershipError("a runtime artifact was replaced")
                if stat.S_ISDIR(info.st_mode):
                    raise OwnershipError("a runtime artifact is unexpectedly a directory")
                for attempt in range(3):
                    try:
                        os.unlink(item["name"], dir_fd=runtime_fd)
                    except OSError:
                        if attempt == 2:
                            raise
                        continue
                    break
        finally:
            os.close(runtime_fd)

    def _delete_created_resources(self, ledger: dict[str, Any]) -> None:
        self._assert_private_root_identity(ledger)
        parent_fd = os.open(
            self.config.private_root,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            parent_info = os.fstat(parent_fd)
            if (
                parent_info.st_dev != ledger["private_root"]["dev"]
                or parent_info.st_ino != ledger["private_root"]["ino"]
            ):
                raise OwnershipError("private parent identity changed")
            for name in reversed(_MANAGED_NAMES):
                item = ledger["resources"][name]
                if not item["created"]:
                    continue
                identity = item["identity"]
                if identity is None:
                    raise OwnershipError("owned directory has no positive creation identity")
                try:
                    info = os.stat(
                        name,
                        dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                except FileNotFoundError:
                    continue
                if (
                    info.st_dev != identity["dev"]
                    or info.st_ino != identity["ino"]
                    or stat.S_IFMT(info.st_mode) != identity["mode"]
                ):
                    raise OwnershipError(f"owned {name} directory was replaced")
                try:
                    os.rmdir(name, dir_fd=parent_fd)
                except OSError as exc:
                    raise AuthSvcError(f"owned {name} directory is not empty") from exc
        finally:
            os.close(parent_fd)

    def cleanup(self) -> None:
        """Remove only positively identified invocation resources."""

        if self._credential is not None:
            self._credential.clear()
        self._validate_configuration()
        with self._lifecycle_lock(create=self._ledger_path.exists()) as locked:
            if not locked or not self._ledger_path.exists():
                try:
                    self.config.pgdata.lstat()
                except FileNotFoundError:
                    return
                with os.scandir(self.config.pgdata) as entries:
                    if next(entries, None) is not None:
                        raise AuthSvcError("cleanup cannot prove resource ownership")
                return
            ledger, ledger_identity = self._load_owned_ledger()
            if self._termination_unproved or ledger["phase"] == "termination_unproved":
                raise AuthSvcError("cleanup is blocked because command termination is unproved")
            if ledger["phase"] == "command_in_progress":
                if ledger["attempt"] is not None and ledger["postmaster"] is None:
                    raise AuthSvcError(
                        "cleanup is blocked because the startup attempt is unresolved "
                        "and command termination is unproved"
                    )
                raise AuthSvcError("cleanup is blocked because command termination is unproved")
            recorded = ledger["postmaster"]
            if recorded is None and ledger["attempt"] is not None:
                raise AuthSvcError("cleanup is blocked because the startup attempt is unresolved")
            for item in ledger["resources"].values():
                if item["created"] and item["identity"] is None:
                    raise AuthSvcError(
                        "cleanup is blocked because a managed root ownership is unresolved"
                    )
            if recorded is not None and self._recorded_process_alive(recorded):
                raise AuthSvcError("cleanup is blocked because the postmaster remains alive")
            pre_init = (
                ledger["phase"]
                in {
                    "creating",
                    "directories_ready",
                    "capturing_inventory",
                    "initializing",
                }
                and recorded is None
            )
            if not pre_init:
                result = self._pgctl_status()
                if result.returncode != 3:
                    raise AuthSvcError("cleanup is blocked because postmaster state is unknown")
            self._assert_private_root_identity(ledger)
            self._assert_managed_identities(ledger, allow_missing=True)
            ledger["phase"] = "cleanup"
            ledger_identity = self._write_ledger(ledger, ledger_identity)
            try:
                self._delete_runtime_artifacts(ledger)
                self._delete_pgdata_contents(ledger)
                self._delete_created_resources(ledger)
            except AuthSvcError:
                raise
            except OSError as exc:
                raise AuthSvcError("cleanup is incomplete") from exc
            if not _same_identity(self._ledger_path, ledger_identity):
                raise OwnershipError("ownership ledger was replaced")
            self._ledger_path.unlink()
            self._fsync_directory(self.config.private_root)

    def oneshot_bootstrap_credential(
        self,
        credential: OneShotCredential,
        consumer: Callable[[bytearray], _T],
    ) -> _T:
        """Consume the bootstrap credential once for the future SQL bootstrap."""

        return credential.consume(consumer)
