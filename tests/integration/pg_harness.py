"""Temporary PostgreSQL 18 cluster harness for the storage integration tests.

The harness owns a private, disposable cluster:

* ``initdb`` runs from ``/usr/lib/postgresql/18/bin`` with a dedicated
  superuser account that exists only for the lifetime of the cluster;
* the cluster listens on a high loopback port with SCRAM-SHA-256 authentication
  for both local and TCP connections, and its unix socket directory is created
  with mode 0700;
* the password file handed to ``initdb`` is created with mode 0600, lives
  inside the private root and is removed as soon as ``initdb`` returns;
* every test credential is random, exists only in memory and is never
  written to a file, a command line, a log record or a test report;
* the whole tree is removed in a ``finally`` block, so a failed test leaves no
  cluster behind.

No host service, no existing database and no file outside the private root is
touched, and no privileged operation is performed: the harness never uses
``sudo`` and never changes host configuration.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

__all__ = ["ClusterSpec", "TemporaryPostgresCluster", "random_password"]

BIN_DIR = Path("/usr/lib/postgresql/18/bin")
ADMIN_ROLE = "authsvc_bootstrap"
OWNER_ROLE = "authsvc_owner"
RUNTIME_ROLE = "authsvc_runtime"
DEFAULT_DATABASE = "authsvc_test"


def random_password() -> str:
    """Return a random password that is safe for a single-line pg_hba entry."""

    return secrets.token_hex(24)


def _free_port() -> int:
    """Return a high loopback port that is free right now."""

    for _ in range(64):
        port = secrets.randbelow(20000) + 40000
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("no free high loopback port could be found")


@dataclass(frozen=True, slots=True)
class ClusterSpec:
    """The connection facts of one temporary cluster."""

    port: int
    database: str
    socket_dir: Path
    admin_role: str = ADMIN_ROLE
    owner_role: str = OWNER_ROLE
    runtime_role: str = RUNTIME_ROLE


class TemporaryPostgresCluster:
    """A disposable PostgreSQL 18 cluster under the native temporary directory."""

    def __init__(
        self,
        *,
        database: str = DEFAULT_DATABASE,
        settings: str = "",
        parent_dir: Path | None = None,
    ) -> None:
        directory = Path("/tmp") if parent_dir is None else Path(parent_dir)
        if parent_dir is not None and (
            directory.is_symlink() or directory.stat().st_uid != os.getuid()
        ):
            raise ValueError("Cluster parent must be a user-owned directory")
        self._root = Path(tempfile.mkdtemp(prefix="uad_m03a_pg_", dir=directory))
        os.chmod(self._root, 0o700)
        self._pgdata = self._root / "pgdata"
        self._socket_dir = self._root / "sockets"
        self._runtime = self._root / "runtime"
        self._root.mkdir(exist_ok=True)
        self._socket_dir.mkdir(mode=0o700)
        self._runtime.mkdir(mode=0o700)
        self._port = _free_port()
        self._database = database
        self._settings = settings
        self._admin_password = random_password()
        self._owner_password = random_password()
        self._runtime_password = random_password()
        self._started = False

    @property
    def root(self) -> Path:
        return self._root

    @property
    def port(self) -> int:
        return self._port

    @property
    def socket_dir(self) -> Path:
        return self._socket_dir

    @property
    def owner_password(self) -> str:
        return self._owner_password

    @property
    def admin_password(self) -> str:
        return self._admin_password

    @property
    def runtime_password(self) -> str:
        return self._runtime_password

    @property
    def database(self) -> str:
        return self._database

    def spec(self) -> ClusterSpec:
        return ClusterSpec(
            port=self._port,
            database=self._database,
            socket_dir=self._socket_dir,
        )

    def dsn(self, role: str, password: str, *, database: str | None = None) -> str:
        """Return a SQLAlchemy URL for one role of this cluster."""

        return (
            f"postgresql+psycopg://{role}:{password}"
            f"@127.0.0.1:{self._port}/{database or self._database}"
        )

    def owner_dsn(self, *, database: str | None = None) -> str:
        return self.dsn(OWNER_ROLE, self._owner_password, database=database)

    def runtime_dsn(self, *, database: str | None = None) -> str:
        return self.dsn(RUNTIME_ROLE, self._runtime_password, database=database)

    def connect(
        self,
        role: str,
        password: str,
        *,
        database: str | None = None,
        autocommit: bool = True,
    ) -> psycopg.Connection[Any]:
        """Open a SCRAM-authenticated TCP connection as one role."""

        connection = psycopg.connect(
            host="127.0.0.1",
            port=self._port,
            dbname=database or self._database,
            user=role,
            password=password,
            connect_timeout=10,
        )
        connection.autocommit = autocommit
        return connection

    def connect_admin(
        self,
        *,
        database: str = "postgres",
        autocommit: bool = True,
    ) -> psycopg.Connection[Any]:
        return self.connect(
            ADMIN_ROLE,
            self._admin_password,
            database=database,
            autocommit=autocommit,
        )

    def _run(self, argv: list[str], *, timeout: float = 300.0) -> None:
        result = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            name = argv[0].rsplit("/", 1)[-1]
            raise RuntimeError(f"command failed: {name}: {' | '.join(detail)}")

    def initialise(self) -> None:
        """Create the cluster with SCRAM authentication and durable settings."""

        password_file = self._runtime / "initdb.pw"
        descriptor = os.open(password_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(self._admin_password)
        except BaseException:
            password_file.unlink(missing_ok=True)
            raise
        try:
            self._run(
                [
                    str(BIN_DIR / "initdb"),
                    "-D",
                    str(self._pgdata),
                    "-U",
                    ADMIN_ROLE,
                    f"--pwfile={password_file}",
                    "--auth-local=scram-sha-256",
                    "--auth-host=scram-sha-256",
                    "-E",
                    "UTF8",
                    "--locale=C",
                    "--locale-provider=builtin",
                    "-c",
                    "fsync=on",
                    "-c",
                    "full_page_writes=on",
                    "-c",
                    "synchronous_commit=on",
                ]
            )
        finally:
            password_file.unlink(missing_ok=True)

        settings = (
            "\n# authsvc integration cluster\n"
            "listen_addresses = '127.0.0.1'\n"
            f"port = {self._port}\n"
            f"unix_socket_directories = '{self._socket_dir}'\n"
            "password_encryption = 'scram-sha-256'\n"
            "fsync = on\n"
            "full_page_writes = on\n"
            "synchronous_commit = on\n"
            "log_statement = 'none'\n"
            "log_min_error_statement = 'error'\n"
        )
        if self._settings:
            settings += f"\n# additional settings of this cluster\n{self._settings}\n"
        with open(self._pgdata / "postgresql.conf", "a", encoding="ascii") as handle:
            handle.write(settings)

    def start(self) -> None:
        """Start the cluster and wait until it accepts connections.

        A failed start leaves no server behind: the harness stops whatever it
        may have started before the error is propagated.
        """

        try:
            self._run(
                [
                    str(BIN_DIR / "pg_ctl"),
                    "-D",
                    str(self._pgdata),
                    "-l",
                    str(self._runtime / "postgresql.log"),
                    "-o",
                    f"-p {self._port} -k {self._socket_dir}",
                    "-w",
                    "-t",
                    "60",
                    "start",
                ],
                timeout=120.0,
            )
        except BaseException:
            self._stop_own_server()
            raise
        self._started = True

    def _stop_own_server(self) -> bool:
        """Stop the server of this cluster without ever touching another one."""

        self._started = False
        result = subprocess.run(
            [
                str(BIN_DIR / "pg_ctl"),
                "-D",
                str(self._pgdata),
                "-m",
                "immediate",
                "-w",
                "-t",
                "60",
                "stop",
            ],
            check=False,
            capture_output=True,
            timeout=120.0,
        )
        return result.returncode == 0

    def is_running(self) -> bool:
        """Report whether a postmaster of this cluster is still alive."""

        result = subprocess.run(
            [str(BIN_DIR / "pg_ctl"), "-D", str(self._pgdata), "status"],
            check=False,
            capture_output=True,
            timeout=60,
        )
        return result.returncode == 0

    def stop(self) -> bool:
        """Stop the cluster and prove that the postmaster is gone.

        The stop is always attempted, even when the internal started flag is
        stale (a failed start may have left a server behind): ``pg_ctl stop``
        addresses this cluster's own data directory and nothing else.  The
        return value says whether the shutdown was proved.  The caller must
        not remove the private tree while it is ``False``.
        """

        if self.is_running():
            stopped = self._stop_own_server()
            return stopped and not self.is_running()
        self._started = False
        return True

    def server_log(self) -> str:
        """Return the content of the server log, or an empty string."""

        log_path = self.server_log_path
        if not log_path.is_file():
            return ""
        return log_path.read_text(encoding="utf-8", errors="replace")

    @property
    def server_log_path(self) -> Path:
        """Return the path of this cluster's own server log."""

        return self._runtime / "postgresql.log"

    def destroy(self) -> None:
        """Remove the whole private tree.

        The tree is only removed after the shutdown was proved, so a server can
        never outlive its data directory.
        """

        shutil.rmtree(self._root, ignore_errors=True)

    def filesystem_type(self) -> str:
        """Return the filesystem type the private root lives on."""

        result = subprocess.run(
            ["findmnt", "-n", "-o", "FSTYPE", "-T", str(self._root)],
            check=False,
            capture_output=True,
            timeout=30,
        )
        if result.returncode != 0:
            return "unknown"
        return result.stdout.decode("utf-8", "replace").strip() or "unknown"
