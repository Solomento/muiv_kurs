"""Persistent user-owned controller database; credentials stay in Secret Service."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
from pathlib import Path
from uuid import uuid4

import psycopg
from sqlalchemy import URL

from authsvc.secrets.port import SecretRef, SecretValue
from authsvc.storage.migration import MigrationSettings, default_ini_path, upgrade_to_head
from authsvc.storage.roles_sql import create_application_database, provision_roles

BIN = Path("/usr/lib/postgresql/18/bin")


def validate_private_root(path: Path) -> Path:
    path = Path(path).absolute()
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError("Private data paths must not contain symbolic links")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_uid != os.getuid():
        raise ValueError("Private data directory belongs to another user")
    path.chmod(0o700)
    return path


def write_config(path: Path, config: dict) -> None:
    def check(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key.lower() in {"password", "token", "secret", "unlock"}:
                    raise ValueError("Credential values cannot be saved in configuration")
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)

    check(config)
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Configuration symlinks are refused")
    temporary = path.with_name(path.name + ".new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_config(path: Path) -> dict:
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise ValueError("Configuration must be an owned regular file")
    if path.stat().st_mode & 0o077:
        raise ValueError("Configuration must be private (0600)")
    return json.loads(path.read_text(encoding="utf-8"))


class LocalDatabase:
    def __init__(self, config: dict, backend):
        self.config, self.backend = config, backend
        self.root = validate_private_root(Path(config["runtime_root"]) / "controller-db")
        self.pgdata = self.root / "pgdata"
        self.sockets = validate_private_root(self.root / "sockets")

    def _run(self, args: list[str], *, input_value: bytes | None = None) -> None:
        result = subprocess.run(args, input=input_value, capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError("Local database command failed: " + Path(args[0]).name)

    def password(self, role: str) -> str:
        db = self.config["database"]
        ref = db["password_ref"] if role == "runtime" else db[f"{role}_password_ref"]
        value = self.backend.get(SecretRef(ref), 1)
        if value is None:
            raise RuntimeError("Required database credential is unavailable")
        return value.reveal()

    def initialize(self) -> None:
        if self.pgdata.exists():
            if not (self.pgdata / "PG_VERSION").is_file():
                raise RuntimeError("Incomplete database initialization; inspect private data")
            return
        for role in ("admin", "owner", "runtime"):
            ref_key = "password_ref" if role == "runtime" else f"{role}_password_ref"
            ref = SecretRef(self.config["database"][ref_key])
            if self.backend.get(ref, 1) is None:
                self.backend.put(ref, 1, SecretValue(secrets.token_hex(32)))
        self._run(
            [
                str(BIN / "initdb"),
                "-D",
                str(self.pgdata),
                "-U",
                "authsvc_bootstrap",
                "--pwfile=/dev/stdin",
                "--auth-local=scram-sha-256",
                "--auth-host=scram-sha-256",
                "-E",
                "UTF8",
                "--locale=C",
                "--locale-provider=builtin",
            ],
            input_value=(self.password("admin") + "\n").encode(),
        )
        settings = (
            "\nlisten_addresses = '127.0.0.1'\n"
            f"port = {int(self.config['database']['port'])}\n"
            f"unix_socket_directories = '{self.sockets}'\n"
            "fsync = on\nfull_page_writes = on\nsynchronous_commit = on\n"
            "password_encryption = 'scram-sha-256'\nlog_statement = 'none'\n"
            "log_min_error_statement = 'error'\nmax_connections = 30\nshared_buffers = '32MB'\n"
        )
        with (self.pgdata / "postgresql.conf").open("a") as handle:
            handle.write(settings)
        self.start()
        try:
            with psycopg.connect(
                host="127.0.0.1",
                port=self.config["database"]["port"],
                dbname="postgres",
                user="authsvc_bootstrap",
                password=self.password("admin"),
                autocommit=True,
            ) as connection:
                provision_roles(
                    connection,
                    owner_password=self.password("owner"),
                    runtime_password=self.password("runtime"),
                )
                create_application_database(
                    connection, database=self.config["database"]["database"]
                )
            self.migrate()
        except BaseException:
            self.stop()
            raise

    def migrate(self) -> None:
        db = self.config["database"]
        url = URL.create(
            "postgresql+psycopg",
            username="authsvc_owner",
            password=self.password("owner"),
            host=db["host"],
            port=db["port"],
            database=db["database"],
        )
        ini = default_ini_path()
        upgrade_to_head(
            MigrationSettings(
                owner_dsn=url.render_as_string(hide_password=False),
                ini_path=ini,
                script_location=ini.parent / "migrations",
            )
        )

    def is_running(self) -> bool:
        return (
            subprocess.run(
                [str(BIN / "pg_ctl"), "-D", str(self.pgdata), "status"],
                capture_output=True,
                timeout=10,
            ).returncode
            == 0
        )

    def start(self) -> None:
        if not self.is_running():
            self._run(
                [
                    str(BIN / "pg_ctl"),
                    "-D",
                    str(self.pgdata),
                    "-l",
                    str(self.root / "postgresql.private.log"),
                    "-w",
                    "-t",
                    "60",
                    "start",
                ]
            )

    def stop(self) -> None:
        if self.is_running():
            self._run([str(BIN / "pg_ctl"), "-D", str(self.pgdata), "-m", "fast", "-w", "stop"])


def initial_config(runtime_root: Path, *, code_root: Path, docker_config: Path) -> dict:
    root = validate_private_root(runtime_root)
    installation = uuid4()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    prefix = f"authsvc/control-db/{installation.hex}"
    return {
        "installation_id": str(installation),
        "runtime_root": str(root),
        "api": {"host": "127.0.0.1", "port": 8765},
        "database": {
            "host": "127.0.0.1",
            "port": port,
            "database": "authsvc",
            "user": "authsvc_runtime",
            "password_ref": prefix + "/runtime",
            "password_version": 1,
            "owner_password_ref": prefix + "/owner",
            "admin_password_ref": prefix + "/admin",
        },
        "docker": {
            "context": "authsvc-owned",
            "config_dir": str(docker_config),
            "stand_root": str(root / "stands"),
            "accepted_pins": str(code_root / "config" / "accepted-pins.json"),
        },
        "worker": {"lock_path": str(root / "worker.lock"), "poll_interval_s": 0.5},
    }
