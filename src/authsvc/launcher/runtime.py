"""Wire the service from nonsecret settings and explicit OS-secret references.

Constructing this object starts no database, daemon, worker, HTTP listener or
container. Database connections obtain their password from the Secret Service
for each new physical connection; settings never carry credential values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from sqlalchemy.orm import sessionmaker

from authsvc.adapters.deployment.compose_adapter import DeploymentAdapter
from authsvc.adapters.iam.service import IAMAdapter
from authsvc.api.router import APIApp
from authsvc.auth.sessions import AuthService
from authsvc.core.clock import SystemClock
from authsvc.core.errors import AuthSvcError, ConfigError
from authsvc.model.paths import resolve_allowed_path
from authsvc.planner.service import PlannerService
from authsvc.runsvc.executor import Executor
from authsvc.secrets.libsecret_backend import LibsecretBackend
from authsvc.secrets.port import SecretRef, validate_version
from authsvc.secrets.redact import Redactor, require_nonsecret_payload
from authsvc.secrets.versioning import VersioningService
from authsvc.storage.session import DatabaseTransactions, runtime_engine
from authsvc.worker.worker import Worker

_TOP = {"installation_id", "runtime_root", "api", "database", "docker", "worker"}
_SECTIONS = {
    "api": {"host", "port"},
    "database": {
        "host",
        "port",
        "database",
        "user",
        "password_ref",
        "password_version",
        "owner_password_ref",
        "admin_password_ref",
    },
    "docker": {"context", "config_dir", "stand_root", "accepted_pins", "binary"},
    "worker": {"lock_path", "poll_interval_s"},
}


def _pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ConfigError("Local settings contain a duplicate key.")
        result[name] = value
    return result


def load_config(source):
    if isinstance(source, Mapping):
        return validate_config(dict(source))
    path = Path(source)
    try:
        if path.stat().st_size > 256 * 1024:
            raise ConfigError("Local settings exceed 256 KiB.")
        raw = path.read_bytes()
        if path.suffix == ".toml":
            import tomllib

            config = tomllib.loads(raw.decode("utf-8"))
        else:
            config = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except OSError, ValueError, UnicodeError:
        raise ConfigError("Nonsecret local settings could not be read.") from None
    return validate_config(config)


def validate_config(config):
    if not isinstance(config, dict) or set(config) - _TOP:
        raise ConfigError("Local settings contain an unknown top-level key.")
    require_nonsecret_payload(config)
    for name, allowed in _SECTIONS.items():
        section = config.get(name, {})
        if not isinstance(section, dict) or set(section) - allowed:
            raise ConfigError("Local settings contain an unknown section field.")
    if not {"installation_id", "runtime_root", "database", "docker"} <= set(config):
        raise ConfigError("Local settings omit required nonsecret metadata.")
    try:
        UUID(str(config["installation_id"]))
    except ValueError, TypeError, KeyError:
        raise ConfigError("Installation identifier is invalid.") from None
    api = {"host": "127.0.0.1", "port": 8765, **config.get("api", {})}
    database = dict(config["database"])
    docker = dict(config["docker"])
    worker = dict(config.get("worker", {}))
    if api["host"] != "127.0.0.1" or database.get("host") != "127.0.0.1":
        raise ConfigError("API and database settings must use IPv4 loopback.")
    for port in (api.get("port"), database.get("port")):
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ConfigError("Local service port is invalid.")
    if (
        database.get("user") != "authsvc_runtime"
        or not isinstance(database.get("database"), str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", database["database"])
    ):
        raise ConfigError("Application database role or name is invalid.")
    try:
        SecretRef(database["password_ref"])
        validate_version(database["password_version"])
    except KeyError, ValueError, TypeError:
        raise ConfigError("Database credential reference/version is invalid.") from None
    for name in ("owner_password_ref", "admin_password_ref"):
        if name in database:
            try:
                SecretRef(database[name])
            except ValueError, TypeError:
                raise ConfigError("Administrative OS credential reference is invalid.") from None
    required = {"context", "config_dir", "stand_root"}
    if not required <= docker.keys():
        raise ConfigError("Dedicated rootless Docker settings are incomplete.")
    runtime_root = Path(config["runtime_root"])
    if not runtime_root.is_absolute():
        raise ConfigError("Runtime root must be an absolute native path.")
    for value in (
        docker["config_dir"],
        docker["stand_root"],
        worker.get("lock_path", runtime_root / "worker.lock"),
    ):
        if not Path(value).is_absolute():
            raise ConfigError("Runtime paths must be absolute.")
    return {
        "installation_id": str(UUID(str(config["installation_id"]))),
        "runtime_root": str(runtime_root),
        "api": api,
        "database": database,
        "docker": docker,
        "worker": {
            "lock_path": str(runtime_root / "worker.lock"),
            "poll_interval_s": 0.5,
            **worker,
        },
    }


@dataclass(slots=True)
class Runtime:
    config: dict
    engine: object
    tx: object
    backend: object
    clock: object
    auth: object
    planner: object
    versioning: object
    deployment: object
    iam: object
    executor: object
    api: object
    worker: object

    @property
    def api_app(self):
        return self.api

    def close(self):
        self.worker.stop()
        self.engine.dispose()


def connected_session_factory(maker):
    """Resolve OS credential/physical connection before the retried DB-only callback."""

    def create():
        session = maker()
        try:
            session.connection()
        except BaseException:
            session.close()
            raise
        return session

    return create


def build_runtime(config, *, backend=None, password_provider=None, clock=None, verify_backend=True):
    config = load_config(config)
    runtime_root = Path(config["runtime_root"])
    runtime_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    runtime_root = resolve_allowed_path(runtime_root, runtime_root)
    docker = config["docker"]
    for name in ("config_dir", "stand_root"):
        resolve_allowed_path(runtime_root, Path(docker[name]))
    lock_path = resolve_allowed_path(runtime_root, Path(config["worker"]["lock_path"]))
    backend = backend or LibsecretBackend()
    health = backend.probe() if verify_backend else None
    if verify_backend and health.available is not True:
        raise AuthSvcError("Explicit OS Secret Service backend is unavailable.")
    redactor = Redactor()
    database = config["database"]
    if password_provider is None:
        ref = SecretRef(database["password_ref"])
        version = database["password_version"]

        def password_provider():
            value = backend.get(ref, version)
            if value is None:
                raise AuthSvcError("OS-stored runtime database credential is unavailable.")
            redactor.register(value)
            return value.reveal()

    engine = runtime_engine(
        host=database["host"],
        port=database["port"],
        database=database["database"],
        user=database["user"],
        password_provider=password_provider,
    )
    tx = DatabaseTransactions(
        connected_session_factory(sessionmaker(bind=engine, expire_on_commit=False))
    )
    clock = clock or SystemClock()
    auth = AuthService(tx, clock)
    pins = docker.get(
        "accepted_pins", Path(__file__).resolve().parents[3] / "config" / "accepted-pins.json"
    )
    deployment = DeploymentAdapter(
        context=docker["context"],
        stand_root=docker["stand_root"],
        secret_backend=backend,
        accepted_pins=pins,
        docker_config_dir=docker["config_dir"],
        docker_binary=docker.get("binary", "docker"),
    )
    iam = IAMAdapter(secret_backend=backend, deployment=deployment)
    executor = Executor(tx, deployment, iam, backend, clock)
    planner = PlannerService(
        tx, auth, clock, readback=deployment.probe_state, resume_readback=executor.resume_readback
    )
    versioning = VersioningService(
        tx,
        auth,
        backend,
        clock,
        backend_verified=bool(health and health.available),
        runtime_rotation_enabled=False,
        redactor=redactor,
    )
    api = APIApp(
        tx,
        auth,
        planner,
        versioning,
        executor,
        deployment,
        iam,
        backend,
        installation_id=UUID(config["installation_id"]),
        body_limit=256 * 1024,
    )
    worker = Worker(
        executor, lock_path=lock_path, poll_interval_s=config["worker"]["poll_interval_s"]
    )
    return Runtime(
        config,
        engine,
        tx,
        backend,
        clock,
        auth,
        planner,
        versioning,
        deployment,
        iam,
        executor,
        api,
        worker,
    )


create_runtime = build_runtime
