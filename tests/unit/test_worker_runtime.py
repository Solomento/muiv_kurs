import threading
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import ConfigError

pytestmark = pytest.mark.unit


def test_worker_file_lock_rejects_second_owner(tmp_path):
    from authsvc.worker.worker import WorkerLock

    with (
        WorkerLock(tmp_path / "worker.lock"),
        pytest.raises(ConfigError),
        WorkerLock(tmp_path / "worker.lock"),
    ):
        pass
    with WorkerLock(tmp_path / "worker.lock"):
        pass


def test_worker_stops_gracefully_after_current_iteration(tmp_path):
    from authsvc.worker.worker import Worker

    stop = threading.Event()
    calls = []
    rid = uuid4()

    def process():
        calls.append("effect-completed")
        stop.set()
        return rid

    worker = Worker(
        SimpleNamespace(process_next=process), lock_path=tmp_path / "worker.lock", stop_event=stop
    )
    worker.run(handle_signals=False)
    assert calls == ["effect-completed"]


def test_runtime_config_refuses_remote_or_secret_value():
    from authsvc.launcher.runtime import validate_config

    with pytest.raises(ConfigError):
        validate_config({"password": "plaintext"})
    with pytest.raises(ConfigError):
        validate_config({"api": {"host": "0.0.0.0"}})


def test_factory_wires_services_without_opening_db_or_docker(tmp_path, monkeypatch):
    from pathlib import Path

    import authsvc.launcher.runtime as module
    from authsvc.secrets.port import BackendHealth, SecretValue

    calls = []

    class Backend:
        def probe(self):
            calls.append("probe")
            return BackendHealth(True, "test-double", "available")

        def get(self, ref, version):
            calls.append((str(ref), version))
            return SecretValue("not-persisted")

    def guard(base, candidate):
        return Path(candidate).resolve()

    monkeypatch.setattr(module, "resolve_allowed_path", guard)
    monkeypatch.setattr("authsvc.adapters.deployment.compose_adapter.resolve_allowed_path", guard)
    config = {
        "installation_id": str(uuid4()),
        "runtime_root": str(tmp_path),
        "api": {"host": "127.0.0.1", "port": 8765},
        "database": {
            "host": "127.0.0.1",
            "port": 55432,
            "database": "authsvc",
            "user": "authsvc_runtime",
            "password_ref": "authsvc/control-db/runtime",
            "password_version": 1,
        },
        "docker": {
            "context": "authsvc-owned",
            "config_dir": str(tmp_path / "docker-config"),
            "stand_root": str(tmp_path / "stands"),
        },
    }
    runtime = module.build_runtime(config, backend=Backend())
    try:
        assert runtime.worker.executor is runtime.executor
        assert runtime.api.planner is runtime.planner
        assert runtime.planner.resume_readback == runtime.executor.resume_readback
        assert calls == ["probe"]
        assert "not-persisted" not in repr(runtime.config)
    finally:
        runtime.close()


def test_connection_credentials_are_resolved_before_the_db_callback():
    from authsvc.launcher.runtime import connected_session_factory
    from authsvc.storage.session import DatabaseTransactions

    events = []

    class Session:
        def connection(self):
            events.append("os-password-and-db-connect")

        def commit(self):
            events.append("commit")

        def close(self):
            events.append("close")

        def rollback(self):
            events.append("rollback")

    tx = DatabaseTransactions(connected_session_factory(Session))
    tx.run_db_tx(lambda uow: events.append("db-only-callback"))
    assert events == ["os-password-and-db-connect", "db-only-callback", "commit", "close"]
