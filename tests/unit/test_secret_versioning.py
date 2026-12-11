from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import AuthSvcError
from authsvc.secrets.port import BackendHealth, SecretValue
from authsvc.storage.repo_secrets import SecretRefRow

pytestmark = pytest.mark.unit


class DB:
    def __init__(self):
        self.active = False
        self.rows = []
        self.events = []
        self.environment = SimpleNamespace(id=uuid4(), project_id=uuid4(), installation_id=uuid4())

    def run_db_tx(self, callback):
        assert not self.active
        self.active = True
        try:
            return callback(self)
        finally:
            self.active = False


class Auth:
    def __init__(self, db):
        self.db = db

    def execute(self, token, action, scope, callback):
        assert token == "token"
        assert action == "RA-10"
        self.db.events.append("auth")
        return self.db.run_db_tx(
            lambda uow: callback(
                uow,
                SimpleNamespace(
                    user_id=uuid4(), assignments=(SimpleNamespace(role_code="administrator"),)
                ),
            )
        )


class Repo:
    def __init__(self, uow):
        self.db = uow

    def get_active(self, env, name):
        return next(
            (row for row in reversed(self.db.rows) if row.name == name and row.state == "active"),
            None,
        )

    def stage_secret(self, **values):
        self.db.events.append("stage")
        row = SecretRefRow(
            values["ref_id"],
            values["environment_id"],
            values["name"],
            values["secret_class"],
            values["version"],
            None,
            "staged",
        )
        self.db.rows.append(row)
        return row

    def activate_secret(self, *, environment_id, name, version, invalidated_at):
        self.db.events.append("activate")
        index = next(
            i for i, r in enumerate(self.db.rows) if r.name == name and r.version == version
        )
        self.db.rows[index] = replace(self.db.rows[index], state="active", active_version=version)
        return self.db.rows[index]


class Backend:
    def __init__(self, db):
        self.db = db
        self.fail = False
        self.values = {}

    def probe(self):
        assert not self.db.active
        self.db.events.append("probe")
        return BackendHealth(True, "unit-test-backend", "in-process test double")

    def put(self, ref, version, value):
        assert not self.db.active
        self.db.events.append("put")
        if self.fail:
            raise RuntimeError("planted-private-value")
        self.values[(ref.value, version)] = value

    def get(self, ref, version):
        assert not self.db.active
        self.db.events.append("verify")
        return self.values.get((ref.value, version))


@pytest.fixture
def versioning(monkeypatch):
    import authsvc.secrets.versioning as mod

    db = DB()
    backend = Backend(db)
    monkeypatch.setattr(mod, "SecretRefRepo", Repo)
    monkeypatch.setattr(
        mod, "EnvironmentRepo", lambda uow: SimpleNamespace(get=lambda env: db.environment)
    )
    monkeypatch.setattr(
        mod, "lock_environment_workflow", lambda uow, env: db.events.append("serialize")
    )
    clock = SimpleNamespace(now=lambda: datetime(2026, 11, 5, tzinfo=UTC))
    service = mod.VersioningService(db, Auth(db), backend, clock, backend_verified=True)
    monkeypatch.setattr(
        service,
        "_next_version",
        lambda uow, env, name: max((r.version for r in db.rows if r.name == name), default=0) + 1,
    )
    monkeypatch.setattr(service, "_audit", lambda *args, **kwargs: db.events.append("audit"))
    return mod, db, backend, service


def test_stage_external_io_then_atomic_activation_metadata_only(versioning):
    _mod, db, backend, service = versioning
    row = service.stage(
        "token", db.environment.id, "pg_password", SecretValue("planted-private-value")
    )
    assert row.state == "active"
    assert db.events[0] == "auth"
    assert "planted-private-value" not in repr(row)
    assert db.events.index("stage") < db.events.index("put") < db.events.index("verify")
    assert db.events.index("verify") < db.events.index("activate")
    assert db.events[db.events.index("activate") - 1] == "serialize"
    assert len(backend.values) == 1
    with pytest.raises(AuthSvcError):
        service.stage("token", db.environment.id, "pg_password", "different-private-value")
    assert len(db.rows) == 1


def test_failed_backend_write_keeps_staged_and_diagnostics_safe(versioning):
    _mod, db, backend, service = versioning
    backend.fail = True
    with pytest.raises(AuthSvcError) as caught:
        service.stage("token", db.environment.id, "pg_password", "planted-private-value")
    assert db.rows[0].state == "staged"
    assert "planted-private-value" not in repr(caught.value)
    assert "activate" not in db.events


def test_runtime_initial_staging_gated_and_rotation_disabled(versioning):
    _mod, db, _backend, service = versioning
    service.backend_verified = False
    with pytest.raises(AuthSvcError):
        service.stage(
            "token",
            db.environment.id,
            "iam_service_client_secret",
            "credential",
            secret_class="runtime",
        )
    assert db.rows == []
    service.backend_verified = True
    service.stage(
        "token",
        db.environment.id,
        "iam_service_client_secret",
        "credential",
        secret_class="runtime",
    )
    with pytest.raises(AuthSvcError):
        service.stage(
            "token", db.environment.id, "iam_service_client_secret", "other", secret_class="runtime"
        )
    assert len(db.rows) == 1


def test_redaction_happens_before_log_storage_and_leak_scans():
    import logging

    from authsvc.secrets.redact import RedactingFilter, Redactor, require_nonsecret_payload

    redactor = Redactor(["planted-private-value"])
    record = logging.LogRecord(
        "test",
        logging.ERROR,
        __file__,
        1,
        "stdout %s Authorization: Bearer ABC",
        ("planted-private-value",),
        None,
    )
    assert RedactingFilter(redactor).filter(record)
    assert "planted-private-value" not in record.getMessage()
    assert "ABC" not in record.getMessage()
    assert redactor.payload({"password": "anything"}) == {"password": "<redacted>"}
    with pytest.raises(AuthSvcError):
        require_nonsecret_payload({"raw_secret": "anything"})
    with pytest.raises(AuthSvcError):
        redactor.leak_scan({"output": "planted-private-value"})
