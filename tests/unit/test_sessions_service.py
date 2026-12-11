from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.auth.passwords import VerifyOutcome
from authsvc.core.errors import PermissionDenied
from authsvc.storage.repo_assignments import AssignmentRow
from authsvc.storage.repo_sessions import SessionRow
from authsvc.storage.repo_users import UserRow

pytestmark = pytest.mark.unit
NOW = datetime(2026, 11, 5, 12, tzinfo=UTC)


class Tx:
    def __init__(self):
        self.users = {}
        self.sessions = {}
        self.assignments = {}
        self.audit = []
        self.locks = []
        self.active = False
        self.calls = 0

    def run_db_tx(self, fn):
        assert not self.active
        self.calls += 1
        self.active = True
        try:
            return fn(self)
        finally:
            self.active = False


class Users:
    def __init__(self, uow):
        self.db = uow

    def get_by_username(self, username):
        return next((u for u in self.db.users.values() if u.username == username), None)

    def get(self, uid):
        return self.db.users.get(uid)

    def lock_user(self, uid):
        self.db.locks.append(("user", uid))
        return self.db.users.get(uid)

    def update_password(self, uid, *, password_scrypt, updated_at):
        self.db.users[uid] = replace(
            self.db.users[uid], password_scrypt=password_scrypt, updated_at=updated_at
        )
        return True

    def set_disabled(self, uid, *, is_disabled, updated_at):
        self.db.users[uid] = replace(
            self.db.users[uid], is_disabled=is_disabled, updated_at=updated_at
        )
        return True


class Sessions:
    def __init__(self, uow):
        self.db = uow

    def get_by_token_hash(self, digest):
        return next((s for s in self.db.sessions.values() if s.token_hash == digest), None)

    def lock_by_id(self, sid):
        self.db.locks.append(("session", sid))
        return self.db.sessions.get(sid)

    def issue(self, *, user_id, token_hash, issued_at, expires_at):
        sid = uuid4()
        self.db.sessions[sid] = SessionRow(
            sid, token_hash, user_id, issued_at, expires_at, None, issued_at
        )
        return sid

    def touch(self, sid, *, last_seen_at):
        self.db.sessions[sid] = replace(self.db.sessions[sid], last_seen_at=last_seen_at)
        return True

    def revoke_session(self, sid, *, revoked_at):
        self.db.sessions[sid] = replace(self.db.sessions[sid], revoked_at=revoked_at)
        return True

    def revoke_all_for_user(self, uid, *, at):
        rows = [s for s in self.db.sessions.values() if s.user_id == uid and s.revoked_at is None]
        for s in rows:
            self.db.sessions[s.id] = replace(s, revoked_at=max(at, s.issued_at))
        return len(rows)

    def lock_sessions_for_user(self, uid):
        rows = sorted(
            (s for s in self.db.sessions.values() if s.user_id == uid and s.revoked_at is None),
            key=lambda s: s.id.bytes,
        )
        for s in rows:
            self.lock_by_id(s.id)
        return tuple(rows)


class Assignments:
    def __init__(self, uow, clock):
        self.db = uow

    def assignments_for_user(self, uid):
        return self.db.assignments.get(uid, ())


class Audit:
    def __init__(self, uow):
        self.db = uow

    def append(self, **values):
        self.db.audit.append(values)


class Passwords:
    def __init__(self, tx):
        self.tx = tx
        self.checked = []

    def verify_password(self, password, serialized):
        assert not self.tx.active, "KDF must be outside the database transaction"
        self.checked.append(serialized)
        return VerifyOutcome.MATCH if serialized == "hash:" + password else VerifyOutcome.NO_MATCH

    def hash_password(self, password):
        assert not self.tx.active
        return "hash:" + password


@pytest.fixture
def setup_service(monkeypatch):
    import authsvc.auth.sessions as mod

    for name, cls in [
        ("UserRepo", Users),
        ("SessionTokenRepo", Sessions),
        ("AssignmentRepo", Assignments),
        ("AuditRepo", Audit),
    ]:
        monkeypatch.setattr(mod, name, cls)
    tx = Tx()
    clock = SimpleNamespace(value=NOW)
    clock.now = lambda: clock.value
    uid = uuid4()
    tx.users[uid] = UserRow(uid, "admin", "hash:correct-password", False, NOW, NOW)
    tx.assignments[uid] = (AssignmentRow(uuid4(), uid, 1, "administrator", "all", None, None, NOW),)
    passwords = Passwords(tx)
    service = mod.AuthService(tx, clock, passwords=passwords)
    return mod, tx, clock, uid, passwords, service


def test_login_stores_only_digest_and_kdf_outside_transaction(setup_service):
    mod, tx, _clock, uid, passwords, auth = setup_service
    result = auth.login("admin", "correct-password")
    assert len(result.token) >= 43
    stored = next(iter(tx.sessions.values()))
    assert stored.token_hash == mod.token_sha256(result.token)
    assert result.token not in repr(stored)
    assert "hash:correct-password" not in repr(result)
    assert result.expires_at == NOW + timedelta(hours=8)
    assert auth.session(result.token).user_id == uid
    with pytest.raises(PermissionDenied, match="Authentication failed"):
        auth.login("missing", "wrong-password")
    assert passwords.checked[-1] is None


def test_same_uow_authentication_precedes_workflow_and_live_assignment_read(setup_service):
    mod, tx, _clock, uid, _passwords, auth = setup_service
    token = auth.login("admin", "correct-password").token
    tx.locks.clear()
    before = tx.calls
    marker = object()

    def change(uow, principal):
        assert uow is tx
        assert tx.active
        assert [item[0] for item in tx.locks] == ["user", "session"]
        return marker

    assert auth.execute(token, "RA-03", mod.AccessScope(), change) is marker
    assert tx.calls == before + 1
    tx.assignments[uid] = ()
    with pytest.raises(PermissionDenied):
        auth.execute(token, "RA-03", mod.AccessScope(), change)


def test_expiry_idle_logout_and_disable_do_not_revive_tokens(setup_service):
    _mod, tx, clock, uid, _passwords, auth = setup_service
    token = auth.login("admin", "correct-password").token
    auth.logout(token)
    assert tx.audit[-1]["action_code"] == "auth.logout"
    auth.logout(token)
    with pytest.raises(PermissionDenied):
        auth.session(token)
    token = auth.login("admin", "correct-password").token
    clock.value += timedelta(minutes=31)
    with pytest.raises(PermissionDenied):
        auth.session(token)
    clock.value = NOW
    token = auth.login("admin", "correct-password").token
    # A concurrent disable between identification and locked re-read is decisive.
    tx.users[uid] = replace(tx.users[uid], is_disabled=True)
    with pytest.raises(PermissionDenied):
        auth.session(token)


def test_change_password_revokes_every_session_including_caller(setup_service, monkeypatch):
    _mod, tx, _clock, uid, _passwords, auth = setup_service
    tokens = [auth.login("admin", "correct-password").token for _ in range(2)]
    # This unit fake supplies the unlocked identification of target sessions.
    monkeypatch.setattr(
        auth,
        "_session_ids_for_user",
        lambda uow, user_id: tuple(s.id for s in tx.sessions.values() if s.user_id == user_id),
    )
    tx.locks.clear()
    auth.change_password(tokens[0], uid, "new-correct-password")
    assert all(s.revoked_at is not None for s in tx.sessions.values())
    assert tx.users[uid].password_scrypt == "hash:new-correct-password"
    for token in tokens:
        with pytest.raises(PermissionDenied):
            auth.session(token)
    kinds = [kind for kind, _ in tx.locks]
    assert kinds[0] == "user"
    assert tx.audit[-1]["action_code"] == "auth.password_changed"


def test_rate_admission_and_kdf_concurrency_fail_closed(setup_service):
    mod, _tx, _clock, _uid, _passwords, auth = setup_service
    now = [0.0]
    admission = mod.LoginAdmission(
        per_ip=1, global_limit=2, window_seconds=60, monotonic=lambda: now[0]
    )
    admission.admit("127.0.0.1")
    with pytest.raises(mod.AuthRateLimited):
        admission.admit("127.0.0.1")
    admission.admit("127.0.0.2")
    with pytest.raises(mod.AuthRateLimited):
        admission.admit("127.0.0.3")
    now[0] = 61
    admission.admit("127.0.0.1")
    auth._kdf_slots.acquire()
    auth._kdf_slots.acquire()
    try:
        with pytest.raises(mod.AuthRateLimited):
            auth.login("admin", "correct-password")
    finally:
        auth._kdf_slots.release()
        auth._kdf_slots.release()
