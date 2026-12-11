from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.repo_projects import ProjectRepo, ProjectRow
from authsvc.storage.repo_sessions import SessionRow, SessionTokenRepo
from authsvc.storage.repo_users import UserRepo, UserRow
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

from .conftest import DatabaseUnderTest

pytestmark = pytest.mark.integration_db


@pytest.fixture
def runtime_tx_runner(database: DatabaseUnderTest) -> Iterator[DatabaseTransactions]:
    url = make_url(database.runtime_dsn)
    host = url.host or "localhost"
    port = int(url.port) if url.port is not None else database.port
    database_name = url.database or database.database
    user = url.username or database.runtime_role
    password = url.password or ""

    engine: Engine = runtime_engine(
        host=host,
        port=port,
        database=database_name,
        user=user,
        password_provider=lambda: password,
    )
    runner = DatabaseTransactions(session_factory=lambda: Session(bind=engine))
    try:
        yield runner
    finally:
        engine.dispose()


def test_consumer_role_is_runtime_without_leak(runtime_tx_runner: DatabaseTransactions) -> None:
    def _check(uow: UnitOfWork) -> str:
        result = uow.session.execute(text("SELECT current_user")).scalar_one()
        return str(result)

    active_role = runtime_tx_runner.run_db_tx(_check)
    assert active_role == "authsvc_runtime"


def test_user_roundtrip_missing_and_repr_redaction(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    username = f"user_{tag}"
    secret_scrypt = f"sensitive_hash_{tag}"
    t0 = datetime.now(UTC)

    def _create(uow: UnitOfWork) -> UserRow:
        repo = UserRepo(uow)
        return repo.create(
            username=username,
            password_scrypt=secret_scrypt,
            created_at=t0,
        )

    created = runner.run_db_tx(_create)
    assert isinstance(created, UserRow)
    assert created.username == username
    assert created.password_scrypt == secret_scrypt
    assert created.is_disabled is False
    assert created.created_at == t0
    assert created.updated_at == t0
    assert secret_scrypt not in repr(created)
    assert "<redacted>" in repr(created)

    def _readback(uow: UnitOfWork) -> tuple[UserRow | None, UserRow | None, UserRow | None]:
        repo = UserRepo(uow)
        by_id = repo.get(created.id)
        by_name = repo.get_by_username(username)
        missing = repo.get_by_username(f"missing_{tag}")
        return by_id, by_name, missing

    read_id, read_name, missing_row = runner.run_db_tx(_readback)
    assert read_id == created
    assert read_name == created
    assert missing_row is None


def test_user_duplicate_username_rejected(runtime_tx_runner: DatabaseTransactions) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    username = f"dup_{tag}"
    t0 = datetime.now(UTC)

    def _create_first(uow: UnitOfWork) -> UserRow:
        return UserRepo(uow).create(username=username, password_scrypt="p1", created_at=t0)

    runner.run_db_tx(_create_first)

    def _create_second(uow: UnitOfWork) -> UserRow:
        return UserRepo(uow).create(username=username, password_scrypt="p2", created_at=t0)

    with pytest.raises(AuthSvcError, match=r"Database operation failed \(SQLSTATE 23505\)\."):
        runner.run_db_tx(_create_second)


def test_user_password_and_disabled_mutations(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    t1 = t0 + timedelta(minutes=5)
    t2 = t0 + timedelta(minutes=10)
    secret1 = f"hash1_{tag}"
    secret2 = f"hash2_{tag}"

    def _create(uow: UnitOfWork) -> UserRow:
        return UserRepo(uow).create(
            username=f"mutate_{tag}", password_scrypt=secret1, created_at=t0
        )

    user = runner.run_db_tx(_create)

    def _change_pwd(uow: UnitOfWork) -> bool:
        return UserRepo(uow).update_password(user.id, password_scrypt=secret2, updated_at=t1)

    updated = runner.run_db_tx(_change_pwd)
    assert updated is True

    def _check_pwd(uow: UnitOfWork) -> UserRow | None:
        return UserRepo(uow).get(user.id)

    user_after_pwd = runner.run_db_tx(_check_pwd)
    assert user_after_pwd is not None
    assert user_after_pwd.password_scrypt == secret2
    assert user_after_pwd.updated_at == t1
    assert user_after_pwd.created_at == t0
    assert secret2 not in repr(user_after_pwd)

    def _disable(uow: UnitOfWork) -> bool:
        return UserRepo(uow).set_disabled(user.id, is_disabled=True, updated_at=t2)

    disabled_ok = runner.run_db_tx(_disable)
    assert disabled_ok is True

    def _check_disabled(uow: UnitOfWork) -> UserRow | None:
        return UserRepo(uow).get(user.id)

    user_after_disable = runner.run_db_tx(_check_disabled)
    assert user_after_disable is not None
    assert user_after_disable.is_disabled is True
    assert user_after_disable.updated_at == t2

    missing_id = uuid.uuid4()

    def _mutate_missing(uow: UnitOfWork) -> tuple[bool, bool]:
        repo = UserRepo(uow)
        p = repo.update_password(missing_id, password_scrypt="x", updated_at=t2)
        d = repo.set_disabled(missing_id, is_disabled=False, updated_at=t2)
        return p, d

    res_p, res_d = runner.run_db_tx(_mutate_missing)
    assert res_p is False
    assert res_d is False


def test_user_mutation_rejects_check_constraint_times(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    earlier = t0 - timedelta(seconds=10)

    def _create(uow: UnitOfWork) -> UserRow:
        return UserRepo(uow).create(
            username=f"timecheck_{tag}", password_scrypt="p", created_at=t0
        )

    user = runner.run_db_tx(_create)

    def _update_earlier(uow: UnitOfWork) -> bool:
        return UserRepo(uow).update_password(user.id, password_scrypt="p2", updated_at=earlier)

    with pytest.raises(AuthSvcError, match=r"Database operation failed \(SQLSTATE 23514\)\."):
        runner.run_db_tx(_update_earlier)


def test_session_lifecycle_touch_and_revoke(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    t_exp = t0 + timedelta(hours=2)
    token_hash = f"tok_{tag}" + "0" * (64 - len(tag) - 4)

    def _init(uow: UnitOfWork) -> tuple[UserRow, uuid.UUID]:
        u = UserRepo(uow).create(username=f"sess_{tag}", password_scrypt="pwd", created_at=t0)
        s_id = SessionTokenRepo(uow).issue(
            user_id=u.id,
            token_hash=token_hash,
            issued_at=t0,
            expires_at=t_exp,
        )
        return u, s_id

    user, session_id = runner.run_db_tx(_init)

    def _read_session(uow: UnitOfWork) -> SessionRow | None:
        return SessionTokenRepo(uow).get_by_token_hash(token_hash)

    sess = runner.run_db_tx(_read_session)
    assert sess is not None
    assert sess.id == session_id
    assert sess.user_id == user.id
    assert sess.token_hash == token_hash
    assert sess.revoked_at is None
    assert sess.last_seen_at == t0
    assert token_hash not in repr(sess)
    assert "<redacted>" in repr(sess)

    t_touch = t0 + timedelta(minutes=15)

    def _touch(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).touch(session_id, last_seen_at=t_touch)

    touch_ok = runner.run_db_tx(_touch)
    assert touch_ok is True

    def _read_after_touch(uow: UnitOfWork) -> SessionRow | None:
        return SessionTokenRepo(uow).get_by_token_hash(token_hash)

    sess_touched = runner.run_db_tx(_read_after_touch)
    assert sess_touched is not None
    assert sess_touched.last_seen_at == t_touch

    t_revoke = t0 + timedelta(minutes=30)

    def _revoke(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).revoke_session(session_id, revoked_at=t_revoke)

    rev_ok = runner.run_db_tx(_revoke)
    assert rev_ok is True

    def _read_after_revoke(uow: UnitOfWork) -> SessionRow | None:
        return SessionTokenRepo(uow).get_by_token_hash(token_hash)

    sess_revoked = runner.run_db_tx(_read_after_revoke)
    assert sess_revoked is not None
    assert sess_revoked.revoked_at == t_revoke

    t_repeat_revoke = t0 + timedelta(minutes=45)

    def _repeat_revoke(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).revoke_session(session_id, revoked_at=t_repeat_revoke)

    repeat_ok = runner.run_db_tx(_repeat_revoke)
    assert repeat_ok is False

    sess_still = runner.run_db_tx(_read_after_revoke)
    assert sess_still is not None
    assert sess_still.revoked_at == t_revoke

    t_touch_revoked = t0 + timedelta(minutes=50)

    def _touch_revoked_session(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).touch(session_id, last_seen_at=t_touch_revoked)

    touch_refused = runner.run_db_tx(_touch_revoked_session)
    assert touch_refused is False


def test_session_touch_refuses_expired_and_equality_boundary(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    t_exp = t0 + timedelta(minutes=10)
    token_hash = f"tokexp_{tag}" + "0" * (64 - len(tag) - 7)

    def _init(uow: UnitOfWork) -> uuid.UUID:
        u = UserRepo(uow).create(username=f"exp_{tag}", password_scrypt="p", created_at=t0)
        return SessionTokenRepo(uow).issue(
            user_id=u.id,
            token_hash=token_hash,
            issued_at=t0,
            expires_at=t_exp,
        )

    sess_id = runner.run_db_tx(_init)

    def _touch_at_boundary(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).touch(sess_id, last_seen_at=t_exp)

    boundary_refused = runner.run_db_tx(_touch_at_boundary)
    assert boundary_refused is False

    t_after_exp = t_exp + timedelta(minutes=1)

    def _touch_expired(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).touch(sess_id, last_seen_at=t_after_exp)

    touch_result = runner.run_db_tx(_touch_expired)
    assert touch_result is False


def test_session_clamp_to_issued_at_and_missing_id(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    t_exp = t0 + timedelta(hours=1)
    token_hash = f"tokclamp_{tag}" + "0" * (64 - len(tag) - 9)

    def _init(uow: UnitOfWork) -> uuid.UUID:
        u = UserRepo(uow).create(username=f"clamp_{tag}", password_scrypt="p", created_at=t0)
        return SessionTokenRepo(uow).issue(
            user_id=u.id,
            token_hash=token_hash,
            issued_at=t0,
            expires_at=t_exp,
        )

    session_id = runner.run_db_tx(_init)

    t_earlier = t0 - timedelta(minutes=15)

    def _revoke_early(uow: UnitOfWork) -> bool:
        return SessionTokenRepo(uow).revoke_session(session_id, revoked_at=t_earlier)

    clamped_revoked = runner.run_db_tx(_revoke_early)
    assert clamped_revoked is True

    def _read_clamped(uow: UnitOfWork) -> SessionRow | None:
        return SessionTokenRepo(uow).get_by_token_hash(token_hash)

    clamped_session = runner.run_db_tx(_read_clamped)
    assert clamped_session is not None
    assert clamped_session.revoked_at == t0

    missing_session_id = uuid.uuid4()
    now = datetime.now(UTC)

    def _missing_ops(uow: UnitOfWork) -> tuple[bool, bool]:
        repo = SessionTokenRepo(uow)
        t_res = repo.touch(missing_session_id, last_seen_at=now)
        r_res = repo.revoke_session(missing_session_id, revoked_at=now)
        return t_res, r_res

    res_touch, res_revoke = runner.run_db_tx(_missing_ops)
    assert res_touch is False
    assert res_revoke is False


def test_compound_disable_and_revoke_all_transaction(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    t0 = datetime.now(UTC)
    t_exp = t0 + timedelta(hours=1)
    t_act = t0 + timedelta(minutes=10)
    tok1 = f"c1_{tag}" + "0" * (64 - len(tag) - 3)
    tok2 = f"c2_{tag}" + "0" * (64 - len(tag) - 3)

    def _setup(uow: UnitOfWork) -> tuple[UserRow, uuid.UUID, uuid.UUID]:
        u = UserRepo(uow).create(username=f"compound_{tag}", password_scrypt="p", created_at=t0)
        s_repo = SessionTokenRepo(uow)
        _s1_id = s_repo.issue(user_id=u.id, token_hash=tok1, issued_at=t0, expires_at=t_exp)
        _s2_id = s_repo.issue(user_id=u.id, token_hash=tok2, issued_at=t0, expires_at=t_exp)
        return u, _s1_id, _s2_id

    user, _s1, _s2 = runner.run_db_tx(_setup)

    def _disable_and_revoke(uow: UnitOfWork) -> tuple[bool, int]:
        u_repo = UserRepo(uow)
        s_repo = SessionTokenRepo(uow)
        u_ok = u_repo.set_disabled(user.id, is_disabled=True, updated_at=t_act)
        revoked_count = s_repo.revoke_all_for_user(user.id, at=t_act)
        return u_ok, revoked_count

    ok, count = runner.run_db_tx(_disable_and_revoke)
    assert ok is True
    assert count == 2

    def _read_user_and_sessions(
        uow: UnitOfWork,
    ) -> tuple[UserRow | None, SessionRow | None, SessionRow | None]:
        u = UserRepo(uow).get(user.id)
        s_repo = SessionTokenRepo(uow)
        return u, s_repo.get_by_token_hash(tok1), s_repo.get_by_token_hash(tok2)

    u_read, r1, r2 = runner.run_db_tx(_read_user_and_sessions)
    assert u_read is not None
    assert u_read.is_disabled is True
    assert u_read.updated_at == t_act
    assert r1 is not None
    assert r1.revoked_at == t_act
    assert r2 is not None
    assert r2.revoked_at == t_act


def test_project_crud_list_and_archive(runtime_tx_runner: DatabaseTransactions) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    p1_name = f"alpha_proj_{tag}"
    p2_name = f"beta_proj_{tag}"
    t0 = datetime.now(UTC)
    t_arch = t0 + timedelta(minutes=20)
    explicit_p1_id = uuid.uuid4()

    def _create(uow: UnitOfWork) -> tuple[ProjectRow, ProjectRow]:
        repo = ProjectRepo(uow)
        p1 = repo.create(
            name=p1_name,
            description="Alpha project",
            created_at=t0,
            project_id=explicit_p1_id,
        )
        p2 = repo.create(name=p2_name, description=None, created_at=t0)
        return p1, p2

    p1, p2 = runner.run_db_tx(_create)
    assert p1.id == explicit_p1_id
    assert p1.name == p1_name
    assert p1.description == "Alpha project"
    assert p1.archived_at is None
    assert p2.name == p2_name
    assert p2.description is None
    assert p2.archived_at is None

    def _list_active(uow: UnitOfWork) -> tuple[ProjectRow, ...]:
        return ProjectRepo(uow).list_projects(include_archived=False)

    active_projects = runner.run_db_tx(_list_active)
    matched = [p for p in active_projects if p.id in (p1.id, p2.id)]
    assert len(matched) == 2
    assert matched[0].id == p1.id
    assert matched[1].id == p2.id

    def _archive(uow: UnitOfWork) -> bool:
        return ProjectRepo(uow).archive(p1.id, archived_at=t_arch)

    arch_ok = runner.run_db_tx(_archive)
    assert arch_ok is True

    def _repeat_archive(uow: UnitOfWork) -> bool:
        return ProjectRepo(uow).archive(p1.id, archived_at=t_arch + timedelta(minutes=5))

    repeat_arch = runner.run_db_tx(_repeat_archive)
    assert repeat_arch is False

    def _check_after_archive(
        uow: UnitOfWork,
    ) -> tuple[ProjectRow | None, tuple[ProjectRow, ...], tuple[ProjectRow, ...]]:
        repo = ProjectRepo(uow)
        p1_read = repo.get(p1.id)
        active_only = repo.list_projects(include_archived=False)
        all_proj = repo.list_projects(include_archived=True)
        return p1_read, active_only, all_proj

    p1_read, active_only, all_proj = runner.run_db_tx(_check_after_archive)
    assert p1_read is not None
    assert p1_read.archived_at == t_arch

    matched_active = [p for p in active_only if p.id in (p1.id, p2.id)]
    assert len(matched_active) == 1
    assert matched_active[0].id == p2.id

    matched_all = [p for p in all_proj if p.id in (p1.id, p2.id)]
    assert len(matched_all) == 2
    assert matched_all[0].id == p1.id
    assert matched_all[1].id == p2.id

    missing_proj_id = uuid.uuid4()

    def _missing_proj(uow: UnitOfWork) -> tuple[ProjectRow | None, bool]:
        repo = ProjectRepo(uow)
        return repo.get(missing_proj_id), repo.archive(missing_proj_id, archived_at=t_arch)

    proj_none, proj_arch_false = runner.run_db_tx(_missing_proj)
    assert proj_none is None
    assert proj_arch_false is False


def test_transaction_rollback_linked_data(
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    runner = runtime_tx_runner
    tag = uuid.uuid4().hex[:8]
    username = f"rb_{tag}"
    proj_name = f"rb_proj_{tag}"
    t0 = datetime.now(UTC)
    captured_user_id = None
    captured_proj_id = None

    def _tx_fail(uow: UnitOfWork) -> None:
        nonlocal captured_user_id, captured_proj_id
        u = UserRepo(uow).create(username=username, password_scrypt="scrypt", created_at=t0)
        p = ProjectRepo(uow).create(name=proj_name, description="desc", created_at=t0)
        captured_user_id = u.id
        captured_proj_id = p.id
        raise RuntimeError("intentional abort")

    with pytest.raises(RuntimeError, match="intentional abort"):
        runner.run_db_tx(_tx_fail)

    assert captured_user_id is not None
    assert captured_proj_id is not None

    def _read_after_abort(uow: UnitOfWork) -> tuple[UserRow | None, ProjectRow | None]:
        return UserRepo(uow).get(captured_user_id), ProjectRepo(uow).get(captured_proj_id)

    u_found, p_found = runner.run_db_tx(_read_after_abort)
    assert u_found is None
    assert p_found is None
