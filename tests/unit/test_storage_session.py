from __future__ import annotations

from typing import Any

import psycopg
import pytest
from sqlalchemy import Select, column, select, table, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import NullPool

import authsvc.storage.session as session_module
from authsvc.core.errors import AuthSvcError
from authsvc.storage.session import (
    CommitReadbackStatus,
    DatabaseTransactions,
    LockConflictMode,
    UnitOfWork,
    explicit_lock_conflict,
    read_db_commit_state,
    runtime_engine,
)


class FakeSession:
    def __init__(
        self,
        *,
        commit_errors: tuple[BaseException, ...] = (),
        execute_errors: tuple[BaseException, ...] = (),
        rollback_error: BaseException | None = None,
        close_error: BaseException | None = None,
    ) -> None:
        self.commit_errors = list(commit_errors)
        self.execute_errors = list(execute_errors)
        self.rollback_error = rollback_error
        self.close_error = close_error
        self.commits = 0
        self.rollbacks = 0
        self.closes = 0
        self.executed: list[Any] = []

    def commit(self) -> None:
        self.commits += 1
        if self.commit_errors:
            raise self.commit_errors.pop(0)

    def execute(self, statement: Any) -> Any:
        self.executed.append(statement)
        if self.execute_errors:
            raise self.execute_errors.pop(0)
        return object()

    def rollback(self) -> None:
        self.rollbacks += 1
        if self.rollback_error is not None:
            raise self.rollback_error

    def close(self) -> None:
        self.closes += 1
        if self.close_error is not None:
            raise self.close_error


class FakeDatabaseError(Exception):
    def __init__(self, sqlstate: str, *, statement: str = "") -> None:
        super().__init__("raw database exception must not escape")
        self.sqlstate = sqlstate
        self.statement = statement


class FakeConnection:
    def __init__(self) -> None:
        self.closed = 0

    def close(self) -> None:
        self.closed += 1

    def __enter__(self) -> FakeConnection:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class FakeEngine:
    def __init__(self) -> None:
        self.pool = NullPool(creator=lambda: None)
        self.connections: list[FakeConnection] = []

    def connect(self) -> FakeConnection:
        connection = FakeConnection()
        self.connections.append(connection)
        return connection


def _transaction(
    factory: object,
    *,
    delays: list[float] | None = None,
    random_value: object = lambda: 0.5,
) -> DatabaseTransactions:
    return DatabaseTransactions(
        factory,  # type: ignore[arg-type]
        _sleep=delays.append if delays is not None else lambda _delay: None,
        _random_value=random_value,  # type: ignore[arg-type]
    )


def _protected_select() -> Select[Any]:
    protected_row = table("protected_row", column("id"))
    return select(protected_row.c.id)


def test_run_db_tx_uses_one_session_and_commits_after_callback() -> None:
    sessions: list[FakeSession] = []

    def factory() -> FakeSession:
        session = FakeSession()
        sessions.append(session)
        return session

    def callback(uow: UnitOfWork) -> str:
        assert uow.session is sessions[0]
        return "result"

    result = _transaction(factory).run_db_tx(callback)

    assert result == "result"
    assert len(sessions) == 1
    assert sessions[0].commits == 1
    assert sessions[0].rollbacks == 0
    assert sessions[0].closes == 1


def test_run_db_tx_rolls_back_and_closes_on_domain_error() -> None:
    session = FakeSession()
    expected = AuthSvcError("safe failure")

    def callback(uow: UnitOfWork) -> None:
        assert uow.session is session
        raise expected

    with pytest.raises(AuthSvcError) as raised:
        _transaction(lambda: session).run_db_tx(callback)

    assert raised.value is expected
    assert session.commits == 0
    assert session.rollbacks == 1
    assert session.closes == 1


def test_deadlock_retries_whole_callback_with_full_jitter() -> None:
    sessions = [FakeSession(), FakeSession()]
    delays: list[float] = []
    calls = 0

    def callback(uow: UnitOfWork) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise FakeDatabaseError("40P01")
        return "ok"

    result = _transaction(
        lambda: sessions.pop(0),
        delays=delays,
    ).run_db_tx(callback)

    assert result == "ok"
    assert calls == 2
    assert delays == [0.025]


def test_deadlock_stops_after_three_attempts_and_two_delays() -> None:
    sessions = [FakeSession(), FakeSession(), FakeSession()]
    delays: list[float] = []
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        raise FakeDatabaseError("40P01")

    with pytest.raises(AuthSvcError) as raised:
        _transaction(
            lambda: sessions.pop(0),
            delays=delays,
        ).run_db_tx(callback)

    assert calls == 3
    assert delays == [0.025, 0.050]
    assert "40P01" in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_execute_for_update_nowait_executes_pg_clause_and_retries_55p03() -> None:
    first_session = FakeSession(execute_errors=(psycopg.errors.LockNotAvailable("locked"),))
    second_session = FakeSession()
    sessions = [first_session, second_session]
    delays: list[float] = []
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        uow.execute_for_update(_protected_select(), LockConflictMode.NOWAIT)

    _transaction(
        lambda: sessions.pop(0),
        delays=delays,
    ).run_db_tx(callback)

    assert calls == 2
    assert delays == [0.025]
    executed = second_session.executed[0]
    compiled = str(executed.compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE NOWAIT" in compiled
    assert "SKIP LOCKED" not in compiled


def test_execute_for_update_skip_locked_executes_pg_clause_and_retries_55p03() -> None:
    first_session = FakeSession(execute_errors=(psycopg.errors.LockNotAvailable("locked"),))
    second_session = FakeSession()
    sessions = [first_session, second_session]
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        uow.execute_for_update(_protected_select(), LockConflictMode.SKIP_LOCKED)

    _transaction(lambda: sessions.pop(0)).run_db_tx(callback)

    assert calls == 2
    executed = second_session.executed[0]
    compiled = str(executed.compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE SKIP LOCKED" in compiled
    assert "NOWAIT" not in compiled


def test_helper_propagates_psycopg_shaped_error_when_not_retried() -> None:
    failure = psycopg.errors.LockNotAvailable("lock is not available")
    session = FakeSession(execute_errors=(failure,))
    uow = UnitOfWork(session)  # type: ignore[arg-type]

    with pytest.raises(psycopg.errors.LockNotAvailable) as raised:
        uow.execute_for_update(_protected_select(), LockConflictMode.NOWAIT)

    assert raised.value is failure
    assert raised.value.sqlstate == "55P03"


def test_ordinary_for_update_inside_context_does_not_retry_55p03() -> None:
    session = FakeSession(execute_errors=(psycopg.errors.LockNotAvailable("lock timeout"),))
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        with explicit_lock_conflict(LockConflictMode.NOWAIT):
            uow.session.execute(_protected_select().with_for_update())

    with pytest.raises(AuthSvcError) as raised:
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1
    assert session.rollbacks == 1
    assert session.closes == 1
    assert "55P03" in str(raised.value)


def test_raw_text_clause_execution_never_arms_55p03_retry() -> None:
    session = FakeSession(execute_errors=(psycopg.errors.LockNotAvailable("lock timeout"),))
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        with explicit_lock_conflict(LockConflictMode.NOWAIT):
            uow.session.execute(text("SELECT id FROM protected_row FOR UPDATE NOWAIT"))

    with pytest.raises(AuthSvcError):
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1


def test_55p03_without_structured_statement_intent_is_not_retried() -> None:
    session = FakeSession()
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        raise FakeDatabaseError(
            "55P03",
            statement="SELECT 'NOWAIT' FROM protected_row FOR UPDATE",
        )

    with pytest.raises(AuthSvcError):
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1
    assert session.rollbacks == 1
    assert session.closes == 1


def test_lock_timeout_with_nowait_text_in_comment_is_not_retried() -> None:
    session = FakeSession()
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        raise FakeDatabaseError(
            "55P03",
            statement="SELECT id FROM protected_row FOR UPDATE /* NOWAIT */",
        )

    with pytest.raises(AuthSvcError):
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1


def test_other_sqlstates_are_not_retried() -> None:
    session = FakeSession()
    calls = 0

    def callback(uow: UnitOfWork) -> None:
        nonlocal calls
        calls += 1
        raise FakeDatabaseError("23505")

    with pytest.raises(AuthSvcError):
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1


def test_commit_uncertainty_does_not_rerun_callback() -> None:
    uncertain = OperationalError("COMMIT", None, RuntimeError("connection lost"), False)
    session = FakeSession(commit_errors=(uncertain,))
    calls = 0

    def callback(uow: UnitOfWork) -> str:
        nonlocal calls
        calls += 1
        return "result"

    with pytest.raises(AuthSvcError) as raised:
        _transaction(lambda: session).run_db_tx(callback)

    assert calls == 1
    assert "connection lost" not in str(raised.value)
    assert "uncertain" in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_readback_uses_new_engine_connection_and_does_not_rerun_callback() -> None:
    uncertain = OperationalError("COMMIT", None, RuntimeError("connection lost"), False)
    transaction_session = FakeSession(commit_errors=(uncertain,))
    engine = FakeEngine()
    readback_session = FakeSession()
    callback_calls = 0

    def callback(uow: UnitOfWork) -> str:
        nonlocal callback_calls
        callback_calls += 1
        return "result"

    with pytest.raises(AuthSvcError):
        _transaction(lambda: transaction_session).run_db_tx(callback)

    monkey_session = session_module.Session
    try:
        session_module.Session = lambda **kwargs: readback_session  # type: ignore[assignment]
        result = read_db_commit_state(  # type: ignore[arg-type]
            engine,  # type: ignore[arg-type]
            lambda uow: uow.session is readback_session,
        )
    finally:
        session_module.Session = monkey_session

    assert result.status is CommitReadbackStatus.CONFIRMED
    assert callback_calls == 1
    assert len(engine.connections) == 1
    assert engine.connections[0].closed == 1
    assert readback_session.commits == 0
    assert readback_session.rollbacks == 1
    assert readback_session.closes == 1


def test_readback_reports_unconfirmed() -> None:
    engine = FakeEngine()
    readback_session = FakeSession()
    original_session = session_module.Session
    try:
        session_module.Session = lambda **kwargs: readback_session  # type: ignore[assignment]
        result = read_db_commit_state(  # type: ignore[arg-type]
            engine,  # type: ignore[arg-type]
            lambda uow: False,
        )
    finally:
        session_module.Session = original_session

    assert result.status is CommitReadbackStatus.UNCONFIRMED
    assert readback_session.commits == 0


def test_runtime_engine_rejects_owner_before_engine_or_provider_creation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    create_calls = 0
    provider_calls = 0

    def fake_create_engine(*args: object, **kwargs: object) -> object:
        nonlocal create_calls
        create_calls += 1
        return object()

    def provider() -> str:
        nonlocal provider_calls
        provider_calls += 1
        return "secret"

    monkeypatch.setattr(session_module, "create_engine", fake_create_engine)

    with pytest.raises(AuthSvcError):
        runtime_engine(
            host="db.invalid",
            port=5432,
            database="authsvc",
            user="authsvc_owner",
            password_provider=provider,
        )

    assert create_calls == 0
    assert provider_calls == 0


def test_runtime_engine_uses_null_pool_and_injected_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    connect_calls: list[dict[str, object]] = []

    def fake_create_engine(url: object, **kwargs: object) -> object:
        captured.update(kwargs)
        return object()

    def fake_connect(**kwargs: object) -> object:
        connect_calls.append(kwargs)
        return object()

    monkeypatch.setattr(session_module, "create_engine", fake_create_engine)
    monkeypatch.setattr(session_module.psycopg, "connect", fake_connect)

    runtime_engine(
        host="db.invalid",
        port=6543,
        database="authsvc",
        user="authsvc_runtime",
        password_provider=lambda: "injected-test-password",
    )

    assert captured["isolation_level"] == "READ COMMITTED"
    assert captured["pool_pre_ping"] is True
    assert captured["poolclass"] is NullPool
    creator = captured["creator"]
    assert callable(creator)
    creator()

    assert connect_calls == [
        {
            "host": "db.invalid",
            "port": 6543,
            "dbname": "authsvc",
            "user": "authsvc_runtime",
            "password": "injected-test-password",
            "options": "-c lock_timeout=5000 -c statement_timeout=30000",
        }
    ]


def test_provider_failure_is_chain_free_and_contains_no_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_create_engine(url: object, **kwargs: object) -> object:
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(session_module, "create_engine", fake_create_engine)

    runtime_engine(
        host="db.invalid",
        port=5432,
        database="authsvc",
        user="authsvc_runtime",
        password_provider=lambda: (_ for _ in ()).throw(RuntimeError("backend-secret-detail")),
    )
    creator = captured["creator"]
    assert callable(creator)

    with pytest.raises(AuthSvcError) as raised:
        creator()

    assert "backend-secret-detail" not in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_physical_connection_failure_is_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_create_engine(url: object, **kwargs: object) -> object:
        captured.update(kwargs)
        return object()

    def fake_connect(**kwargs: object) -> object:
        raise RuntimeError("driver-password-and-dsn-detail")

    monkeypatch.setattr(session_module, "create_engine", fake_create_engine)
    monkeypatch.setattr(session_module.psycopg, "connect", fake_connect)

    runtime_engine(
        host="db.invalid",
        port=5432,
        database="authsvc",
        user="authsvc_runtime",
        password_provider=lambda: "secret",
    )
    creator = captured["creator"]
    assert callable(creator)

    with pytest.raises(AuthSvcError) as raised:
        creator()

    assert "driver-password-and-dsn-detail" not in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_engine_creation_failure_is_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_create_engine(*args: object, **kwargs: object) -> object:
        raise RuntimeError("engine-secret-detail")

    monkeypatch.setattr(session_module, "create_engine", fake_create_engine)

    with pytest.raises(AuthSvcError) as raised:
        runtime_engine(
            host="db.invalid",
            port=5432,
            database="authsvc",
            user="authsvc_runtime",
            password_provider=lambda: "secret",
        )

    assert "engine-secret-detail" not in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_callback_cancellation_is_preserved_and_close_is_attempted() -> None:
    session = FakeSession(
        rollback_error=BaseException("rollback-base-exception"),
        close_error=BaseException("close-base-exception"),
    )
    cancellation = BaseException("primary-cancellation")

    def callback(uow: UnitOfWork) -> None:
        raise cancellation

    with pytest.raises(BaseException, match="primary-cancellation") as raised:
        _transaction(lambda: session).run_db_tx(callback)

    assert raised.value is cancellation
    assert session.rollbacks == 1
    assert session.closes == 1


def test_close_is_attempted_when_rollback_raises_base_exception() -> None:
    session = FakeSession(rollback_error=BaseException("rollback-base-exception"))
    primary = BaseException("primary")

    def callback(uow: UnitOfWork) -> None:
        raise primary

    with pytest.raises(BaseException, match="primary") as raised:
        _transaction(lambda: session).run_db_tx(callback)

    assert raised.value is primary
    assert session.rollbacks == 1
    assert session.closes == 1
