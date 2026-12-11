from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import StrEnum
from random import random as _default_random
from time import sleep as _default_sleep
from typing import Any, TypeVar, cast

import psycopg
from sqlalchemy import URL, Select, create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from authsvc.core.errors import AuthSvcError

__all__ = [
    "CommitReadbackResult",
    "CommitReadbackStatus",
    "DatabaseTransactions",
    "LockConflictMode",
    "UnitOfWork",
    "explicit_lock_conflict",
    "read_db_commit_state",
    "runtime_engine",
]

T = TypeVar("T")

_MAX_ATTEMPTS = 3
_BACKOFF_SECONDS = (0.050, 0.100)
_RETRY_DEADLOCK = "40P01"
_RETRY_LOCK_NOT_AVAILABLE = "55P03"
_RUNTIME_USER = "authsvc_runtime"


class LockConflictMode(StrEnum):
    """Structured lock-conflict intent for a row-locking SELECT."""

    NOWAIT = "nowait"
    SKIP_LOCKED = "skip_locked"


@contextmanager
def explicit_lock_conflict(mode: LockConflictMode) -> Iterator[None]:
    """Declare lock-conflict permission around a transaction operation.

    This context is permission-only. It never inspects SQL and never marks an
    exception as retryable. Retry intent is established only by
    ``UnitOfWork.execute_for_update``, which constructs and executes the
    particular SQLAlchemy SELECT whose NOWAIT or SKIP LOCKED option is known.
    """

    if not isinstance(mode, LockConflictMode):
        raise TypeError("mode must be a LockConflictMode")
    yield


class UnitOfWork:
    """The sole database unit of work for one business transaction.

    Repositories may use ``uow.session`` for ORM operations. Only this class or
    the transaction runner is permitted to begin, commit, roll back, or close the
    session.
    """

    __slots__ = ("session",)

    def __init__(self, session: Session) -> None:
        self.session = session

    def commit(self) -> None:
        """Commit this unit of work."""

        self.session.commit()

    def execute_for_update(
        self,
        statement: Select[Any],
        mode: LockConflictMode,
    ) -> Any:
        """Execute one SELECT with a verified NOWAIT or SKIP LOCKED option.

        The lock option is constructed through SQLAlchemy's public
        ``with_for_update`` API. The error marker is attached only to an error
        raised by execution of this particular structured statement. Direct
        ``session.execute`` calls, textual SQL, and errors raised while merely
        being inside ``explicit_lock_conflict`` never receive retry intent.
        """

        if not isinstance(mode, LockConflictMode):
            raise TypeError("mode must be a LockConflictMode")
        if not isinstance(statement, Select):
            raise TypeError("statement must be a SQLAlchemy Select")

        if mode is LockConflictMode.NOWAIT:
            locked_statement = statement.with_for_update(nowait=True, skip_locked=False)
        else:
            locked_statement = statement.with_for_update(nowait=False, skip_locked=True)

        try:
            return self.session.execute(locked_statement)
        except BaseException as exc:
            with suppress(Exception):
                exc._authsvc_lock_conflict_mode = mode
            raise

    def _rollback(self) -> None:
        with suppress(BaseException):
            self.session.rollback()

    def _close(self) -> None:
        with suppress(BaseException):
            self.session.close()


@dataclass(frozen=True, slots=True)
class CommitReadbackResult:
    """Result of a fresh-connection readback after an uncertain commit."""

    status: CommitReadbackStatus


class CommitReadbackStatus(StrEnum):
    """Whether fresh state confirms that the uncertain operation committed."""

    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"


class DatabaseTransactions:
    """Composition object binding the session factory to the fn-only API.

    The bound ``run_db_tx(fn)`` method implements the adopted owner-C entry
    point without requiring the callback to receive a factory, adapter, or any
    other object. Each attempt receives exactly one UnitOfWork.
    """

    __slots__ = ("_random_value", "_session_factory", "_sleep")

    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        _sleep: Callable[[float], None] = _default_sleep,
        _random_value: Callable[[], float] = _default_random,
    ) -> None:
        if not callable(session_factory):
            raise TypeError("session_factory must be callable")
        if not callable(_sleep):
            raise TypeError("sleep must be callable")
        if not callable(_random_value):
            raise TypeError("random_value must be callable")
        self._session_factory = session_factory
        self._sleep = _sleep
        self._random_value = _random_value

    def run_db_tx(self, fn: Callable[[UnitOfWork], T]) -> T:
        """Execute one business transaction and commit before returning.

        Deadlocks are retried as a whole callback for at most three attempts.
        SQLSTATE 55P03 is retried only when the failed statement was executed
        through ``UnitOfWork.execute_for_update`` with matching structured
        intent. COMMIT uncertainty is never retried.
        """

        if not callable(fn):
            raise TypeError("fn must be callable")

        for attempt in range(1, _MAX_ATTEMPTS + 1):
            session = self._create_session()
            uow = UnitOfWork(session)
            primary: BaseException | None = None
            primary_traceback: Any = None
            result: T | None = None

            try:
                result = fn(uow)
            except BaseException as exc:
                primary = exc
                primary_traceback = exc.__traceback__

            if primary is not None:
                self._cleanup(uow)
                if _is_retryable(primary) and attempt < _MAX_ATTEMPTS:
                    self._wait_before_retry(attempt)
                    continue
                if isinstance(primary, AuthSvcError):
                    raise primary
                if _is_database_error(primary):
                    raise _safe_database_error(primary) from None
                raise primary.with_traceback(primary_traceback)

            commit_failure: BaseException | None = None
            commit_traceback: Any = None
            try:
                uow.commit()
            except BaseException as exc:
                commit_failure = exc
                commit_traceback = exc.__traceback__

            if commit_failure is not None:
                self._cleanup(uow)
                if _is_commit_uncertain(commit_failure):
                    raise AuthSvcError(
                        "Database commit outcome is uncertain; use a fresh-connection readback."
                    ) from None
                if _is_retryable(commit_failure) and attempt < _MAX_ATTEMPTS:
                    self._wait_before_retry(attempt)
                    continue
                if isinstance(commit_failure, AuthSvcError):
                    raise commit_failure
                if _is_database_error(commit_failure):
                    raise _safe_database_error(commit_failure) from None
                raise commit_failure.with_traceback(commit_traceback)

            uow._close()
            return cast(T, result)

        raise AssertionError("transaction attempt loop exhausted unexpectedly")

    def _create_session(self) -> Session:
        failure: BaseException | None = None
        try:
            session = self._session_factory()
        except Exception as exc:
            failure = exc
        if failure is not None:
            raise AuthSvcError("Database session creation failed.") from None
        return cast(Session, session)

    @staticmethod
    def _cleanup(uow: UnitOfWork) -> None:
        try:
            uow._rollback()
        finally:
            uow._close()

    def _wait_before_retry(self, attempt: int) -> None:
        upper_bound = _BACKOFF_SECONDS[attempt - 1]
        fraction = float(self._random_value())
        fraction = min(max(fraction, 0.0), 1.0)
        self._sleep(upper_bound * fraction)


def runtime_engine(
    *,
    host: str,
    port: int,
    database: str,
    user: str,
    password_provider: Callable[[], str],
) -> Engine:
    """Create an engine restricted to the product runtime database role.

    The engine uses NullPool so every connection checkout establishes a new
    physical connection. This also makes ``read_db_commit_state`` capable of
    crossing an explicit fresh-connection boundary after uncertain COMMIT.
    """

    if not isinstance(host, str) or not host:
        raise AuthSvcError("Database host is required.")
    if not isinstance(database, str) or not database:
        raise AuthSvcError("Database name is required.")
    if user != _RUNTIME_USER:
        raise AuthSvcError("Product database connections require the runtime role.")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise AuthSvcError("Database port is invalid.")
    if not callable(password_provider):
        raise AuthSvcError("Database password provider is required.")

    def creator() -> Any:
        provider_failure = False
        password = ""
        try:
            password = password_provider()
        except Exception:
            provider_failure = True
        if provider_failure:
            raise AuthSvcError("Database credential backend is unavailable.") from None
        if not isinstance(password, str) or not password:
            raise AuthSvcError("Database credential backend returned no password.")

        connect_failure = False
        connection: Any = None
        try:
            connection = psycopg.connect(
                host=host,
                port=port,
                dbname=database,
                user=user,
                password=password,
                options="-c lock_timeout=5000 -c statement_timeout=30000",
            )
        except Exception:
            connect_failure = True
        if connect_failure:
            raise AuthSvcError("Database connection creation failed.") from None
        return connection

    url = URL.create(
        "postgresql+psycopg",
        username=user,
        host=host,
        port=port,
        database=database,
    )
    engine: Engine | None = None
    try:
        engine = cast(
            Engine,
            create_engine(
                url,
                creator=creator,
                isolation_level="READ COMMITTED",
                pool_pre_ping=True,
                poolclass=NullPool,
            ),
        )
    except Exception:
        engine = None
    if engine is None:
        raise AuthSvcError("Database engine creation failed.") from None
    return engine


def read_db_commit_state(
    engine: Engine,
    readback: Callable[[UnitOfWork], bool],
) -> CommitReadbackResult:
    """Read state using a newly established physical connection.

    The engine must use NullPool. A new connection is checked out for the
    readback and is therefore distinct from the closed connection used by an
    uncertain transaction.
    """

    if not isinstance(engine.pool, NullPool):
        raise AuthSvcError("Commit readback requires a fresh-connection engine.")
    if not callable(readback):
        raise TypeError("readback must be callable")

    connection = None
    connection_failure = False
    try:
        connection = engine.connect()
    except Exception:
        connection_failure = True
    if connection_failure or connection is None:
        raise AuthSvcError("Fresh database readback connection failed.") from None

    session: Session | None = None
    session_failure = False
    try:
        session = Session(bind=connection)
    except Exception:
        session_failure = True
    if session_failure or session is None:
        with suppress(BaseException):
            connection.close()
        raise AuthSvcError("Fresh database readback session creation failed.") from None

    uow = UnitOfWork(session)
    primary: BaseException | None = None
    primary_traceback: Any = None
    confirmed = False
    try:
        confirmed = readback(uow)
    except BaseException as exc:
        primary = exc
        primary_traceback = exc.__traceback__
    finally:
        try:
            uow._rollback()
        finally:
            uow._close()
            with suppress(BaseException):
                connection.close()

    if primary is not None:
        if isinstance(primary, AuthSvcError):
            raise primary
        if _is_database_error(primary):
            raise _safe_database_error(primary) from None
        raise primary.with_traceback(primary_traceback)

    status = (
        CommitReadbackStatus.CONFIRMED if confirmed is True else CommitReadbackStatus.UNCONFIRMED
    )
    return CommitReadbackResult(status=status)


def _is_retryable(exc: BaseException) -> bool:
    sqlstate = _sqlstate(exc)
    if sqlstate == _RETRY_DEADLOCK:
        return True
    if sqlstate != _RETRY_LOCK_NOT_AVAILABLE:
        return False
    mode = getattr(exc, "_authsvc_lock_conflict_mode", None)
    return isinstance(mode, LockConflictMode)


def _is_commit_uncertain(exc: BaseException) -> bool:
    sqlstate = _sqlstate(exc)
    if sqlstate is not None and sqlstate.startswith("08"):
        return True
    if isinstance(exc, InterfaceError):
        return True
    if isinstance(exc, OperationalError) and sqlstate is None:
        return True
    return isinstance(exc, DBAPIError) and bool(getattr(exc, "connection_invalidated", False))


def _is_database_error(exc: BaseException) -> bool:
    return _sqlstate(exc) is not None or isinstance(exc, DBAPIError)


def _sqlstate(exc: BaseException) -> str | None:
    candidates = (exc, getattr(exc, "orig", None))
    for candidate in candidates:
        if candidate is None:
            continue
        value = getattr(candidate, "sqlstate", None)
        if value is None:
            value = getattr(candidate, "pgcode", None)
        if isinstance(value, str) and len(value) == 5 and value.isalnum():
            return value.upper()
    return None


def _safe_database_error(exc: BaseException) -> AuthSvcError:
    sqlstate = _sqlstate(exc)
    if sqlstate is not None:
        return AuthSvcError(f"Database operation failed (SQLSTATE {sqlstate}).")
    return AuthSvcError("Database operation failed.")
