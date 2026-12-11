from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Delete, Insert, Update
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.sql import visitors
from sqlalchemy.sql.elements import BinaryExpression, BindParameter, ColumnClause, ColumnElement
from sqlalchemy.sql.functions import FunctionElement

from authsvc.core.clock import Clock
from authsvc.core.errors import AuthSvcError, ErrorCode

pytestmark = pytest.mark.unit

_USER_ID = UUID("11111111-1111-1111-1111-111111111111")
_SESSION_ID = UUID("22222222-2222-2222-2222-222222222222")
_OTHER_SESSION_ID = UUID("33333333-3333-3333-3333-333333333333")
_ASSIGNMENT_ID = UUID("44444444-4444-4444-4444-444444444444")
_OTHER_USER_ID = UUID("55555555-5555-5555-5555-555555555555")
_PROJECT_ID = UUID("66666666-6666-6666-6666-666666666666")
_ENVIRONMENT_ID = UUID("77777777-7777-7777-7777-777777777777")
_TOKEN_HASH = "a" * 64


class _FixedClock(Clock):
    def __init__(self, value: datetime) -> None:
        self.value = value

    def now(self) -> datetime:
        return self.value


class _Mapping(dict):
    """A selected-column result mapping, not an ORM entity."""


class _MappingResult:
    def __init__(self, rows: tuple[_Mapping, ...]) -> None:
        self._rows = rows

    def one_or_none(self):
        return self._rows[0] if self._rows else None

    def first(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return self._rows


class _Result:
    def __init__(self, *, scalar=None, rows=(), rowcount=-1) -> None:
        self._scalar = scalar
        self._rows = tuple(rows)
        self.rowcount = rowcount

    def scalar_one_or_none(self):
        return self._scalar

    def scalar_one(self):
        return self._scalar

    def one_or_none(self):
        return self._rows[0] if self._rows else None

    def first(self):
        return self._rows[0] if self._rows else None

    def scalars(self):
        return self

    def all(self):
        return self._rows

    def mappings(self):
        return _MappingResult(self._rows)


class _FakeSession:
    def __init__(self, *results: _Result) -> None:
        self.results = list(results)
        self.statements: list[object] = []

    def execute(self, statement, *args, **kwargs):
        self.statements.append(statement)
        if self.results:
            return self.results.pop(0)
        if isinstance(statement, (Insert, Update, Delete)):
            return _Result(rowcount=1)
        return _Result()

    def scalars(self, statement, *args, **kwargs):
        return self.execute(statement, *args, **kwargs).scalars()

    def add(self, instance) -> None:
        raise AssertionError("repository must use an explicit SQL write")

    def flush(self, *args, **kwargs) -> None:
        raise AssertionError("repository must not flush through the session")

    def begin(self, *args, **kwargs) -> None:
        raise AssertionError("repository called session.begin()")

    def commit(self, *args, **kwargs) -> None:
        raise AssertionError("repository called session.commit()")

    def rollback(self, *args, **kwargs) -> None:
        raise AssertionError("repository called session.rollback()")

    def close(self, *args, **kwargs) -> None:
        raise AssertionError("repository called session.close()")


def _load_user_types():
    from authsvc.storage.repo_users import UserRepo, UserRow

    return UserRepo, UserRow


def _load_session_types():
    from authsvc.storage.repo_sessions import SessionRow, SessionTokenRepo

    return SessionTokenRepo, SessionRow


def _load_session_module():
    import authsvc.storage.repo_sessions as session_module

    return session_module


def _load_assignment_types():
    from authsvc.storage.repo_assignments import AssignmentRepo, AssignmentRow

    return AssignmentRepo, AssignmentRow


def _load_assignment_module():
    import authsvc.storage.repo_assignments as assignment_module

    return assignment_module


def _compile(statement) -> tuple[str, dict[str, object]]:
    compiled = statement.compile(dialect=postgresql.dialect())
    return str(compiled), dict(compiled.params)


def _normalized_sql(statement) -> str:
    sql, _ = _compile(statement)
    return " ".join(sql.split()).lower()


def _where_values(statement) -> dict[str, list[object]]:
    values: dict[str, list[object]] = {}
    for node in visitors.iterate(statement.whereclause):
        if not isinstance(node, BinaryExpression):
            continue
        left = node.left
        right = node.right
        if isinstance(left, ColumnElement) and isinstance(right, BindParameter):
            values.setdefault(left.key, []).append(right.value)
        elif isinstance(right, ColumnElement) and isinstance(left, BindParameter):
            values.setdefault(right.key, []).append(left.value)
    return values


def _payload_values(statement) -> dict[str, object]:
    _, params = _compile(statement)
    return params


def _greatest_arguments(statement) -> tuple[FunctionElement, tuple[object, ...]]:
    functions = [
        node
        for node in visitors.iterate(statement)
        if isinstance(node, FunctionElement) and node.name == "greatest"
    ]
    assert len(functions) == 1
    function = functions[0]
    arguments = tuple(function.clauses)
    assert len(arguments) == 2
    return function, arguments


def _assert_where_value(statement, name: str, expected: object) -> None:
    assert _where_values(statement).get(name) == [expected]


def _uow(session: _FakeSession):
    return type("UOW", (), {"session": session})()


def _user_mapping(
    *,
    password_scrypt: str = "scrypt-verifier-secret",
    is_disabled: bool = False,
    updated_at: datetime = datetime(2026, 1, 2, tzinfo=UTC),
) -> _Mapping:
    return _Mapping(
        id=_USER_ID,
        username="alice",
        password_scrypt=password_scrypt,
        is_disabled=is_disabled,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        updated_at=updated_at,
    )


def _session_mapping(
    session_id: UUID,
    issued_at: datetime,
    *,
    revoked_at: datetime | None = None,
    last_seen_at: datetime | None = None,
) -> _Mapping:
    return _Mapping(
        id=session_id,
        token_hash=_TOKEN_HASH,
        user_id=_USER_ID,
        issued_at=issued_at,
        expires_at=issued_at + timedelta(hours=1),
        revoked_at=revoked_at,
        last_seen_at=last_seen_at if last_seen_at is not None else issued_at,
    )


def _assignment_mapping(
    *,
    role_code: str = "operator",
    created_at: datetime = datetime(2026, 1, 3, tzinfo=UTC),
) -> _Mapping:
    return _Mapping(
        id=_ASSIGNMENT_ID,
        user_id=_USER_ID,
        role_id=2,
        role_code=role_code,
        scope_type="environment",
        project_id=_PROJECT_ID,
        environment_id=_ENVIRONMENT_ID,
        created_at=created_at,
    )


def _assert_user_dto(row, row_cls) -> None:
    assert isinstance(row, row_cls)
    assert tuple(field.name for field in fields(row)) == (
        "id",
        "username",
        "password_scrypt",
        "is_disabled",
        "created_at",
        "updated_at",
    )
    with pytest.raises(FrozenInstanceError):
        row.username = "changed"


def _assert_session_dto(row, row_cls) -> None:
    assert isinstance(row, row_cls)
    assert tuple(field.name for field in fields(row)) == (
        "id",
        "token_hash",
        "user_id",
        "issued_at",
        "expires_at",
        "revoked_at",
        "last_seen_at",
    )
    with pytest.raises(FrozenInstanceError):
        row.last_seen_at = datetime(2026, 2, 1, tzinfo=UTC)


def _assert_assignment_dto(row, row_cls) -> None:
    assert isinstance(row, row_cls)
    assert tuple(field.name for field in fields(row)) == (
        "id",
        "user_id",
        "role_id",
        "role_code",
        "scope_type",
        "project_id",
        "environment_id",
        "created_at",
    )
    with pytest.raises(FrozenInstanceError):
        row.scope_type = "all"


def test_user_repository_returns_exact_immutable_redacted_dto_and_absent_read():
    user_repo_cls, user_row_cls = _load_user_types()
    fake = _FakeSession(
        _Result(rows=(_user_mapping(),)),
        _Result(rows=()),
    )
    repository = user_repo_cls(_uow(fake))

    row = repository.get(_USER_ID)
    _assert_user_dto(row, user_row_cls)
    assert row.id == _USER_ID
    assert row.username == "alice"
    assert row.password_scrypt == "scrypt-verifier-secret"
    assert row.is_disabled is False
    assert row.created_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert row.updated_at == datetime(2026, 1, 2, tzinfo=UTC)
    assert "scrypt-verifier-secret" not in repr(row)
    assert repository.get(_OTHER_USER_ID) is None


def test_user_get_is_unlocked_and_lock_user_uses_requested_id_and_no_key_update():
    user_repo_cls, _ = _load_user_types()
    unlocked = _user_mapping()
    fresh = _user_mapping(
        password_scrypt="new-verifier",
        is_disabled=True,
        updated_at=datetime(2026, 1, 3, tzinfo=UTC),
    )
    fake = _FakeSession(
        _Result(rows=(unlocked,)),
        _Result(rows=(fresh,)),
        _Result(rows=()),
    )
    repository = user_repo_cls(_uow(fake))

    unlocked_row = repository.get(_USER_ID)
    locked_row = repository.lock_user(_USER_ID)

    assert unlocked_row.password_scrypt == "scrypt-verifier-secret"
    assert unlocked_row.is_disabled is False
    assert locked_row.password_scrypt == "new-verifier"
    assert locked_row.is_disabled is True
    assert locked_row.updated_at == datetime(2026, 1, 3, tzinfo=UTC)
    get_sql = _normalized_sql(fake.statements[0])
    assert "from app_user" in get_sql
    assert "for update" not in get_sql
    assert "for no key update" not in get_sql
    _assert_where_value(fake.statements[0], "id", _USER_ID)
    lock_sql = _normalized_sql(fake.statements[1])
    assert "from app_user" in lock_sql
    assert "for no key update" in lock_sql
    _assert_where_value(fake.statements[1], "id", _USER_ID)
    assert repository.lock_user(_OTHER_USER_ID) is None


def test_session_lookup_and_lock_have_exact_modes_and_absent_reads():
    session_repo_cls, session_row_cls = _load_session_types()
    issued = datetime(2026, 1, 1, tzinfo=UTC)
    fake = _FakeSession(
        _Result(rows=(_session_mapping(_SESSION_ID, issued),)),
        _Result(rows=()),
        _Result(rows=(_session_mapping(_SESSION_ID, issued),)),
        _Result(rows=()),
    )
    repository = session_repo_cls(_uow(fake))

    found = repository.get_by_token_hash(_TOKEN_HASH)
    _assert_session_dto(found, session_row_cls)
    assert found.id == _SESSION_ID
    assert found.token_hash == _TOKEN_HASH
    assert found.user_id == _USER_ID
    assert found.issued_at == issued
    assert found.expires_at == issued + timedelta(hours=1)
    assert found.revoked_at is None
    assert found.last_seen_at == issued
    assert _TOKEN_HASH not in repr(found)
    lookup_sql = _normalized_sql(fake.statements[0])
    assert "for update" not in lookup_sql
    assert "for no key update" not in lookup_sql
    _assert_where_value(fake.statements[0], "token_hash", _TOKEN_HASH)
    assert repository.get_by_token_hash("b" * 64) is None

    locked = repository.lock_by_id(_SESSION_ID)
    assert locked is not None
    lock_sql = _normalized_sql(fake.statements[2])
    assert "for update" in lock_sql
    assert "for no key update" not in lock_sql
    _assert_where_value(fake.statements[2], "id", _SESSION_ID)
    assert repository.lock_by_id(_OTHER_SESSION_ID) is None


def test_session_locked_read_refreshes_revocations_and_last_seen():
    session_repo_cls, _ = _load_session_types()
    issued = datetime(2026, 1, 1, tzinfo=UTC)
    revoked_at = datetime(2026, 1, 2, tzinfo=UTC)
    last_seen = datetime(2026, 1, 1, 12, tzinfo=UTC)
    fake = _FakeSession(
        _Result(rows=(_session_mapping(_SESSION_ID, issued),)),
        _Result(
            rows=(
                _session_mapping(
                    _SESSION_ID,
                    issued,
                    revoked_at=revoked_at,
                    last_seen_at=last_seen,
                ),
            )
        ),
    )
    repository = session_repo_cls(_uow(fake))

    unlocked = repository.get_by_token_hash(_TOKEN_HASH)
    locked = repository.lock_by_id(_SESSION_ID)

    assert unlocked.revoked_at is None
    assert locked.revoked_at == revoked_at
    assert locked.last_seen_at == last_seen
    assert len(fake.statements) == 2


def test_live_session_lock_filters_revoked_rows_and_orders_ascending():
    session_repo_cls, session_row_cls = _load_session_types()
    issued = datetime(2026, 1, 1, tzinfo=UTC)
    first = _session_mapping(_USER_ID, issued)
    second = _session_mapping(_OTHER_SESSION_ID, issued)
    fake = _FakeSession(_Result(rows=(first, second)))
    repository = session_repo_cls(_uow(fake))

    rows = repository.lock_sessions_for_user(_USER_ID)

    assert isinstance(rows, tuple)
    assert tuple(row.id for row in rows) == (_USER_ID, _OTHER_SESSION_ID)
    assert all(isinstance(row, session_row_cls) for row in rows)
    _assert_session_dto(rows[0], session_row_cls)
    sql = _normalized_sql(fake.statements[0])
    assert "revoked_at is null" in sql
    assert "expires_at >" not in sql
    assert "expires_at <" not in sql
    assert "order by" in sql
    assert "session.id" in sql
    assert "desc" not in sql
    assert "for update" in sql
    _assert_where_value(fake.statements[0], "user_id", _USER_ID)


def test_empty_live_session_read_is_empty_tuple():
    session_repo_cls, _ = _load_session_types()
    fake = _FakeSession(_Result(rows=()))
    repository = session_repo_cls(_uow(fake))

    result = repository.lock_sessions_for_user(_USER_ID)

    assert result == ()
    assert isinstance(result, tuple)


def test_session_issue_persists_exact_fields_and_uses_controlled_storage_id(monkeypatch):
    session_repo_cls, _ = _load_session_types()
    session_module = _load_session_module()
    issued = datetime(2026, 1, 1, tzinfo=UTC)
    expires = issued + timedelta(hours=1)
    controlled_id = UUID("88888888-8888-8888-8888-888888888888")

    def controlled_id_provider() -> UUID:
        return controlled_id

    monkeypatch.setattr(session_module, "new_storage_id", controlled_id_provider, raising=False)
    monkeypatch.setattr("authsvc.storage.ids.new_storage_id", controlled_id_provider)
    fake = _FakeSession(_Result(rowcount=1))
    repository = session_repo_cls(_uow(fake))

    session_id = repository.issue(
        user_id=_USER_ID,
        token_hash=_TOKEN_HASH,
        issued_at=issued,
        expires_at=expires,
    )

    assert session_id == controlled_id
    assert len(fake.statements) == 1
    statement = fake.statements[0]
    assert isinstance(statement, Insert)
    sql = _normalized_sql(statement)
    assert "insert into session" in sql
    assert "token_hash" in sql
    assert "last_seen_at" in sql
    assert "raw_token" not in sql
    assert "token_plain" not in sql
    payload = _payload_values(statement)
    assert payload["id"] == controlled_id
    assert payload["token_hash"] == _TOKEN_HASH
    assert payload["user_id"] == _USER_ID
    assert payload["issued_at"] == issued
    assert payload["expires_at"] == expires
    assert payload["last_seen_at"] == issued


def test_revoke_all_uses_exact_update_greatest_live_and_user_predicates():
    session_repo_cls, _ = _load_session_types()
    at = datetime(2026, 1, 2, tzinfo=UTC)
    fake = _FakeSession(_Result(rowcount=2))
    repository = session_repo_cls(_uow(fake))

    changed = repository.revoke_all_for_user(_USER_ID, at=at)

    assert changed == 2
    statement = fake.statements[0]
    assert isinstance(statement, Update)
    sql = _normalized_sql(statement)
    assert "update session" in sql
    assert "set revoked_at" in sql
    assert "greatest(" in sql
    assert "session.issued_at" in sql
    assert "revoked_at is null" in sql
    _assert_where_value(statement, "user_id", _USER_ID)
    greatest, arguments = _greatest_arguments(statement)
    assert greatest.name == "greatest"
    first_argument, second_argument = arguments
    assert isinstance(first_argument, BindParameter)
    compiled = statement.compile(dialect=postgresql.dialect())
    bind_name = compiled.bind_names[first_argument]
    assert compiled.params[bind_name] == at
    assert isinstance(second_argument, ColumnClause)
    assert second_argument.name == "issued_at"
    assert second_argument.table.name == "session"


def test_revoke_all_returns_zero_when_no_live_sessions_change():
    session_repo_cls, _ = _load_session_types()
    fake = _FakeSession(_Result(rowcount=0))
    repository = session_repo_cls(_uow(fake))

    changed = repository.revoke_all_for_user(
        _USER_ID,
        at=datetime(2026, 1, 2, tzinfo=UTC),
    )

    assert changed == 0


def test_assignment_read_joins_role_orders_ascending_and_returns_exact_dtos():
    assignment_repo_cls, assignment_row_cls = _load_assignment_types()
    assignment = _assignment_mapping()
    fake = _FakeSession(_Result(rows=(assignment,)))
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    rows = repository.assignments_for_user(_USER_ID)

    assert isinstance(rows, tuple)
    assert len(rows) == 1
    _assert_assignment_dto(rows[0], assignment_row_cls)
    assert rows[0].id == _ASSIGNMENT_ID
    assert rows[0].user_id == _USER_ID
    assert rows[0].role_id == 2
    assert rows[0].role_code == "operator"
    assert rows[0].scope_type == "environment"
    assert rows[0].project_id == _PROJECT_ID
    assert rows[0].environment_id == _ENVIRONMENT_ID
    assert rows[0].created_at == datetime(2026, 1, 3, tzinfo=UTC)
    sql = _normalized_sql(fake.statements[0])
    assert "join role on assignment.role_id = role.id" in sql
    assert "role.code as role_code" in sql
    assert "order by" in sql
    assert "assignment.id" in sql
    assert "desc" not in sql
    assert "for update" not in sql
    assert "for no key update" not in sql
    _assert_where_value(fake.statements[0], "user_id", _USER_ID)


def test_empty_assignment_read_is_empty_tuple():
    assignment_repo_cls, _ = _load_assignment_types()
    fake = _FakeSession(_Result(rows=()))
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    result = repository.assignments_for_user(_USER_ID)

    assert result == ()
    assert isinstance(result, tuple)


def test_assignment_grant_locks_requested_user_inserts_complete_row_and_returns_it(
    monkeypatch,
):
    assignment_repo_cls, assignment_row_cls = _load_assignment_types()
    assignment_module = _load_assignment_module()
    now = datetime(2026, 1, 3, tzinfo=UTC)
    controlled_id = UUID("99999999-9999-9999-9999-999999999999")

    def controlled_id_provider() -> UUID:
        return controlled_id

    monkeypatch.setattr(assignment_module, "new_storage_id", controlled_id_provider, raising=False)
    monkeypatch.setattr("authsvc.storage.ids.new_storage_id", controlled_id_provider)
    joined_assignment = _assignment_mapping(created_at=now)
    joined_assignment["id"] = controlled_id
    fake = _FakeSession(
        _Result(scalar=_USER_ID),
        _Result(rowcount=1),
        _Result(rows=(joined_assignment,)),
    )
    repository = assignment_repo_cls(_uow(fake), _FixedClock(now))

    result = repository.grant(
        user_id=_USER_ID,
        role_id=2,
        scope_type="environment",
        project_id=_PROJECT_ID,
        environment_id=_ENVIRONMENT_ID,
    )

    _assert_assignment_dto(result, assignment_row_cls)
    assert result.id == controlled_id
    assert result.user_id == _USER_ID
    assert result.role_id == 2
    assert result.role_code == "operator"
    assert result.scope_type == "environment"
    assert result.project_id == _PROJECT_ID
    assert result.environment_id == _ENVIRONMENT_ID
    assert result.created_at == now
    assert len(fake.statements) >= 3
    lock_sql = _normalized_sql(fake.statements[0])
    assert "from app_user" in lock_sql
    assert "for no key update" in lock_sql
    _assert_where_value(fake.statements[0], "id", _USER_ID)
    insert_statements = [
        statement for statement in fake.statements if isinstance(statement, Insert)
    ]
    assert len(insert_statements) == 1
    insert_statement = insert_statements[0]
    insert_sql = _normalized_sql(insert_statement)
    assert "insert into assignment" in insert_sql
    payload = _payload_values(insert_statement)
    assert payload["id"] == controlled_id
    assert payload["user_id"] == _USER_ID
    assert payload["role_id"] == 2
    assert payload["scope_type"] == "environment"
    assert payload["project_id"] == _PROJECT_ID
    assert payload["environment_id"] == _ENVIRONMENT_ID
    assert payload["created_at"] == now
    assert all(not isinstance(statement, Update) for statement in fake.statements)
    for statement in fake.statements[1:]:
        sql = _normalized_sql(statement)
        if "assignment" in sql:
            assert "for update" not in sql
            assert "for no key update" not in sql


def test_assignment_grant_missing_user_raises_unclassified_without_write():
    assignment_repo_cls, _ = _load_assignment_types()
    fake = _FakeSession(_Result(scalar=None))
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    with pytest.raises(AuthSvcError) as caught:
        repository.grant(
            user_id=_USER_ID,
            role_id=2,
            scope_type="environment",
            project_id=_PROJECT_ID,
            environment_id=_ENVIRONMENT_ID,
        )

    assert caught.value.code == ErrorCode.UNCLASSIFIED
    message = caught.value.message
    assert "alice" not in message
    assert str(_USER_ID) not in message
    assert str(_PROJECT_ID) not in message
    assert str(_ENVIRONMENT_ID) not in message
    assert "environment" not in message
    assert "role_id=2" not in message
    assert "scope_type=environment" not in message
    assert len(fake.statements) == 1
    assert not any(isinstance(statement, Insert) for statement in fake.statements)


def test_assignment_revoke_locks_actual_user_and_uses_dual_delete_predicates():
    assignment_repo_cls, _ = _load_assignment_types()
    fake = _FakeSession(
        _Result(scalar=_USER_ID),
        _Result(scalar=_USER_ID),
        _Result(rowcount=1),
    )
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    assert repository.revoke(assignment_id=_ASSIGNMENT_ID, user_id=_USER_ID) is True
    assert len(fake.statements) == 3
    identify_sql = _normalized_sql(fake.statements[0])
    assert "from assignment" in identify_sql
    assert "for update" not in identify_sql
    assert "for no key update" not in identify_sql
    _assert_where_value(fake.statements[0], "id", _ASSIGNMENT_ID)
    lock_sql = _normalized_sql(fake.statements[1])
    assert "from app_user" in lock_sql
    assert "for no key update" in lock_sql
    _assert_where_value(fake.statements[1], "id", _USER_ID)
    delete_statement = fake.statements[2]
    assert isinstance(delete_statement, Delete)
    delete_sql = _normalized_sql(delete_statement)
    assert "delete from assignment" in delete_sql
    _assert_where_value(delete_statement, "id", _ASSIGNMENT_ID)
    _assert_where_value(delete_statement, "user_id", _USER_ID)
    assert all(not isinstance(statement, Update) for statement in fake.statements)
    for statement in fake.statements:
        sql = _normalized_sql(statement)
        if "assignment" in sql:
            assert "for update" not in sql
            assert "for no key update" not in sql


def test_assignment_revoke_absent_identification_returns_false_without_lock_or_delete():
    assignment_repo_cls, _ = _load_assignment_types()
    fake = _FakeSession(_Result(scalar=None))
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    result = repository.revoke(assignment_id=_ASSIGNMENT_ID, user_id=_USER_ID)

    assert result is False
    assert len(fake.statements) == 1
    assert not any(isinstance(statement, Delete) for statement in fake.statements)


def test_assignment_revoke_mismatch_locks_actual_user_but_deletes_with_supplied_user():
    assignment_repo_cls, _ = _load_assignment_types()
    fake = _FakeSession(
        _Result(scalar=_USER_ID),
        _Result(scalar=_USER_ID),
        _Result(rowcount=0),
    )
    repository = assignment_repo_cls(
        _uow(fake),
        _FixedClock(datetime(2026, 1, 3, tzinfo=UTC)),
    )

    result = repository.revoke(assignment_id=_ASSIGNMENT_ID, user_id=_OTHER_USER_ID)

    assert result is False
    assert len(fake.statements) == 3
    _assert_where_value(fake.statements[0], "id", _ASSIGNMENT_ID)
    lock_sql = _normalized_sql(fake.statements[1])
    assert "from app_user" in lock_sql
    assert "for no key update" in lock_sql
    _assert_where_value(fake.statements[1], "id", _USER_ID)
    delete_statement = fake.statements[2]
    assert isinstance(delete_statement, Delete)
    _assert_where_value(delete_statement, "id", _ASSIGNMENT_ID)
    _assert_where_value(delete_statement, "user_id", _OTHER_USER_ID)
    assert all(not isinstance(statement, Update) for statement in fake.statements)


def test_repository_sql_errors_are_propagated_without_retry_or_swallowing():
    session_repo_cls, _ = _load_session_types()

    class _FailingSession(_FakeSession):
        def execute(self, statement, *args, **kwargs):
            self.statements.append(statement)
            raise SQLAlchemyError("synthetic SQL failure")

    fake = _FailingSession()
    repository = session_repo_cls(_uow(fake))

    with pytest.raises(SQLAlchemyError, match="synthetic SQL failure"):
        repository.get_by_token_hash(_TOKEN_HASH)
    assert len(fake.statements) == 1
