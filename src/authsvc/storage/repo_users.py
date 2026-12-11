from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import AppUser

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["UserRepo", "UserRow"]


@dataclass(frozen=True, slots=True)
class UserRow:
    id: UUID
    username: str
    password_scrypt: str = field(repr=False)
    is_disabled: bool
    created_at: datetime
    updated_at: datetime

    def __repr__(self) -> str:
        return (
            f"UserRow(id={self.id!r}, username={self.username!r}, "
            "password_scrypt='<redacted>', "
            f"is_disabled={self.is_disabled!r}, created_at={self.created_at!r}, "
            f"updated_at={self.updated_at!r})"
        )


class UserRepo:
    """Storage access to app_user rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = AppUser.__table__
        return (
            table.c.id,
            table.c.username,
            table.c.password_scrypt,
            table.c.is_disabled,
            table.c.created_at,
            table.c.updated_at,
        )

    @staticmethod
    def _to_row(mapping) -> UserRow:
        return UserRow(
            id=mapping["id"],
            username=mapping["username"],
            password_scrypt=mapping["password_scrypt"],
            is_disabled=mapping["is_disabled"],
            created_at=mapping["created_at"],
            updated_at=mapping["updated_at"],
        )

    def get(self, user_id: UUID) -> UserRow | None:
        table = AppUser.__table__
        statement = select(*self._columns()).where(table.c.id == user_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_user(self, user_id: UUID) -> UserRow | None:
        table = AppUser.__table__
        statement = (
            select(*self._columns())
            .where(table.c.id == user_id)
            .with_for_update(key_share=True, read=False)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def get_by_username(self, username: str) -> UserRow | None:
        table = AppUser.__table__
        statement = select(*self._columns()).where(table.c.username == username)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def create(
        self,
        *,
        username: str,
        password_scrypt: str,
        created_at: datetime,
        user_id: UUID | None = None,
    ) -> UserRow:
        table = AppUser.__table__
        assigned_id = user_id if user_id is not None else new_storage_id()
        statement = insert(table).values(
            id=assigned_id,
            username=username,
            password_scrypt=password_scrypt,
            is_disabled=False,
            created_at=created_at,
            updated_at=created_at,
        )
        self._session.execute(statement)
        return UserRow(
            id=assigned_id,
            username=username,
            password_scrypt=password_scrypt,
            is_disabled=False,
            created_at=created_at,
            updated_at=created_at,
        )

    def update_password(self, user_id: UUID, *, password_scrypt: str, updated_at: datetime) -> bool:
        if self.lock_user(user_id) is None:
            return False
        table = AppUser.__table__
        statement = (
            update(table)
            .values(password_scrypt=password_scrypt, updated_at=updated_at)
            .where(table.c.id == user_id)
        )
        result = self._session.execute(statement)
        return result.rowcount > 0

    def set_disabled(self, user_id: UUID, *, is_disabled: bool, updated_at: datetime) -> bool:
        if self.lock_user(user_id) is None:
            return False
        table = AppUser.__table__
        statement = (
            update(table)
            .values(is_disabled=is_disabled, updated_at=updated_at)
            .where(table.c.id == user_id)
        )
        result = self._session.execute(statement)
        return result.rowcount > 0
