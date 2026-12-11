from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import func, insert, select, update
from sqlalchemy.orm import Session

from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import Session as SessionModel

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["SessionRow", "SessionTokenRepo"]


@dataclass(frozen=True, slots=True)
class SessionRow:
    id: UUID
    token_hash: str = field(repr=False)
    user_id: UUID
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    last_seen_at: datetime

    def __repr__(self) -> str:
        return (
            f"SessionRow(id={self.id!r}, token_hash='<redacted>', user_id={self.user_id!r}, "
            f"issued_at={self.issued_at!r}, expires_at={self.expires_at!r}, "
            f"revoked_at={self.revoked_at!r}, last_seen_at={self.last_seen_at!r})"
        )


class SessionTokenRepo:
    """Storage access to session rows and token hashes."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = SessionModel.__table__
        return (
            table.c.id,
            table.c.token_hash,
            table.c.user_id,
            table.c.issued_at,
            table.c.expires_at,
            table.c.revoked_at,
            table.c.last_seen_at,
        )

    @staticmethod
    def _to_row(mapping) -> SessionRow:
        return SessionRow(
            id=mapping["id"],
            token_hash=mapping["token_hash"],
            user_id=mapping["user_id"],
            issued_at=mapping["issued_at"],
            expires_at=mapping["expires_at"],
            revoked_at=mapping["revoked_at"],
            last_seen_at=mapping["last_seen_at"],
        )

    def get_by_token_hash(self, token_hash: str) -> SessionRow | None:
        table = SessionModel.__table__
        statement = select(*self._columns()).where(table.c.token_hash == token_hash)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_by_id(self, session_id: UUID) -> SessionRow | None:
        table = SessionModel.__table__
        statement = select(*self._columns()).where(table.c.id == session_id).with_for_update()
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_sessions_for_user(self, user_id: UUID) -> tuple[SessionRow, ...]:
        table = SessionModel.__table__
        statement = (
            select(*self._columns())
            .where(table.c.user_id == user_id, table.c.revoked_at.is_(None))
            .order_by(table.c.id.asc())
            .with_for_update()
        )
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(mapping) for mapping in mappings)

    def revoke_all_for_user(self, user_id: UUID, *, at: datetime) -> int:
        table = SessionModel.__table__
        statement = (
            update(table)
            .values(revoked_at=func.greatest(at, table.c.issued_at))
            .where(table.c.user_id == user_id, table.c.revoked_at.is_(None))
        )
        result = self._session.execute(statement)
        return result.rowcount

    def issue(
        self,
        *,
        user_id: UUID,
        token_hash: str,
        issued_at: datetime,
        expires_at: datetime,
    ) -> UUID:
        table = SessionModel.__table__
        session_id = new_storage_id()
        statement = insert(table).values(
            id=session_id,
            token_hash=token_hash,
            user_id=user_id,
            issued_at=issued_at,
            expires_at=expires_at,
            last_seen_at=issued_at,
        )
        self._session.execute(statement)
        return session_id

    def touch(self, session_id: UUID, *, last_seen_at: datetime) -> bool:
        table = SessionModel.__table__
        statement = (
            update(table)
            .values(last_seen_at=last_seen_at)
            .where(
                table.c.id == session_id,
                table.c.revoked_at.is_(None),
                table.c.expires_at > last_seen_at,
            )
        )
        result = self._session.execute(statement)
        return result.rowcount > 0

    def revoke_session(self, session_id: UUID, *, revoked_at: datetime) -> bool:
        table = SessionModel.__table__
        statement = (
            update(table)
            .values(revoked_at=func.greatest(revoked_at, table.c.issued_at))
            .where(table.c.id == session_id, table.c.revoked_at.is_(None))
        )
        result = self._session.execute(statement)
        return result.rowcount > 0
