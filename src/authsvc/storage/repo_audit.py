from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import and_, insert, select
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.models import AuditEvent as AuditEventModel

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["AuditRepo", "AuditRow"]


@dataclass(frozen=True, slots=True)
class AuditRow:
    id: int
    occurred_at: datetime
    actor_user_id: UUID | None
    actor_role: str
    action_code: str
    target_type: str
    target_id: str | None
    project_id: UUID | None
    environment_id: UUID | None
    outcome: str
    detail: dict


class AuditRepo:
    """Storage access to append-only audit_event rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = AuditEventModel.__table__
        return (
            table.c.id,
            table.c.occurred_at,
            table.c.actor_user_id,
            table.c.actor_role,
            table.c.action_code,
            table.c.target_type,
            table.c.target_id,
            table.c.project_id,
            table.c.environment_id,
            table.c.outcome,
            table.c.detail,
        )

    @staticmethod
    def _to_row(mapping) -> AuditRow:
        return AuditRow(
            id=mapping["id"],
            occurred_at=mapping["occurred_at"],
            actor_user_id=mapping["actor_user_id"],
            actor_role=mapping["actor_role"],
            action_code=mapping["action_code"],
            target_type=mapping["target_type"],
            target_id=mapping["target_id"],
            project_id=mapping["project_id"],
            environment_id=mapping["environment_id"],
            outcome=mapping["outcome"],
            detail=mapping["detail"],
        )

    def append(
        self,
        *,
        occurred_at: datetime,
        actor_user_id: UUID | None,
        actor_role: str,
        action_code: str,
        target_type: str,
        target_id: str | None,
        project_id: UUID | None,
        environment_id: UUID | None,
        outcome: str,
        detail: dict,
    ) -> AuditRow:
        table = AuditEventModel.__table__
        statement = (
            insert(table)
            .values(
                occurred_at=occurred_at,
                actor_user_id=actor_user_id,
                actor_role=actor_role,
                action_code=action_code,
                target_type=target_type,
                target_id=target_id,
                project_id=project_id,
                environment_id=environment_id,
                outcome=outcome,
                detail=detail,
            )
            .returning(*self._columns())
        )
        mapping = self._session.execute(statement).mappings().one()
        return self._to_row(mapping)

    def query(
        self,
        *,
        environment_id: UUID | None = None,
        project_id: UUID | None = None,
        actor_user_id: UUID | None = None,
        limit: int = 100,
        after_id: int | None = None,
    ) -> tuple[AuditRow, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise AuthSvcError("Audit query limit must be a positive integer.")

        table = AuditEventModel.__table__
        conditions = []
        if environment_id is not None:
            conditions.append(table.c.environment_id == environment_id)
        if project_id is not None:
            conditions.append(table.c.project_id == project_id)
        if actor_user_id is not None:
            conditions.append(table.c.actor_user_id == actor_user_id)

        if after_id is not None:
            if isinstance(after_id, bool) or not isinstance(after_id, int):
                raise AuthSvcError("Audit query after_id must be an integer.")
            cursor_stmt = (
                select(table.c.occurred_at)
                .where(table.c.id == after_id)
            )
            cursor_time = self._session.execute(cursor_stmt).scalar_one_or_none()
            if cursor_time is None:
                raise AuthSvcError(f"Audit cursor after_id={after_id} was not found.")
            conditions.append(
                (table.c.occurred_at > cursor_time)
                | (and_(table.c.occurred_at == cursor_time, table.c.id > after_id))
            )

        statement = select(*self._columns())
        if conditions:
            statement = statement.where(and_(*conditions))
        statement = (
            statement
            .order_by(table.c.occurred_at.asc(), table.c.id.asc())
            .limit(limit)
        )
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(m) for m in mappings)
