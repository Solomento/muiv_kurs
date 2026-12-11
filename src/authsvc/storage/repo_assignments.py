from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from authsvc.core.clock import Clock
from authsvc.core.errors import AuthSvcError
from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import AppUser, Assignment, Role

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["AssignmentRepo", "AssignmentRow"]


@dataclass(frozen=True, slots=True)
class AssignmentRow:
    id: UUID
    user_id: UUID
    role_id: int
    role_code: str
    scope_type: str
    project_id: UUID | None
    environment_id: UUID | None
    created_at: datetime


class AssignmentRepo:
    """Storage access to role assignments and their role codes."""

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._session: Session = uow.session
        self._clock = clock

    @staticmethod
    def _joined_statement():
        assignment = Assignment.__table__
        role = Role.__table__
        return select(
            assignment.c.id,
            assignment.c.user_id,
            assignment.c.role_id,
            role.c.code.label("role_code"),
            assignment.c.scope_type,
            assignment.c.project_id,
            assignment.c.environment_id,
            assignment.c.created_at,
        ).join(role, assignment.c.role_id == role.c.id)

    @staticmethod
    def _to_row(mapping) -> AssignmentRow:
        return AssignmentRow(
            id=mapping["id"],
            user_id=mapping["user_id"],
            role_id=mapping["role_id"],
            role_code=mapping["role_code"],
            scope_type=mapping["scope_type"],
            project_id=mapping["project_id"],
            environment_id=mapping["environment_id"],
            created_at=mapping["created_at"],
        )

    def assignments_for_user(self, user_id: UUID) -> tuple[AssignmentRow, ...]:
        assignment = Assignment.__table__
        statement = (
            self._joined_statement()
            .where(assignment.c.user_id == user_id)
            .order_by(assignment.c.id.asc())
        )
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(mapping) for mapping in mappings)

    def _lock_user(self, user_id: UUID) -> bool:
        table = AppUser.__table__
        statement = (
            select(table.c.id)
            .where(table.c.id == user_id)
            .with_for_update(key_share=True, read=False)
        )
        return self._session.execute(statement).scalar_one_or_none() is not None

    def _joined_assignment(self, assignment_id: UUID) -> AssignmentRow | None:
        assignment = Assignment.__table__
        statement = self._joined_statement().where(assignment.c.id == assignment_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def grant(
        self,
        *,
        user_id: UUID,
        role_id: int,
        scope_type: str,
        project_id: UUID | None = None,
        environment_id: UUID | None = None,
    ) -> AssignmentRow:
        if not self._lock_user(user_id):
            raise AuthSvcError("assignment target user was not found")
        assignment = Assignment.__table__
        assignment_id = new_storage_id()
        created_at = self._clock.now()
        statement = insert(assignment).values(
            id=assignment_id,
            user_id=user_id,
            role_id=role_id,
            scope_type=scope_type,
            project_id=project_id,
            environment_id=environment_id,
            created_at=created_at,
        )
        self._session.execute(statement)
        row = self._joined_assignment(assignment_id)
        if row is None:
            raise AuthSvcError("inserted assignment could not be read")
        return row

    def revoke(self, *, assignment_id: UUID, user_id: UUID) -> bool:
        assignment = Assignment.__table__
        identify = select(assignment.c.user_id).where(assignment.c.id == assignment_id)
        actual_user_id = self._session.execute(identify).scalar_one_or_none()
        if actual_user_id is None:
            return False
        if not self._lock_user(actual_user_id):
            return False
        statement = delete(assignment).where(
            assignment.c.id == assignment_id,
            assignment.c.user_id == user_id,
        )
        result = self._session.execute(statement)
        return result.rowcount > 0
