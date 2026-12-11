from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import func, insert, select, update
from sqlalchemy.orm import Session

from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import Project as ProjectModel

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["ProjectRepo", "ProjectRow"]


@dataclass(frozen=True, slots=True)
class ProjectRow:
    id: UUID
    name: str
    description: str | None
    created_at: datetime
    archived_at: datetime | None


class ProjectRepo:
    """Storage access to project rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = ProjectModel.__table__
        return (
            table.c.id,
            table.c.name,
            table.c.description,
            table.c.created_at,
            table.c.archived_at,
        )

    @staticmethod
    def _to_row(mapping) -> ProjectRow:
        return ProjectRow(
            id=mapping["id"],
            name=mapping["name"],
            description=mapping["description"],
            created_at=mapping["created_at"],
            archived_at=mapping["archived_at"],
        )

    def create(
        self,
        *,
        name: str,
        description: str | None,
        created_at: datetime,
        project_id: UUID | None = None,
    ) -> ProjectRow:
        table = ProjectModel.__table__
        assigned_id = project_id if project_id is not None else new_storage_id()
        statement = insert(table).values(
            id=assigned_id,
            name=name,
            description=description,
            created_at=created_at,
            archived_at=None,
        )
        self._session.execute(statement)
        return ProjectRow(
            id=assigned_id,
            name=name,
            description=description,
            created_at=created_at,
            archived_at=None,
        )

    def get(self, project_id: UUID) -> ProjectRow | None:
        table = ProjectModel.__table__
        statement = select(*self._columns()).where(table.c.id == project_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def list_projects(self, *, include_archived: bool = False) -> tuple[ProjectRow, ...]:
        table = ProjectModel.__table__
        statement = select(*self._columns())
        if not include_archived:
            statement = statement.where(table.c.archived_at.is_(None))
        statement = statement.order_by(table.c.name.asc())
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(mapping) for mapping in mappings)

    def lock_project(self, project_id: UUID) -> ProjectRow | None:
        table = ProjectModel.__table__
        statement = (
            select(*self._columns())
            .where(table.c.id == project_id)
            .with_for_update(key_share=False, read=False)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def archive(self, project_id: UUID, *, archived_at: datetime) -> bool:
        if self.lock_project(project_id) is None:
            return False
        table = ProjectModel.__table__
        statement = (
            update(table)
            .values(archived_at=func.greatest(archived_at, table.c.created_at))
            .where(table.c.id == project_id, table.c.archived_at.is_(None))
        )
        result = self._session.execute(statement)
        return result.rowcount > 0
