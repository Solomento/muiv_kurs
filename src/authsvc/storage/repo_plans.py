from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import and_, insert, select, update
from sqlalchemy.orm import Session

from authsvc.storage.models import AppUser, Environment, Plan
from authsvc.storage.repo_approvals import ApprovalRepo

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["PlanRepo", "PlanRow"]


@dataclass(frozen=True, slots=True)
class PlanRow:
    id: UUID
    environment_id: UUID
    author_id: UUID
    template_version: str
    steps: list[dict[str, Any]]
    state: str
    resume_only: bool
    created_at: datetime


class PlanRepo:
    """Storage access to plan rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._uow: UnitOfWork = uow
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = Plan.__table__
        return (
            table.c.id,
            table.c.environment_id,
            table.c.author_id,
            table.c.template_version,
            table.c.steps,
            table.c.state,
            table.c.resume_only,
            table.c.created_at,
        )

    @staticmethod
    def _to_row(mapping: Any) -> PlanRow:
        return PlanRow(
            id=mapping["id"],
            environment_id=mapping["environment_id"],
            author_id=mapping["author_id"],
            template_version=mapping["template_version"],
            steps=mapping["steps"],
            state=mapping["state"],
            resume_only=mapping["resume_only"],
            created_at=mapping["created_at"],
        )

    def create_draft(
        self,
        *,
        plan_id: UUID,
        environment_id: UUID,
        author_id: UUID,
        template_version: str,
        steps: list[dict[str, Any]],
        created_at: datetime,
    ) -> PlanRow:
        user_table = AppUser.__table__
        lock_author_stmt = (
            select(user_table.c.id)
            .where(user_table.c.id == author_id)
            .with_for_update(key_share=True, read=False)
        )
        author_exists = self._session.execute(lock_author_stmt).scalar_one_or_none()
        if author_exists is None:
            stmt_env_chk = (
                select(Environment.__table__.c.id)
                .where(Environment.__table__.c.id == environment_id)
                .with_for_update(key_share=True, read=False)
            )
            self._session.execute(stmt_env_chk).scalar_one_or_none()
        else:
            env_table = Environment.__table__
            lock_env_stmt = (
                select(env_table.c.id)
                .where(env_table.c.id == environment_id)
                .with_for_update(key_share=True, read=False)
            )
            self._session.execute(lock_env_stmt).scalar_one_or_none()

        plan_table = Plan.__table__
        statement = insert(plan_table).values(
            id=plan_id,
            environment_id=environment_id,
            author_id=author_id,
            template_version=template_version,
            steps=steps,
            state="draft",
            resume_only=False,
            created_at=created_at,
        )
        self._session.execute(statement)
        return PlanRow(
            id=plan_id,
            environment_id=environment_id,
            author_id=author_id,
            template_version=template_version,
            steps=steps,
            state="draft",
            resume_only=False,
            created_at=created_at,
        )

    def get(self, plan_id: UUID) -> PlanRow | None:
        table = Plan.__table__
        statement = select(*self._columns()).where(table.c.id == plan_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_plan(self, plan_id: UUID) -> PlanRow | None:
        table = Plan.__table__
        statement = (
            select(*self._columns())
            .where(table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def transition_state(self, plan_id: UUID, *, from_state: str, to_state: str) -> bool:
        current = self.lock_plan(plan_id)
        if current is None:
            return False
        if current.state != from_state:
            return False
        table = Plan.__table__
        statement = (
            update(table)
            .where(and_(table.c.id == plan_id, table.c.state == from_state))
            .values(state=to_state)
        )
        result = self._session.execute(statement)
        return result.rowcount > 0

    def mark_superseded(self, plan_id: UUID, *, invalidated_at: datetime) -> bool:
        current = self.lock_plan(plan_id)
        if current is None:
            return False
        approval_repo = ApprovalRepo(self._uow)
        approval_repo.spend_approvals_for_plan(plan_id, invalidated_at=invalidated_at)
        table = Plan.__table__
        statement = update(table).where(table.c.id == plan_id).values(state="superseded")
        result = self._session.execute(statement)
        return result.rowcount > 0
