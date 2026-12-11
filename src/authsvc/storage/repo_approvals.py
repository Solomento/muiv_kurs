from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import and_, insert, select, update
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import Approval, AppUser, Plan

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["ApprovalRepo", "ApprovalRow"]


@dataclass(frozen=True, slots=True)
class ApprovalRow:
    id: UUID
    plan_id: UUID
    approver_id: UUID
    snapshot: dict[str, Any]
    snapshot_sha256: str
    state_fingerprint: str
    decided_at: datetime
    readback_invalidated_at: datetime | None


class ApprovalRepo:
    """Storage access to plan approval rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session
        self._uow = uow

    @staticmethod
    def _columns():
        table = Approval.__table__
        return (
            table.c.id,
            table.c.plan_id,
            table.c.approver_id,
            table.c.snapshot,
            table.c.snapshot_sha256,
            table.c.state_fingerprint,
            table.c.decided_at,
            table.c.readback_invalidated_at,
        )

    @staticmethod
    def _to_row(mapping: Any) -> ApprovalRow:
        return ApprovalRow(
            id=mapping["id"],
            plan_id=mapping["plan_id"],
            approver_id=mapping["approver_id"],
            snapshot=mapping["snapshot"],
            snapshot_sha256=mapping["snapshot_sha256"],
            state_fingerprint=mapping["state_fingerprint"],
            decided_at=mapping["decided_at"],
            readback_invalidated_at=mapping["readback_invalidated_at"],
        )

    def approve_plan(
        self,
        *,
        approval_id: UUID,
        plan_id: UUID,
        approver_id: UUID,
        snapshot: dict[str, Any],
        snapshot_sha256: str,
        state_fingerprint: str,
        decided_at: datetime,
    ) -> ApprovalRow:
        user_table = AppUser.__table__
        lock_approver_stmt = (
            select(user_table.c.id)
            .where(user_table.c.id == approver_id)
            .with_for_update(key_share=True, read=False)
        )
        self._session.execute(lock_approver_stmt).scalar_one_or_none()

        plan_table = Plan.__table__
        environment_id = self._session.execute(
            select(plan_table.c.environment_id).where(plan_table.c.id == plan_id)
        ).scalar_one_or_none()
        if environment_id is None:
            raise AuthSvcError("Referenced plan does not exist.")
        lock_environment_workflow(self._uow, environment_id)
        lock_plan_stmt = (
            select(plan_table.c.state)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        current_plan_state = self._session.execute(lock_plan_stmt).scalar_one_or_none()
        if current_plan_state is None:
            raise AuthSvcError("Referenced plan does not exist.")
        if current_plan_state != "validated":
            raise AuthSvcError(
                f"Plan must be in validated state to approve, currently in {current_plan_state!r}."
            )

        approval_table = Approval.__table__
        statement = insert(approval_table).values(
            id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            state_fingerprint=state_fingerprint,
            decided_at=decided_at,
            readback_invalidated_at=None,
        )
        self._session.execute(statement)

        update_plan_stmt = (
            update(plan_table)
            .where(and_(plan_table.c.id == plan_id, plan_table.c.state == "validated"))
            .values(state="approved")
        )
        self._session.execute(update_plan_stmt)

        return ApprovalRow(
            id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256=snapshot_sha256,
            state_fingerprint=state_fingerprint,
            decided_at=decided_at,
            readback_invalidated_at=None,
        )

    def get(self, approval_id: UUID) -> ApprovalRow | None:
        table = Approval.__table__
        statement = select(*self._columns()).where(table.c.id == approval_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def get_unspent_for_plan(self, plan_id: UUID) -> ApprovalRow | None:
        table = Approval.__table__
        statement = select(*self._columns()).where(
            and_(table.c.plan_id == plan_id, table.c.readback_invalidated_at.is_(None))
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def spend_approvals_for_plan(self, plan_id: UUID, *, invalidated_at: datetime) -> int:
        plan_table = Plan.__table__
        lock_parent_plan_stmt = (
            select(plan_table.c.id)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        self._session.execute(lock_parent_plan_stmt).scalar_one_or_none()

        table = Approval.__table__
        lock_stmt = (
            select(table.c.id)
            .where(and_(table.c.plan_id == plan_id, table.c.readback_invalidated_at.is_(None)))
            .order_by(table.c.id.asc())
            .with_for_update(key_share=False, read=False)
        )
        unspent_ids = self._session.execute(lock_stmt).scalars().all()
        if not unspent_ids:
            return 0
        statement = (
            update(table)
            .where(and_(table.c.id.in_(unspent_ids), table.c.readback_invalidated_at.is_(None)))
            .values(readback_invalidated_at=invalidated_at)
        )
        result = self._session.execute(statement)
        return result.rowcount
