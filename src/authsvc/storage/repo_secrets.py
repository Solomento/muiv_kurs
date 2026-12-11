from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import and_, insert, select, update
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import Approval, Environment, Plan, Run, SecretRef

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["SecretRefRepo", "SecretRefRow"]


@dataclass(frozen=True, slots=True)
class SecretRefRow:
    id: UUID
    environment_id: UUID
    name: str
    secret_class: str
    version: int
    active_version: int | None
    state: str


class SecretRefRepo:
    """Storage access to secret reference metadata rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session
        self._uow = uow

    @staticmethod
    def _columns():
        table = SecretRef.__table__
        return (
            table.c.id,
            table.c.environment_id,
            table.c.name,
            table.c["class"].label("secret_class"),
            table.c.version,
            table.c.active_version,
            table.c.state,
        )

    @staticmethod
    def _to_row(mapping: Any) -> SecretRefRow:
        return SecretRefRow(
            id=mapping["id"],
            environment_id=mapping["environment_id"],
            name=mapping["name"],
            secret_class=mapping["secret_class"],
            version=mapping["version"],
            active_version=mapping["active_version"],
            state=mapping["state"],
        )

    def stage_secret(
        self,
        *,
        ref_id: UUID,
        environment_id: UUID,
        name: str,
        secret_class: str,
        version: int,
    ) -> SecretRefRow:
        env_table = Environment.__table__
        lock_env_stmt = (
            select(env_table.c.id)
            .where(env_table.c.id == environment_id)
            .with_for_update(key_share=True, read=True)
        )
        env_exists = self._session.execute(lock_env_stmt).scalar_one_or_none()
        if env_exists is None:
            raise AuthSvcError("Referenced environment does not exist.")

        secret_table = SecretRef.__table__
        statement = insert(secret_table).values(
            id=ref_id,
            environment_id=environment_id,
            name=name,
            **{"class": secret_class},
            version=version,
            active_version=None,
            state="staged",
        )
        self._session.execute(statement)
        return SecretRefRow(
            id=ref_id,
            environment_id=environment_id,
            name=name,
            secret_class=secret_class,
            version=version,
            active_version=None,
            state="staged",
        )

    def activate_secret(
        self,
        *,
        environment_id: UUID,
        name: str,
        version: int,
        invalidated_at: datetime,
    ) -> SecretRefRow:
        plan_table = Plan.__table__
        appr_table = Approval.__table__
        run_table = Run.__table__
        env_table = Environment.__table__
        secret_table = SecretRef.__table__

        env_exists_stmt = select(env_table.c.id).where(env_table.c.id == environment_id).limit(1)
        if self._session.execute(env_exists_stmt).scalar_one_or_none() is None:
            raise AuthSvcError("Referenced environment does not exist.")

        lock_environment_workflow(self._uow, environment_id)

        candidate_plan_ids_stmt = (
            select(plan_table.c.id)
            .where(
                and_(
                    plan_table.c.environment_id == environment_id,
                    plan_table.c.state == "approved",
                )
            )
            .order_by(plan_table.c.id.asc())
        )
        plan_ids = self._session.execute(candidate_plan_ids_stmt).scalars().all()

        locked_plans = []
        for pid in plan_ids:
            plan_lock_stmt = (
                select(plan_table.c.id, plan_table.c.state, plan_table.c.resume_only)
                .where(plan_table.c.id == pid)
                .with_for_update(key_share=True, read=False)
            )
            p_row = self._session.execute(plan_lock_stmt).mappings().one_or_none()
            if p_row is not None and p_row["state"] == "approved":
                locked_plans.append(p_row)

        for p in locked_plans:
            pid = p["id"]
            if p["resume_only"]:
                raise AuthSvcError(f"Cannot demote approved plan {pid}: plan has resume_only=True.")
            has_run_stmt = select(run_table.c.id).where(run_table.c.plan_id == pid).limit(1)
            if self._session.execute(has_run_stmt).first() is not None:
                raise AuthSvcError(
                    f"Cannot demote approved plan {pid}: a run already exists for this plan."
                )

        for p in locked_plans:
            pid = p["id"]
            lock_approvals_stmt = (
                select(appr_table.c.id)
                .where(appr_table.c.plan_id == pid)
                .order_by(appr_table.c.id.asc())
                .with_for_update(key_share=False, read=False)
            )
            self._session.execute(lock_approvals_stmt).scalars().all()

            spend_stmt = (
                update(appr_table)
                .where(
                    and_(
                        appr_table.c.plan_id == pid,
                        appr_table.c.readback_invalidated_at.is_(None),
                    )
                )
                .values(readback_invalidated_at=invalidated_at)
            )
            self._session.execute(spend_stmt)

            demote_stmt = (
                update(plan_table)
                .where(and_(plan_table.c.id == pid, plan_table.c.state == "approved"))
                .values(state="validated")
            )
            self._session.execute(demote_stmt)

        lock_env_stmt = (
            select(env_table.c.id)
            .where(env_table.c.id == environment_id)
            .with_for_update(key_share=True, read=True)
        )
        self._session.execute(lock_env_stmt).scalar_one_or_none()

        lock_secrets_stmt = (
            select(*self._columns())
            .where(
                and_(
                    secret_table.c.environment_id == environment_id,
                    secret_table.c.name == name,
                )
            )
            .order_by(secret_table.c.version.asc())
            .with_for_update(key_share=False, read=False)
        )
        secret_rows = self._session.execute(lock_secrets_stmt).mappings().all()

        candidate_row = None
        max_active_version: int | None = None
        for s in secret_rows:
            if s["state"] == "active":
                row_v = s["version"]
                if max_active_version is None or row_v > max_active_version:
                    max_active_version = row_v
            if s["version"] == version:
                candidate_row = s

        if candidate_row is None:
            raise AuthSvcError(f"Secret candidate version {version} not found for {name!r}.")
        if candidate_row["state"] != "staged":
            raise AuthSvcError(
                f"Secret candidate version {version} is in state "
                f"{candidate_row['state']!r}, expected 'staged'."
            )
        if max_active_version is not None and version < max_active_version:
            raise AuthSvcError(
                f"Refusing active version regression: target version {version} "
                f"< current active version {max_active_version}."
            )

        update_secret_stmt = (
            update(secret_table)
            .where(and_(secret_table.c.id == candidate_row["id"], secret_table.c.state == "staged"))
            .values(state="active", active_version=version)
        )
        self._session.execute(update_secret_stmt)

        fetch_stmt = select(*self._columns()).where(secret_table.c.id == candidate_row["id"])
        updated = self._session.execute(fetch_stmt).mappings().one()
        return self._to_row(updated)

    def get_active(self, environment_id: UUID, name: str) -> SecretRefRow | None:
        table = SecretRef.__table__
        statement = (
            select(*self._columns())
            .where(
                and_(
                    table.c.environment_id == environment_id,
                    table.c.name == name,
                    table.c.state == "active",
                )
            )
            .order_by(table.c.version.desc(), table.c.active_version.desc())
            .limit(1)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)
