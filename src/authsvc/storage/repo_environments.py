from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from authsvc.storage.models import Environment as EnvironmentModel
from authsvc.storage.models import Project as ProjectModel
from authsvc.storage.repo_audit import AuditRepo

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = [
    "EnvironmentRepo",
    "EnvironmentRow",
    "SlotReleaseResult",
    "SlotReleaseState",
]


class SlotReleaseState(StrEnum):
    CLEARED = "cleared"
    NOT_HELD = "not_held"
    HELD_BY_OTHER = "held_by_other"


@dataclass(frozen=True, slots=True)
class SlotReleaseResult:
    state: SlotReleaseState
    previous_active_run_id: UUID | None


@dataclass(frozen=True, slots=True)
class EnvironmentRow:
    id: UUID
    installation_id: UUID
    project_id: UUID
    iam_version: str
    pg_major: int
    iam_digest: str
    pg_digest: str
    amd64_manifest_digests: dict
    stand_dir: str
    compose_project_name: str
    ports: dict
    container_env: dict
    state: str
    quarantined: bool
    fencing_generation: int
    active_run_id: UUID | None
    daemon_id: str
    daemon_root_dir: str
    docker_context: str
    daemon_rootless: bool
    created_at: datetime
    removed_at: datetime | None


class EnvironmentRepo:
    """Storage access to environment rows and slot management."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._uow: UnitOfWork = uow
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = EnvironmentModel.__table__
        return (
            table.c.id,
            table.c.installation_id,
            table.c.project_id,
            table.c.iam_version,
            table.c.pg_major,
            table.c.iam_digest,
            table.c.pg_digest,
            table.c.amd64_manifest_digests,
            table.c.stand_dir,
            table.c.compose_project_name,
            table.c.ports,
            table.c.container_env,
            table.c.state,
            table.c.quarantined,
            table.c.fencing_generation,
            table.c.active_run_id,
            table.c.daemon_id,
            table.c.daemon_root_dir,
            table.c.docker_context,
            table.c.daemon_rootless,
            table.c.created_at,
            table.c.removed_at,
        )

    @staticmethod
    def _to_row(mapping) -> EnvironmentRow:
        return EnvironmentRow(
            id=mapping["id"],
            installation_id=mapping["installation_id"],
            project_id=mapping["project_id"],
            iam_version=mapping["iam_version"],
            pg_major=mapping["pg_major"],
            iam_digest=mapping["iam_digest"],
            pg_digest=mapping["pg_digest"],
            amd64_manifest_digests=mapping["amd64_manifest_digests"],
            stand_dir=mapping["stand_dir"],
            compose_project_name=mapping["compose_project_name"],
            ports=mapping["ports"],
            container_env=mapping["container_env"],
            state=mapping["state"],
            quarantined=mapping["quarantined"],
            fencing_generation=mapping["fencing_generation"],
            active_run_id=mapping["active_run_id"],
            daemon_id=mapping["daemon_id"],
            daemon_root_dir=mapping["daemon_root_dir"],
            docker_context=mapping["docker_context"],
            daemon_rootless=mapping["daemon_rootless"],
            created_at=mapping["created_at"],
            removed_at=mapping["removed_at"],
        )

    def create(
        self,
        *,
        env_id: UUID,
        installation_id: UUID,
        project_id: UUID,
        iam_version: str,
        pg_major: int,
        iam_digest: str,
        pg_digest: str,
        amd64_manifest_digests: dict,
        stand_dir: str,
        compose_project_name: str,
        ports: dict,
        container_env: dict,
        daemon_id: str,
        daemon_root_dir: str,
        docker_context: str,
        daemon_rootless: bool,
        created_at: datetime,
    ) -> EnvironmentRow:
        project_table = ProjectModel.__table__
        lock_project_stmt = (
            select(project_table.c.id)
            .where(project_table.c.id == project_id)
            .with_for_update(key_share=True, read=True)
        )
        self._session.execute(lock_project_stmt)

        table = EnvironmentModel.__table__
        insert_stmt = insert(table).values(
            id=env_id,
            installation_id=installation_id,
            project_id=project_id,
            iam_version=iam_version,
            pg_major=pg_major,
            iam_digest=iam_digest,
            pg_digest=pg_digest,
            amd64_manifest_digests=amd64_manifest_digests,
            stand_dir=stand_dir,
            compose_project_name=compose_project_name,
            ports=ports,
            container_env=container_env,
            state="unknown",
            quarantined=False,
            fencing_generation=0,
            active_run_id=None,
            daemon_id=daemon_id,
            daemon_root_dir=daemon_root_dir,
            docker_context=docker_context,
            daemon_rootless=daemon_rootless,
            created_at=created_at,
            removed_at=None,
        )
        self._session.execute(insert_stmt)
        return EnvironmentRow(
            id=env_id,
            installation_id=installation_id,
            project_id=project_id,
            iam_version=iam_version,
            pg_major=pg_major,
            iam_digest=iam_digest,
            pg_digest=pg_digest,
            amd64_manifest_digests=amd64_manifest_digests,
            stand_dir=stand_dir,
            compose_project_name=compose_project_name,
            ports=ports,
            container_env=container_env,
            state="unknown",
            quarantined=False,
            fencing_generation=0,
            active_run_id=None,
            daemon_id=daemon_id,
            daemon_root_dir=daemon_root_dir,
            docker_context=docker_context,
            daemon_rootless=daemon_rootless,
            created_at=created_at,
            removed_at=None,
        )

    def get(self, env_id: UUID) -> EnvironmentRow | None:
        table = EnvironmentModel.__table__
        statement = select(*self._columns()).where(table.c.id == env_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_environment(self, env_id: UUID) -> EnvironmentRow | None:
        table = EnvironmentModel.__table__
        statement = (
            select(*self._columns())
            .where(table.c.id == env_id)
            .with_for_update(key_share=True, read=False)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def update_state(self, env_id: UUID, *, state: str) -> bool:
        locked = self.lock_environment(env_id)
        if locked is None:
            return False
        table = EnvironmentModel.__table__
        statement = (
            update(table)
            .values(state=state)
            .where(table.c.id == env_id)
        )
        result = self._session.execute(statement)
        return result.rowcount > 0

    def quarantine(
        self,
        env_id: UUID,
        *,
        actor_user_id: UUID | None,
        actor_role: str,
        occurred_at: datetime,
        detail: dict,
    ) -> int:
        locked = self.lock_environment(env_id)
        if locked is None:
            return 0
        if locked.quarantined:
            return 0

        new_generation = locked.fencing_generation + 1
        table = EnvironmentModel.__table__
        statement = (
            update(table)
            .values(
                quarantined=True,
                fencing_generation=new_generation,
            )
            .where(
                table.c.id == env_id,
                table.c.quarantined.is_(False),
            )
        )
        result = self._session.execute(statement)
        if result.rowcount == 0:
            return 0

        audit_repo = AuditRepo(self._uow)
        audit_repo.append(
            occurred_at=occurred_at,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            action_code="environment.quarantined",
            target_type="environment",
            target_id=str(env_id),
            project_id=locked.project_id,
            environment_id=env_id,
            outcome="success",
            detail=detail,
        )
        return new_generation

    def clear_quarantine(
        self,
        env_id: UUID,
        *,
        actor_user_id: UUID | None,
        actor_role: str,
        detail: dict,
        occurred_at: datetime,
    ) -> int:
        locked = self.lock_environment(env_id)
        if locked is None:
            return 0
        if not locked.quarantined:
            return 0

        new_generation = locked.fencing_generation + 1
        audit_repo = AuditRepo(self._uow)
        audit_repo.append(
            occurred_at=occurred_at,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            action_code="environment.quarantine_cleared",
            target_type="environment",
            target_id=str(env_id),
            project_id=locked.project_id,
            environment_id=env_id,
            outcome="success",
            detail=detail,
        )

        table = EnvironmentModel.__table__
        statement = (
            update(table)
            .values(
                quarantined=False,
                state="unknown",
                fencing_generation=new_generation,
            )
            .where(
                table.c.id == env_id,
                table.c.quarantined.is_(True),
            )
        )
        result = self._session.execute(statement)
        if result.rowcount == 0:
            return 0
        return new_generation

    def release_active_run(
        self,
        env_id: UUID,
        expected_run_id: UUID,
    ) -> SlotReleaseResult:
        locked = self.lock_environment(env_id)
        if locked is None or locked.active_run_id is None:
            return SlotReleaseResult(SlotReleaseState.NOT_HELD, None)
        if locked.active_run_id != expected_run_id:
            return SlotReleaseResult(SlotReleaseState.HELD_BY_OTHER, locked.active_run_id)

        table = EnvironmentModel.__table__
        statement = (
            update(table)
            .values(active_run_id=None)
            .where(
                table.c.id == env_id,
                table.c.active_run_id == expected_run_id,
            )
        )
        self._session.execute(statement)
        return SlotReleaseResult(SlotReleaseState.CLEARED, expected_run_id)

    def mark_removed(self, env_id: UUID, *, removed_at: datetime) -> bool:
        locked = self.lock_environment(env_id)
        if locked is None:
            return False
        table = EnvironmentModel.__table__
        statement = (
            update(table)
            .values(removed_at=removed_at)
            .where(table.c.id == env_id)
        )
        result = self._session.execute(statement)
        return result.rowcount > 0
