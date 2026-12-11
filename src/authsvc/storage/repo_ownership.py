from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.models import Environment, OwnershipManifest

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["OwnershipManifestRepo", "OwnershipManifestRow"]


@dataclass(frozen=True, slots=True)
class OwnershipManifestRow:
    env_id: UUID
    captured_at: datetime
    compose_project: str
    daemon_id: str
    daemon_root_dir: str
    docker_context: str
    daemon_rootless: bool
    resources: dict[str, Any]


class OwnershipManifestRepo:
    """Storage access to ownership manifest snapshots."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = OwnershipManifest.__table__
        return (
            table.c.env_id,
            table.c.captured_at,
            table.c.compose_project,
            table.c.daemon_id,
            table.c.daemon_root_dir,
            table.c.docker_context,
            table.c.daemon_rootless,
            table.c.resources,
        )

    @staticmethod
    def _to_row(mapping: Any) -> OwnershipManifestRow:
        return OwnershipManifestRow(
            env_id=mapping["env_id"],
            captured_at=mapping["captured_at"],
            compose_project=mapping["compose_project"],
            daemon_id=mapping["daemon_id"],
            daemon_root_dir=mapping["daemon_root_dir"],
            docker_context=mapping["docker_context"],
            daemon_rootless=mapping["daemon_rootless"],
            resources=mapping["resources"],
        )

    def record(
        self,
        *,
        env_id: UUID,
        captured_at: datetime,
        compose_project: str,
        daemon_id: str,
        daemon_root_dir: str,
        docker_context: str,
        daemon_rootless: bool,
        resources: dict[str, Any],
    ) -> OwnershipManifestRow:
        env_table = Environment.__table__
        lock_env_stmt = (
            select(env_table.c.id)
            .where(env_table.c.id == env_id)
            .with_for_update(key_share=True, read=True)
        )
        env_exists = self._session.execute(lock_env_stmt).scalar_one_or_none()
        if env_exists is None:
            raise AuthSvcError("Referenced environment does not exist.")

        manifest_table = OwnershipManifest.__table__
        statement = insert(manifest_table).values(
            env_id=env_id,
            captured_at=captured_at,
            compose_project=compose_project,
            daemon_id=daemon_id,
            daemon_root_dir=daemon_root_dir,
            docker_context=docker_context,
            daemon_rootless=daemon_rootless,
            resources=resources,
        )
        self._session.execute(statement)
        return OwnershipManifestRow(
            env_id=env_id,
            captured_at=captured_at,
            compose_project=compose_project,
            daemon_id=daemon_id,
            daemon_root_dir=daemon_root_dir,
            docker_context=docker_context,
            daemon_rootless=daemon_rootless,
            resources=resources,
        )

    def get_latest(self, env_id: UUID) -> OwnershipManifestRow | None:
        table = OwnershipManifest.__table__
        statement = (
            select(*self._columns())
            .where(table.c.env_id == env_id)
            .order_by(table.c.captured_at.desc())
            .limit(1)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)
