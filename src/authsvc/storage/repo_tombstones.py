from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError
from authsvc.storage.models import Environment, Tombstone

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["TombstoneRepo", "TombstoneRow"]


@dataclass(frozen=True, slots=True)
class TombstoneRow:
    id: UUID
    environment_id: UUID
    installation_id: UUID
    resources: dict[str, Any]
    volumes_kept: dict[str, Any]
    origin: dict[str, Any]
    created_at: datetime


class TombstoneRepo:
    """Storage access to environment tombstone provenance rows."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = Tombstone.__table__
        return (
            table.c.id,
            table.c.environment_id,
            table.c.installation_id,
            table.c.resources,
            table.c.volumes_kept,
            table.c.origin,
            table.c.created_at,
        )

    @staticmethod
    def _to_row(mapping: Any) -> TombstoneRow:
        return TombstoneRow(
            id=mapping["id"],
            environment_id=mapping["environment_id"],
            installation_id=mapping["installation_id"],
            resources=mapping["resources"],
            volumes_kept=mapping["volumes_kept"],
            origin=mapping["origin"],
            created_at=mapping["created_at"],
        )

    def record(
        self,
        *,
        tombstone_id: UUID,
        environment_id: UUID,
        installation_id: UUID,
        resources: dict[str, Any],
        volumes_kept: dict[str, Any],
        origin: dict[str, Any],
        created_at: datetime,
    ) -> TombstoneRow:
        env_table = Environment.__table__
        lock_env_stmt = (
            select(env_table.c.id)
            .where(env_table.c.id == environment_id)
            .with_for_update(key_share=True, read=True)
        )
        env_exists = self._session.execute(lock_env_stmt).scalar_one_or_none()
        if env_exists is None:
            raise AuthSvcError("Referenced environment does not exist.")

        tombstone_table = Tombstone.__table__
        statement = insert(tombstone_table).values(
            id=tombstone_id,
            environment_id=environment_id,
            installation_id=installation_id,
            resources=resources,
            volumes_kept=volumes_kept,
            origin=origin,
            created_at=created_at,
        )
        self._session.execute(statement)
        return TombstoneRow(
            id=tombstone_id,
            environment_id=environment_id,
            installation_id=installation_id,
            resources=resources,
            volumes_kept=volumes_kept,
            origin=origin,
            created_at=created_at,
        )

    def get_by_installation(self, installation_id: UUID) -> TombstoneRow | None:
        table = Tombstone.__table__
        statement = select(*self._columns()).where(table.c.installation_id == installation_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)
