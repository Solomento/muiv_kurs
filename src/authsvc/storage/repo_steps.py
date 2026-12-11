from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import and_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from authsvc.core.enums import StepState, allowed_transitions
from authsvc.core.errors import AuthSvcError
from authsvc.storage.ids import new_storage_id
from authsvc.storage.models import Environment, Run, Step

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["UNCHANGED", "StepRepo", "StepRow", "StepUpdatePatch"]


class _UnchangedSentinel:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNCHANGED"


UNCHANGED: _UnchangedSentinel = _UnchangedSentinel()

_TERMINAL_STATES = frozenset(
    {
        StepState.SUCCEEDED.value,
        StepState.FAILED.value,
        StepState.SKIPPED.value,
        StepState.CANCELLED.value,
    }
)


@dataclass(frozen=True, slots=True)
class StepRow:
    id: UUID
    run_id: UUID
    seq: int
    adapter_action: str
    args_frozen: dict
    state: str
    result: dict | None
    consequences: dict | None
    started_at: datetime | None
    finished_at: datetime | None


@dataclass(frozen=True, slots=True)
class StepUpdatePatch:
    target_state: str
    result: dict | _UnchangedSentinel | None = UNCHANGED
    consequences: dict | _UnchangedSentinel | None = UNCHANGED
    started_at: datetime | _UnchangedSentinel | None = UNCHANGED
    finished_at: datetime | _UnchangedSentinel | None = UNCHANGED


class StepRepo:
    """Storage repository for execution step rows, state transitions, and step queries."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._uow: UnitOfWork = uow
        self._session: Session = uow.session

    @staticmethod
    def _columns() -> tuple[Any, ...]:
        table = Step.__table__
        return (
            table.c.id,
            table.c.run_id,
            table.c.seq,
            table.c.adapter_action,
            table.c.args_frozen,
            table.c.state,
            table.c.result,
            table.c.consequences,
            table.c.started_at,
            table.c.finished_at,
        )

    @staticmethod
    def _to_row(mapping: Any) -> StepRow:
        return StepRow(
            id=mapping["id"],
            run_id=mapping["run_id"],
            seq=mapping["seq"],
            adapter_action=mapping["adapter_action"],
            args_frozen=mapping["args_frozen"],
            state=mapping["state"],
            result=mapping["result"],
            consequences=mapping["consequences"],
            started_at=mapping["started_at"],
            finished_at=mapping["finished_at"],
        )

    def create_steps(
        self, run_id: UUID, steps: tuple[tuple[int, str, dict], ...]
    ) -> tuple[StepRow, ...]:
        if not steps:
            return ()

        run_table = Run.__table__
        lock_run_stmt = (
            select(
                run_table.c.id,
                run_table.c.state,
                run_table.c.environment_id,
            )
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=True, read=False)
        )
        parent_run = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if parent_run is None:
            raise AuthSvcError(f"Parent run {run_id} does not exist.")

        parent_state = parent_run["state"]
        if parent_state == "finished":
            raise AuthSvcError("Cannot insert steps into a finished run.")
        if parent_state not in ("queued", "running", "reconciling"):
            raise AuthSvcError(f"Cannot insert steps for run in state {parent_state!r}.")

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.quarantined,
            )
            .where(env_table.c.id == parent_run["environment_id"])
            .with_for_update(key_share=True, read=False)
        )
        parent_env = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if parent_env is None:
            raise AuthSvcError("Parent environment does not exist.")
        if parent_state in ("running", "reconciling") and parent_env["quarantined"]:
            raise AuthSvcError("Cannot insert steps while environment is quarantined.")

        seen_seqs: set[int] = set()
        insert_payloads: list[dict[str, Any]] = []
        for seq, adapter_action, args_frozen in steps:
            if seq in seen_seqs:
                raise AuthSvcError(f"Duplicate step sequence {seq} in create_steps request.")
            seen_seqs.add(seq)
            if not isinstance(args_frozen, dict):
                raise AuthSvcError("args_frozen must be a dictionary object.")
            insert_payloads.append(
                {
                    "id": new_storage_id(),
                    "run_id": run_id,
                    "seq": seq,
                    "adapter_action": adapter_action,
                    "args_frozen": args_frozen,
                    "state": StepState.PENDING.value,
                    "result": None,
                    "consequences": None,
                    "started_at": None,
                    "finished_at": None,
                }
            )

        step_table = Step.__table__
        insert_stmt = pg_insert(step_table).values(insert_payloads).returning(*self._columns())
        mappings = self._session.execute(insert_stmt).mappings().all()
        rows = [self._to_row(m) for m in mappings]
        rows.sort(key=lambda r: r.seq)
        return tuple(rows)

    def get(self, step_id: UUID) -> StepRow | None:
        step_table = Step.__table__
        statement = select(*self._columns()).where(step_table.c.id == step_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def list_for_run(self, run_id: UUID) -> tuple[StepRow, ...]:
        step_table = Step.__table__
        statement = (
            select(*self._columns())
            .where(step_table.c.run_id == run_id)
            .order_by(step_table.c.seq.asc())
        )
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(m) for m in mappings)

    def update_step(
        self,
        step_id: UUID,
        *,
        expected_fencing_generation: int,
        patch: StepUpdatePatch,
    ) -> bool:
        step_table = Step.__table__
        discover_stmt = select(
            step_table.c.run_id,
            step_table.c.state,
            step_table.c.seq,
            step_table.c.adapter_action,
            step_table.c.args_frozen,
        ).where(step_table.c.id == step_id)
        discovered = self._session.execute(discover_stmt).mappings().one_or_none()
        if discovered is None:
            return False

        discovered_run_id: UUID = discovered["run_id"]
        discovered_state: str = discovered["state"]
        if discovered_state in _TERMINAL_STATES:
            return False

        try:
            target_enum = StepState(patch.target_state)
            current_enum = StepState(discovered_state)
        except ValueError:
            return False

        if target_enum not in allowed_transitions(current_enum):
            return False

        run_table = Run.__table__
        lock_run_stmt = (
            select(
                run_table.c.state,
                run_table.c.outcome,
                run_table.c.started_at,
                run_table.c.cancellation_requested,
                run_table.c.fencing_generation,
                run_table.c.environment_id,
            )
            .where(run_table.c.id == discovered_run_id)
            .with_for_update(key_share=True, read=False)
        )
        parent_run = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if parent_run is None:
            return False

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.active_run_id,
                env_table.c.fencing_generation,
                env_table.c.quarantined,
            )
            .where(env_table.c.id == parent_run["environment_id"])
            .with_for_update(key_share=True, read=False)
        )
        parent_env = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if parent_env is None:
            return False

        parent_state = parent_run["state"]
        if parent_state == "finished":
            if not (
                parent_run["outcome"] == "cancelled"
                and parent_run["started_at"] is None
                and parent_run["cancellation_requested"] is True
                and discovered_state == StepState.PENDING.value
                and patch.target_state == StepState.CANCELLED.value
            ):
                return False
        elif parent_state in ("running", "reconciling"):
            if parent_env["quarantined"]:
                return False
            if parent_env["active_run_id"] != discovered_run_id:
                return False
            if (
                parent_env["fencing_generation"] != parent_run["fencing_generation"]
                or parent_run["fencing_generation"] != expected_fencing_generation
            ):
                return False
        else:
            return False

        values_to_set: dict[str, Any] = {"state": patch.target_state}
        if patch.result is not UNCHANGED:
            values_to_set["result"] = patch.result
        if patch.consequences is not UNCHANGED:
            values_to_set["consequences"] = patch.consequences
        if patch.started_at is not UNCHANGED:
            values_to_set["started_at"] = patch.started_at
        if patch.finished_at is not UNCHANGED:
            values_to_set["finished_at"] = patch.finished_at

        update_stmt = (
            update(step_table)
            .where(
                and_(
                    step_table.c.id == step_id,
                    step_table.c.run_id == discovered_run_id,
                    step_table.c.state == discovered_state,
                )
            )
            .values(**values_to_set)
        )
        result = self._session.execute(update_stmt)
        return result.rowcount > 0
