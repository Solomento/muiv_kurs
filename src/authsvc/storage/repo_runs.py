from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import and_, bindparam, insert, select, update
from sqlalchemy.orm import Session

from authsvc.core.errors import AuthSvcError, LeaseLost, QuarantinedEnv
from authsvc.storage.models import Approval, Environment, Plan, Run
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import (
    EnvironmentRepo,
    SlotReleaseResult,
    SlotReleaseState,
)

if TYPE_CHECKING:
    from authsvc.storage.session import UnitOfWork

__all__ = ["RunRepo", "RunRow"]

_NON_TERMINAL_STATES = ("queued", "running", "reconciling")
_LIVE_STATES = ("running", "reconciling")
_CANCELLABLE_STATES = ("queued", "running", "reconciling")


@dataclass(frozen=True, slots=True)
class RunRow:
    id: UUID
    plan_id: UUID
    approval_id: UUID
    is_resume: bool
    resume_of_run_id: UUID | None
    snapshot_sha256: str
    resume_step_subset: list | dict | None
    submitted_by_user_id: UUID
    environment_id: UUID
    state: str
    outcome: str | None
    lease_expires_at: datetime | None
    heartbeat_at: datetime | None
    fencing_generation: int
    owner_host: str | None
    owner_pid: int | None
    owner_pid_start_ticks: int | None
    owner_boot_id: UUID | None
    cancellation_requested: bool
    started_at: datetime | None
    finished_at: datetime | None


class RunRepo:
    """Storage access to execution run rows, slot transitions, and fencing."""

    def __init__(self, uow: UnitOfWork) -> None:
        self._uow: UnitOfWork = uow
        self._session: Session = uow.session

    @staticmethod
    def _columns():
        table = Run.__table__
        return (
            table.c.id,
            table.c.plan_id,
            table.c.approval_id,
            table.c.is_resume,
            table.c.resume_of_run_id,
            table.c.snapshot_sha256,
            table.c.resume_step_subset,
            table.c.submitted_by_user_id,
            table.c.environment_id,
            table.c.state,
            table.c.outcome,
            table.c.lease_expires_at,
            table.c.heartbeat_at,
            table.c.fencing_generation,
            table.c.owner_host,
            table.c.owner_pid,
            table.c.owner_pid_start_ticks,
            table.c.owner_boot_id,
            table.c.cancellation_requested,
            table.c.started_at,
            table.c.finished_at,
        )

    @staticmethod
    def _to_row(mapping: Any) -> RunRow:
        return RunRow(
            id=mapping["id"],
            plan_id=mapping["plan_id"],
            approval_id=mapping["approval_id"],
            is_resume=mapping["is_resume"],
            resume_of_run_id=mapping["resume_of_run_id"],
            snapshot_sha256=mapping["snapshot_sha256"],
            resume_step_subset=mapping["resume_step_subset"],
            submitted_by_user_id=mapping["submitted_by_user_id"],
            environment_id=mapping["environment_id"],
            state=mapping["state"],
            outcome=mapping["outcome"],
            lease_expires_at=mapping["lease_expires_at"],
            heartbeat_at=mapping["heartbeat_at"],
            fencing_generation=mapping["fencing_generation"],
            owner_host=mapping["owner_host"],
            owner_pid=mapping["owner_pid"],
            owner_pid_start_ticks=mapping["owner_pid_start_ticks"],
            owner_boot_id=mapping["owner_boot_id"],
            cancellation_requested=mapping["cancellation_requested"],
            started_at=mapping["started_at"],
            finished_at=mapping["finished_at"],
        )

    def get(self, run_id: UUID) -> RunRow | None:
        table = Run.__table__
        statement = select(*self._columns()).where(table.c.id == run_id)
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def lock_run(self, run_id: UUID) -> RunRow | None:
        table = Run.__table__
        statement = (
            select(*self._columns())
            .where(table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        mapping = self._session.execute(statement).mappings().one_or_none()
        if mapping is None:
            return None
        return self._to_row(mapping)

    def submit_initial(
        self,
        *,
        run_id: UUID,
        plan_id: UUID,
        approval_id: UUID,
        snapshot_sha256: str,
        submitted_by_user_id: UUID,
        environment_id: UUID,
    ) -> RunRow:
        plan_table = Plan.__table__
        lock_plan_stmt = (
            select(plan_table.c.id, plan_table.c.state, plan_table.c.environment_id)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        plan_row = self._session.execute(lock_plan_stmt).mappings().one_or_none()
        if plan_row is None:
            raise AuthSvcError("Referenced plan does not exist.")
        if plan_row["state"] != "approved":
            raise AuthSvcError("Plan must be in approved state to submit a run.")
        if plan_row["environment_id"] != environment_id:
            raise AuthSvcError("Plan environment does not match run environment.")

        approval_table = Approval.__table__
        lock_approval_stmt = (
            select(
                approval_table.c.id,
                approval_table.c.plan_id,
                approval_table.c.snapshot_sha256,
                approval_table.c.readback_invalidated_at,
            )
            .where(approval_table.c.id == approval_id)
            .with_for_update(key_share=False, read=False)
        )
        approval_row = self._session.execute(lock_approval_stmt).mappings().one_or_none()
        if approval_row is None:
            raise AuthSvcError("Referenced approval does not exist.")
        if approval_row["plan_id"] != plan_id:
            raise AuthSvcError("Approval belongs to a different plan.")
        if approval_row["readback_invalidated_at"] is not None:
            raise AuthSvcError("Approval is spent or invalidated.")
        if approval_row["snapshot_sha256"] != snapshot_sha256:
            raise AuthSvcError("Snapshot SHA-256 does not match approved snapshot.")

        run_table = Run.__table__
        cols = [
            run_table.c.id,
            run_table.c.plan_id,
            run_table.c.approval_id,
            run_table.c.is_resume,
            run_table.c.resume_of_run_id,
            run_table.c.snapshot_sha256,
            run_table.c.resume_step_subset,
            run_table.c.submitted_by_user_id,
            run_table.c.environment_id,
        ]
        select_stmt = select(
            bindparam("p_id", run_id, type_=run_table.c.id.type),
            bindparam("p_plan_id", plan_id, type_=run_table.c.plan_id.type),
            bindparam("p_approval_id", approval_id, type_=run_table.c.approval_id.type),
            bindparam("p_is_resume", False, type_=run_table.c.is_resume.type),
            bindparam("p_resume_of_run_id", None, type_=run_table.c.resume_of_run_id.type),
            bindparam("p_snapshot_sha256", snapshot_sha256, type_=run_table.c.snapshot_sha256.type),
            bindparam("p_resume_step_subset", None, type_=run_table.c.resume_step_subset.type),
            bindparam(
                "p_submitted_by_user_id",
                submitted_by_user_id,
                type_=run_table.c.submitted_by_user_id.type,
            ),
            bindparam("p_environment_id", environment_id, type_=run_table.c.environment_id.type),
        )
        insert_stmt = (
            insert(run_table)
            .from_select(cols, select_stmt, include_defaults=False)
            .returning(*self._columns())
        )
        mapping = self._session.execute(insert_stmt).mappings().one()

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.state,
                env_table.c.quarantined,
                env_table.c.removed_at,
            )
            .where(env_table.c.id == environment_id)
            .with_for_update(key_share=True, read=False)
        )
        env_row = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if env_row is None:
            raise AuthSvcError("Referenced environment does not exist.")
        if env_row["quarantined"]:
            raise QuarantinedEnv("Environment is quarantined.")
        if env_row["state"] != "ready" or env_row["removed_at"] is not None:
            raise AuthSvcError("Environment is not ready or has been removed.")

        return self._to_row(mapping)

    def submit_resume(
        self,
        *,
        run_id: UUID,
        plan_id: UUID,
        approval_id: UUID,
        resume_of_run_id: UUID,
        resume_step_subset: list,
        snapshot_sha256: str,
        submitted_by_user_id: UUID,
        environment_id: UUID,
    ) -> RunRow:
        plan_table = Plan.__table__
        lock_plan_stmt = (
            select(
                plan_table.c.id,
                plan_table.c.state,
                plan_table.c.environment_id,
                plan_table.c.resume_only,
            )
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        plan_row = self._session.execute(lock_plan_stmt).mappings().one_or_none()
        if plan_row is None:
            raise AuthSvcError("Referenced plan does not exist.")
        if plan_row["state"] != "approved":
            raise AuthSvcError("Plan must be in approved state to submit a resume run.")
        if not plan_row["resume_only"]:
            raise AuthSvcError("Plan must be marked resume_only=True to submit a resume run.")
        if plan_row["environment_id"] != environment_id:
            raise AuthSvcError("Plan environment does not match resume run environment.")

        approval_table = Approval.__table__
        lock_approval_stmt = (
            select(
                approval_table.c.id,
                approval_table.c.plan_id,
                approval_table.c.snapshot,
                approval_table.c.snapshot_sha256,
                approval_table.c.readback_invalidated_at,
            )
            .where(approval_table.c.id == approval_id)
            .with_for_update(key_share=False, read=False)
        )
        approval_row = self._session.execute(lock_approval_stmt).mappings().one_or_none()
        if approval_row is None:
            raise AuthSvcError("Referenced approval does not exist.")
        if approval_row["plan_id"] != plan_id:
            raise AuthSvcError("Approval belongs to a different plan.")
        if approval_row["readback_invalidated_at"] is not None:
            raise AuthSvcError("Approval is spent or invalidated.")
        if approval_row["snapshot_sha256"] != snapshot_sha256:
            raise AuthSvcError("Snapshot SHA-256 does not match approved snapshot.")

        if not isinstance(resume_step_subset, list) or len(resume_step_subset) == 0:
            raise AuthSvcError("resume_step_subset must be a non-empty list.")
        prev_seq: int | None = None
        for item in resume_step_subset:
            if isinstance(item, bool) or not isinstance(item, int):
                raise AuthSvcError("resume_step_subset elements must be integers.")
            if prev_seq is not None and item <= prev_seq:
                raise AuthSvcError(
                    "resume_step_subset must be strictly increasing without duplicates."
                )
            prev_seq = item

        snapshot = approval_row["snapshot"]
        if (
            not isinstance(snapshot, dict)
            or "steps" not in snapshot
            or not isinstance(snapshot["steps"], list)
        ):
            raise AuthSvcError("Approved snapshot is missing valid steps array.")

        approved_seqs: set[int] = set()
        for step in snapshot["steps"]:
            if isinstance(step, dict) and "seq" in step:
                seq_val = step["seq"]
                if isinstance(seq_val, int) and not isinstance(seq_val, bool):
                    approved_seqs.add(seq_val)

        for seq in resume_step_subset:
            if seq not in approved_seqs:
                raise AuthSvcError(f"Step seq {seq} not present in approved snapshot.")

        run_table = Run.__table__
        lock_parent_stmt = (
            select(
                run_table.c.id,
                run_table.c.is_resume,
                run_table.c.approval_id,
                run_table.c.environment_id,
                run_table.c.snapshot_sha256,
            )
            .where(run_table.c.id == resume_of_run_id)
            .with_for_update(key_share=True, read=False)
        )
        parent_row = self._session.execute(lock_parent_stmt).mappings().one_or_none()
        if parent_row is None:
            raise AuthSvcError("Referenced resume_of_run does not exist.")
        if parent_row["is_resume"] is not False:
            raise AuthSvcError("Resume parent run must be an initial run.")
        if parent_row["approval_id"] != approval_id:
            raise AuthSvcError("Resume parent run approval does not match.")
        if parent_row["environment_id"] != environment_id:
            raise AuthSvcError("Resume parent run environment does not match.")
        if parent_row["snapshot_sha256"] != snapshot_sha256:
            raise AuthSvcError("Resume parent run snapshot SHA-256 does not match.")

        cols = [
            run_table.c.id,
            run_table.c.plan_id,
            run_table.c.approval_id,
            run_table.c.is_resume,
            run_table.c.resume_of_run_id,
            run_table.c.snapshot_sha256,
            run_table.c.resume_step_subset,
            run_table.c.submitted_by_user_id,
            run_table.c.environment_id,
        ]
        select_stmt = select(
            bindparam("p_id", run_id, type_=run_table.c.id.type),
            bindparam("p_plan_id", plan_id, type_=run_table.c.plan_id.type),
            bindparam("p_approval_id", approval_id, type_=run_table.c.approval_id.type),
            bindparam("p_is_resume", True, type_=run_table.c.is_resume.type),
            bindparam(
                "p_resume_of_run_id", resume_of_run_id, type_=run_table.c.resume_of_run_id.type
            ),
            bindparam("p_snapshot_sha256", snapshot_sha256, type_=run_table.c.snapshot_sha256.type),
            bindparam(
                "p_resume_step_subset",
                resume_step_subset,
                type_=run_table.c.resume_step_subset.type,
            ),
            bindparam(
                "p_submitted_by_user_id",
                submitted_by_user_id,
                type_=run_table.c.submitted_by_user_id.type,
            ),
            bindparam("p_environment_id", environment_id, type_=run_table.c.environment_id.type),
        )
        insert_stmt = (
            insert(run_table)
            .from_select(cols, select_stmt, include_defaults=False)
            .returning(*self._columns())
        )
        mapping = self._session.execute(insert_stmt).mappings().one()

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.state,
                env_table.c.quarantined,
                env_table.c.removed_at,
            )
            .where(env_table.c.id == environment_id)
            .with_for_update(key_share=True, read=False)
        )
        env_row = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if env_row is None:
            raise AuthSvcError("Referenced environment does not exist.")
        if env_row["quarantined"]:
            raise QuarantinedEnv("Environment is quarantined.")
        if env_row["state"] != "ready" or env_row["removed_at"] is not None:
            raise AuthSvcError("Environment is not ready or has been removed.")

        return self._to_row(mapping)

    def start(
        self,
        run_id: UUID,
        *,
        owner_host: str,
        owner_pid: int,
        owner_pid_start_ticks: int,
        owner_boot_id: UUID,
        lease_expires_at: datetime,
        started_at: datetime,
    ) -> int:
        run_table = Run.__table__
        discover_stmt = select(
            run_table.c.plan_id,
            run_table.c.approval_id,
            run_table.c.environment_id,
        ).where(run_table.c.id == run_id)
        discovered = self._session.execute(discover_stmt).mappings().one_or_none()
        if discovered is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")

        plan_id = discovered["plan_id"]
        approval_id = discovered["approval_id"]
        environment_id = discovered["environment_id"]

        plan_table = Plan.__table__
        lock_plan_stmt = (
            select(plan_table.c.id, plan_table.c.state)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        plan_row = self._session.execute(lock_plan_stmt).mappings().one_or_none()
        if plan_row is None or plan_row["state"] != "approved":
            raise AuthSvcError("Plan does not exist or is not approved.")

        approval_table = Approval.__table__
        lock_approval_stmt = (
            select(approval_table.c.id, approval_table.c.readback_invalidated_at)
            .where(approval_table.c.id == approval_id)
            .with_for_update(key_share=True, read=False)
        )
        approval_row = self._session.execute(lock_approval_stmt).mappings().one_or_none()
        if approval_row is None or approval_row["readback_invalidated_at"] is not None:
            raise AuthSvcError("Approval does not exist or has been invalidated.")

        lock_run_stmt = (
            select(*self._columns())
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        locked_run = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if locked_run is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")
        if locked_run["state"] != "queued":
            raise AuthSvcError(
                f"Run {run_id} is in state {locked_run['state']!r}, expected 'queued'."
            )

        env_table = Environment.__table__
        cas_grab_stmt = (
            update(env_table)
            .where(
                and_(
                    env_table.c.id == environment_id,
                    env_table.c.active_run_id.is_(None),
                    env_table.c.quarantined.is_(False),
                    env_table.c.state == "ready",
                    env_table.c.removed_at.is_(None),
                )
            )
            .values(
                active_run_id=run_id,
                fencing_generation=env_table.c.fencing_generation + 1,
            )
            .returning(env_table.c.fencing_generation)
        )
        new_generation = self._session.execute(cas_grab_stmt).scalar_one_or_none()
        if new_generation is None:
            env_check_stmt = select(
                env_table.c.quarantined,
                env_table.c.active_run_id,
            ).where(env_table.c.id == environment_id)
            env_status = self._session.execute(env_check_stmt).mappings().one_or_none()
            if env_status and env_status["quarantined"]:
                raise QuarantinedEnv("Environment is quarantined.")
            if env_status and env_status["active_run_id"] is not None:
                raise LeaseLost("Environment slot is occupied by another run.")
            raise AuthSvcError("Unable to acquire environment slot; environment not ready or busy.")

        update_run_stmt = (
            update(run_table)
            .where(run_table.c.id == run_id)
            .values(
                state="running",
                started_at=started_at,
                lease_expires_at=lease_expires_at,
                fencing_generation=new_generation,
                owner_host=owner_host,
                owner_pid=owner_pid,
                owner_pid_start_ticks=owner_pid_start_ticks,
                owner_boot_id=owner_boot_id,
            )
        )
        self._session.execute(update_run_stmt)
        return int(new_generation)

    def heartbeat(
        self,
        run_id: UUID,
        *,
        fencing_generation: int,
        lease_expires_at: datetime | None = None,
        heartbeat_at: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        lease_ttl: timedelta | None = None,
    ) -> bool:
        """Renew a live lease.

        With ``clock`` and ``lease_ttl`` the time is read only after the run and
        environment rows are locked: a renewal that waited past the deadline does
        not extend a lease that has already expired, and the new deadline counts
        from that time. Without them the caller supplies both timestamps.
        """
        if clock is None and (lease_expires_at is None or heartbeat_at is None):
            raise ValueError("Heartbeat needs either a clock and TTL or both timestamps.")
        if clock is not None and lease_ttl is None:
            raise ValueError("Heartbeat with a clock needs a lease TTL.")
        run_table = Run.__table__
        lock_run_stmt = (
            select(
                run_table.c.id,
                run_table.c.state,
                run_table.c.fencing_generation,
                run_table.c.environment_id,
                run_table.c.lease_expires_at,
                run_table.c.heartbeat_at,
            )
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        run_row = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if run_row is None:
            return False
        if run_row["state"] not in _LIVE_STATES:
            return False
        if run_row["fencing_generation"] != fencing_generation:
            return False

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.quarantined,
                env_table.c.fencing_generation,
                env_table.c.active_run_id,
            )
            .where(env_table.c.id == run_row["environment_id"])
            .with_for_update(key_share=True, read=False)
        )
        env_row = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if env_row is None:
            return False
        if env_row["quarantined"]:
            return False
        if env_row["active_run_id"] != run_id:
            return False
        if env_row["fencing_generation"] != fencing_generation:
            return False

        conditions = [
            run_table.c.id == run_id,
            run_table.c.state.in_(_LIVE_STATES),
            run_table.c.fencing_generation == fencing_generation,
        ]
        if clock is not None:
            now = clock()
            if run_row["lease_expires_at"] is None or run_row["lease_expires_at"] <= now:
                return False
            heartbeat_at, lease_expires_at = now, now + lease_ttl
            conditions.append(run_table.c.lease_expires_at > now)

        update_run_stmt = (
            update(run_table)
            .where(and_(*conditions))
            .values(
                lease_expires_at=lease_expires_at,
                heartbeat_at=heartbeat_at,
            )
        )
        result = self._session.execute(update_run_stmt)
        return result.rowcount > 0

    def request_cancellation(self, run_id: UUID) -> bool:
        run_table = Run.__table__
        lock_run_stmt = (
            select(run_table.c.id, run_table.c.state, run_table.c.cancellation_requested)
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        run_row = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if run_row is None:
            return False
        if run_row["state"] not in _CANCELLABLE_STATES:
            return False
        if run_row["cancellation_requested"]:
            return True

        update_stmt = (
            update(run_table)
            .where(
                and_(
                    run_table.c.id == run_id,
                    run_table.c.state.in_(_CANCELLABLE_STATES),
                )
            )
            .values(cancellation_requested=True)
        )
        result = self._session.execute(update_stmt)
        return result.rowcount > 0

    def mark_reconciling(self, run_id: UUID, *, expected_fencing_generation: int) -> bool:
        run_table = Run.__table__
        lock_run_stmt = (
            select(
                run_table.c.id,
                run_table.c.state,
                run_table.c.fencing_generation,
                run_table.c.environment_id,
            )
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        run_row = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if run_row is None:
            return False
        if run_row["state"] != "running":
            return False
        if run_row["fencing_generation"] != expected_fencing_generation:
            return False

        env_table = Environment.__table__
        lock_env_stmt = (
            select(
                env_table.c.id,
                env_table.c.quarantined,
                env_table.c.fencing_generation,
                env_table.c.active_run_id,
            )
            .where(env_table.c.id == run_row["environment_id"])
            .with_for_update(key_share=True, read=False)
        )
        env_row = self._session.execute(lock_env_stmt).mappings().one_or_none()
        if env_row is None:
            return False
        if env_row["quarantined"]:
            return False
        if env_row["active_run_id"] != run_id:
            return False
        if env_row["fencing_generation"] != expected_fencing_generation:
            return False

        update_stmt = (
            update(run_table)
            .where(
                and_(
                    run_table.c.id == run_id,
                    run_table.c.state == "running",
                    run_table.c.fencing_generation == expected_fencing_generation,
                )
            )
            .values(state="reconciling")
        )
        result = self._session.execute(update_stmt)
        return result.rowcount > 0

    def list_queued(self, limit: int = 100) -> tuple[RunRow, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise AuthSvcError("Limit must be a positive integer.")

        table = Run.__table__
        statement = (
            select(*self._columns())
            .where(table.c.state == "queued")
            .order_by(
                table.c.plan_id.asc(),
                table.c.approval_id.asc(),
                table.c.id.asc(),
            )
            .limit(limit)
        )
        mappings = self._session.execute(statement).mappings().all()
        return tuple(self._to_row(m) for m in mappings)

    def finish(
        self,
        run_id: UUID,
        *,
        expected_fencing_generation: int,
        outcome: str,
        at: datetime,
        actor_user_id: UUID | None = None,
        actor_role: str = "runner",
        detail: dict | None = None,
    ) -> SlotReleaseResult:
        run_table = Run.__table__
        discover_stmt = select(run_table.c.plan_id).where(run_table.c.id == run_id)
        plan_id = self._session.execute(discover_stmt).scalar_one_or_none()
        if plan_id is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")

        plan_table = Plan.__table__
        lock_plan_stmt = (
            select(plan_table.c.id, plan_table.c.state, plan_table.c.resume_only)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        plan_row = self._session.execute(lock_plan_stmt).mappings().one_or_none()
        if plan_row is None:
            raise AuthSvcError(f"Plan {plan_id} does not exist.")
        if plan_row["state"] != "approved":
            raise AuthSvcError(f"Plan {plan_id} must be in approved state to finish a run.")

        lock_run_stmt = (
            select(*self._columns())
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        run_row = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if run_row is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")
        if run_row["state"] not in _NON_TERMINAL_STATES:
            raise AuthSvcError(f"Run {run_id} is already in terminal state {run_row['state']!r}.")

        env_id = run_row["environment_id"]
        env_repo = EnvironmentRepo(self._uow)
        locked_env = env_repo.lock_environment(env_id)
        if locked_env is None:
            raise AuthSvcError(f"Environment {env_id} does not exist.")

        if run_row["state"] in _LIVE_STATES:
            if locked_env.quarantined:
                raise QuarantinedEnv("Environment is quarantined; normal finish refused.")
            if run_row["fencing_generation"] != expected_fencing_generation:
                raise LeaseLost("Run generation does not match expected generation.")
            if locked_env.fencing_generation != expected_fencing_generation:
                raise LeaseLost("Environment generation does not match expected generation.")
            if locked_env.active_run_id != run_id:
                raise LeaseLost("Environment slot is not held by this run.")
        else:
            if locked_env.active_run_id == run_id:
                raise AuthSvcError("Queued run cannot finish while holding the environment slot.")
            if outcome != "cancelled":
                raise AuthSvcError("A queued run may only be finished with outcome='cancelled'.")

        update_run_stmt = (
            update(run_table)
            .where(
                and_(
                    run_table.c.id == run_id,
                    run_table.c.state.in_(_NON_TERMINAL_STATES),
                    (
                        (run_table.c.fencing_generation == expected_fencing_generation)
                        | (run_table.c.state == "queued")
                    ),
                )
            )
            .values(
                state="finished",
                outcome=outcome,
                finished_at=at,
            )
        )
        updated_run = self._session.execute(update_run_stmt)
        if updated_run.rowcount == 0:
            raise AuthSvcError(f"Run {run_id} finish update failed.")

        slot_result = env_repo.release_active_run(env_id, run_id)
        if slot_result.state == SlotReleaseState.HELD_BY_OTHER:
            raise LeaseLost("Environment active_run_id held by another run.")

        if outcome == "succeeded":
            update_plan_stmt = (
                update(plan_table).where(plan_table.c.id == plan_id).values(state="completed")
            )
            self._session.execute(update_plan_stmt)
        elif not plan_row["resume_only"]:
            update_plan_stmt = (
                update(plan_table)
                .where(and_(plan_table.c.id == plan_id, plan_table.c.resume_only.is_(False)))
                .values(resume_only=True)
            )
            self._session.execute(update_plan_stmt)

        audit_repo = AuditRepo(self._uow)
        audit_repo.append(
            occurred_at=at,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            action_code="run.finished",
            target_type="run",
            target_id=str(run_id),
            project_id=locked_env.project_id,
            environment_id=env_id,
            outcome=outcome,
            detail=detail if detail is not None else {},
        )

        return slot_result

    def finish_fenced_interrupted(
        self,
        run_id: UUID,
        *,
        expected_fencing_generation: int,
        at: datetime,
        actor_user_id: UUID | None = None,
        actor_role: str = "system",
        detail: dict | None = None,
    ) -> SlotReleaseResult:
        run_table = Run.__table__
        discover_stmt = select(run_table.c.plan_id).where(run_table.c.id == run_id)
        plan_id = self._session.execute(discover_stmt).scalar_one_or_none()
        if plan_id is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")

        plan_table = Plan.__table__
        lock_plan_stmt = (
            select(plan_table.c.id, plan_table.c.state, plan_table.c.resume_only)
            .where(plan_table.c.id == plan_id)
            .with_for_update(key_share=True, read=False)
        )
        plan_row = self._session.execute(lock_plan_stmt).mappings().one_or_none()
        if plan_row is None:
            raise AuthSvcError(f"Plan {plan_id} does not exist.")
        if plan_row["state"] != "approved":
            raise AuthSvcError(f"Plan {plan_id} must be in approved state for fenced finish.")

        lock_run_stmt = (
            select(*self._columns())
            .where(run_table.c.id == run_id)
            .with_for_update(key_share=False, read=False)
        )
        run_row = self._session.execute(lock_run_stmt).mappings().one_or_none()
        if run_row is None:
            raise AuthSvcError(f"Run {run_id} does not exist.")
        if run_row["state"] not in _LIVE_STATES:
            raise AuthSvcError(
                f"Run {run_id} is in state {run_row['state']!r}, expected live state."
            )
        if run_row["fencing_generation"] != expected_fencing_generation:
            raise LeaseLost("Run generation does not match expected generation.")

        env_id = run_row["environment_id"]
        env_repo = EnvironmentRepo(self._uow)
        locked_env = env_repo.lock_environment(env_id)
        if locked_env is None:
            raise AuthSvcError(f"Environment {env_id} does not exist.")
        if not locked_env.quarantined:
            raise AuthSvcError("Environment must be quarantined for fenced terminal finish.")
        if locked_env.active_run_id != run_id:
            raise LeaseLost("Environment slot is not held by this run.")
        if run_row["fencing_generation"] >= locked_env.fencing_generation:
            raise AuthSvcError(
                "Run fencing generation must be strictly less than "
                "quarantined environment generation."
            )

        update_run_stmt = (
            update(run_table)
            .where(
                and_(
                    run_table.c.id == run_id,
                    run_table.c.state.in_(_LIVE_STATES),
                    run_table.c.fencing_generation == expected_fencing_generation,
                )
            )
            .values(
                state="finished",
                outcome="interrupted",
                finished_at=at,
            )
        )
        updated_run = self._session.execute(update_run_stmt)
        if updated_run.rowcount == 0:
            raise AuthSvcError(f"Run {run_id} fenced finish update failed.")

        slot_result = env_repo.release_active_run(env_id, run_id)
        if slot_result.state == SlotReleaseState.HELD_BY_OTHER:
            raise LeaseLost("Environment active_run_id held by another run.")

        if not plan_row["resume_only"]:
            update_plan_stmt = (
                update(plan_table)
                .where(and_(plan_table.c.id == plan_id, plan_table.c.resume_only.is_(False)))
                .values(resume_only=True)
            )
            self._session.execute(update_plan_stmt)

        audit_repo = AuditRepo(self._uow)
        audit_repo.append(
            occurred_at=at,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            action_code="run.fenced_interrupted",
            target_type="run",
            target_id=str(run_id),
            project_id=locked_env.project_id,
            environment_id=env_id,
            outcome="interrupted",
            detail=detail if detail is not None else {},
        )

        return slot_result
