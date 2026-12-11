"""Resume only a complete, determinate ordered tail after actual readback."""

from sqlalchemy import select

from authsvc.core.errors import ConfigError
from authsvc.runsvc.lease import owner_status
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import Environment, Run
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_runs import RunRepo


def validate_resume_tail(steps, states, subset):
    seqs = [s["seq"] for s in steps]
    if seqs != sorted(set(seqs)) or any(
        states.get(s) not in ("applied", "not_applied") for s in seqs
    ):
        raise ConfigError("Resume readback is indeterminate; the plan must be superseded.")
    tail = [s for s in seqs if states[s] == "not_applied"]
    if not tail or seqs[-len(tail) :] != tail or subset != tail:
        raise ConfigError("Resume subset must equal the complete ordered not-applied tail.")
    return tail


def recover_interrupted(executor):
    """Single-worker recovery commits quarantine before a separate fenced finish.

    No HTTP request calls this worker-only method. A still-live previous PID,
    an unreadable owner record or another host never authorizes takeover.
    """
    now = executor.clock.now()

    def candidates(uow):
        statement = (
            select(Run.id)
            .join(Environment, Environment.active_run_id == Run.id)
            .where(
                Run.state.in_(("running", "reconciling")),
                (Environment.quarantined.is_(True)) | (Run.lease_expires_at <= now),
            )
            .limit(100)
        )
        ids = uow.session.execute(statement).scalars().all()
        return tuple(RunRepo(uow).get(run_id) for run_id in ids)

    recovered = []
    for run in executor._tx(candidates):
        env = executor._tx(lambda uow, run=run: EnvironmentRepo(uow).get(run.environment_id))
        # The candidate was chosen in an earlier transaction; if its lease has been
        # renewed since, the run is alive and is left alone.
        if not env.quarantined and not executor._quarantine(
            run.id, "EXPIRED_LEASE_DOES_NOT_AUTHORIZE_TAKEOVER", expired_only=True
        ):
            continue
        if owner_status(run, executor.identity) != "dead":
            continue
        actual = executor.deployment.probe_state(env)
        finished_at = executor.clock.now()

        def finish(uow, run=run, actual=actual, finished_at=finished_at):
            lock_environment_workflow(uow, run.environment_id)
            current = EnvironmentRepo(uow).get(run.environment_id)
            if not current.quarantined or current.active_run_id != run.id:
                return False
            RunRepo(uow).finish_fenced_interrupted(
                run.id,
                expected_fencing_generation=run.fencing_generation,
                at=finished_at,
                actor_role="runner",
                detail={
                    "owner_status": "dead",
                    "readback_consistent": bool(actual.get("consistent")),
                    "quarantine_retained": True,
                },
            )
            return True

        if executor._tx(finish):
            recovered.append(run.id)
    return tuple(recovered)
