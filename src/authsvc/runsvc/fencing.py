"""Pre-effect authority is checked independently of adapter ownership."""

from authsvc.core.errors import LeaseLost, QuarantinedEnv


def require_fence(run, environment, generation, now):
    if environment.quarantined:
        raise QuarantinedEnv("Environment is quarantined.")
    if (
        run.state not in ("running", "reconciling")
        or environment.state != "ready"
        or run.fencing_generation != generation
        or environment.fencing_generation != generation
        or environment.active_run_id != run.id
        or run.lease_expires_at is None
        or run.lease_expires_at <= now
    ):
        raise LeaseLost("Execution lease, generation or environment slot is no longer valid.")
