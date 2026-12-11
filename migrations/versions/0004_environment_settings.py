"""Let the runtime role save the settings of an idle environment.

Revision 0002 froze ``ports`` and ``container_env`` together with the pinned
component identity, although the API saves and imports exactly these two
settings.  This revision grants the runtime role UPDATE on the two columns
and replaces the environment guard: the settings may change only before the
stand of the environment is created, that is while no run occupies the
environment, it is neither quarantined nor removed and no stand resources are
recorded for it in ``ownership_manifest``.  A created stand keeps the ports and
container variables it was created with, because a plan for an existing stand
neither recreates its containers nor compares their published ports.  Every
pinned identity column stays immutable.  A changed setting reaches the stand
through the next plan, which creates it; the API invalidates the existing
approvals.

The statements are frozen text, like those of revision 0002: a later change of
the library cannot rewrite what this revision installed.
"""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

SETTINGS_GRANT_STATEMENT = (
    'GRANT UPDATE ("ports", "container_env") ON "environment" TO "authsvc_runtime"'
)
SETTINGS_REVOKE_STATEMENT = (
    'REVOKE UPDATE ("ports", "container_env") ON "environment" FROM "authsvc_runtime"'
)

#: The environment guard of this revision.
GUARD_SETTINGS_STATEMENT = r"""
CREATE OR REPLACE FUNCTION authsvc_guard_environment() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF NEW.installation_id IS DISTINCT FROM OLD.installation_id
       OR NEW.iam_version IS DISTINCT FROM OLD.iam_version
       OR NEW.pg_major IS DISTINCT FROM OLD.pg_major
       OR NEW.iam_digest IS DISTINCT FROM OLD.iam_digest
       OR NEW.pg_digest IS DISTINCT FROM OLD.pg_digest
       OR NEW.stand_dir IS DISTINCT FROM OLD.stand_dir
       OR NEW.compose_project_name IS DISTINCT FROM OLD.compose_project_name
       OR NEW.daemon_id IS DISTINCT FROM OLD.daemon_id
       OR NEW.daemon_root_dir IS DISTINCT FROM OLD.daemon_root_dir
       OR NEW.docker_context IS DISTINCT FROM OLD.docker_context
       OR NEW.daemon_rootless IS DISTINCT FROM OLD.daemon_rootless
       OR NEW.amd64_manifest_digests IS DISTINCT FROM OLD.amd64_manifest_digests
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.project_id IS DISTINCT FROM OLD.project_id THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G13-ENVIRONMENT-PINNED-IMMUTABLE] environment identity '
                || 'and digest fields are immutable after create',
            ERRCODE = '23514';
    END IF;
    IF (NEW.ports IS DISTINCT FROM OLD.ports
        OR NEW.container_env IS DISTINCT FROM OLD.container_env)
       AND (OLD.active_run_id IS NOT NULL OR NEW.active_run_id IS NOT NULL
            OR OLD.removed_at IS NOT NULL OR NEW.removed_at IS NOT NULL
            OR OLD.quarantined IS TRUE OR NEW.quarantined IS TRUE
            OR EXISTS (SELECT 1 FROM ownership_manifest WHERE env_id = OLD.id)) THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G13-ENVIRONMENT-SETTINGS-IDLE] ports and container_env '
                || 'may change only before the stand is created, while no run '
                || 'occupies the environment and it is neither quarantined nor removed',
            ERRCODE = '23514';
    END IF;
    IF NEW.fencing_generation < OLD.fencing_generation THEN
        RAISE EXCEPTION '[G14-GENERATION-MONOTONIC] environment fencing_generation cannot decrease'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.fencing_generation <> OLD.fencing_generation THEN
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-GENERATION-STEP-ONE] environment '
                    || 'fencing_generation may only grow by exactly one on '
                    || 'a canonical lifecycle event',
                ERRCODE = '23514';
        END IF;
        IF NOT (
            (OLD.active_run_id IS NULL AND NEW.active_run_id IS NOT NULL)
            OR (OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE)
            OR (OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE)
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-GENERATION-ILLEGAL-EVENT] environment '
                    || 'fencing_generation may only change on slot '
                    || 'installation, quarantine or quarantine clearance',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.active_run_id IS NOT NULL AND NEW.active_run_id IS DISTINCT FROM OLD.active_run_id THEN
        IF OLD.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-ALREADY-OCCUPIED] cannot seize '
                    || 'an already occupied environment slot',
                ERRCODE = '23514';
        END IF;
        IF OLD.quarantined IS TRUE
           OR OLD.state <> 'ready'
           OR OLD.removed_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-INSTALL-PRECONDITIONS] the environment slot '
                    || 'may only be installed on a ready, '
                    || 'unquarantined and unremoved environment',
                ERRCODE = '23514';
        END IF;
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-INSTALL-INCREMENT-REQUIRED] installing the environment slot '
                    || 'requires incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.active_run_id IS NOT NULL AND NEW.active_run_id IS NULL THEN
        IF NEW.fencing_generation <> OLD.fencing_generation THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-CLEAR-NO-BUMP] clearing the environment slot '
                    || 'must leave fencing_generation unchanged',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE THEN
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-QUARANTINE-INCREMENT-REQUIRED] entering quarantine '
                    || 'requires incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE THEN
        IF NEW.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-ACTIVE-RUN] clearing quarantine requires '
                    || 'an empty environment slot',
                ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM run r
            WHERE r.environment_id = OLD.id
              AND r.state IN ('running', 'reconciling')
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-LIVE-RUN] clearing quarantine requires '
                    || 'no run of the environment to be running or reconciling',
                ERRCODE = '23514';
        END IF;
        IF NEW.state <> 'unknown' THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-TARGET-STATE] clearing quarantine requires '
                    || 'NEW.state = unknown',
                ERRCODE = '23514';
        END IF;
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-INCREMENT-REQUIRED] clearing quarantine requires '
                    || 'incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state IS DISTINCT FROM NEW.state THEN
        IF OLD.state = 'unknown' AND NEW.state = 'ready' THEN
            IF NEW.quarantined IS TRUE THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G16-UNKNOWN-TO-READY-QUARANTINED] cannot transition '
                        || 'from unknown to ready while quarantined',
                    ERRCODE = '23514';
            END IF;
        END IF;
    END IF;
    IF NEW.removed_at IS DISTINCT FROM OLD.removed_at THEN
        IF OLD.removed_at IS NOT NULL THEN
            RAISE EXCEPTION '[G26-REMOVED-AT-WRITE-ONCE] removed_at is write-once'
                USING ERRCODE = '23514';
        END IF;
        IF OLD.state = 'unknown' OR NEW.state = 'unknown'
           OR OLD.quarantined OR NEW.quarantined
           OR OLD.active_run_id IS NOT NULL OR NEW.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G26-REMOVAL-PRECONDITIONS] an environment can only '
                    || 'be removed while it is ready, '
                    || 'unquarantined and unoccupied',
                ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""

#: The environment guard of revision 0002, restored by the downgrade.
GUARD_RESTORE_STATEMENT = r"""
CREATE OR REPLACE FUNCTION authsvc_guard_environment() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF NEW.installation_id IS DISTINCT FROM OLD.installation_id
       OR NEW.iam_version IS DISTINCT FROM OLD.iam_version
       OR NEW.pg_major IS DISTINCT FROM OLD.pg_major
       OR NEW.iam_digest IS DISTINCT FROM OLD.iam_digest
       OR NEW.pg_digest IS DISTINCT FROM OLD.pg_digest
       OR NEW.stand_dir IS DISTINCT FROM OLD.stand_dir
       OR NEW.compose_project_name IS DISTINCT FROM OLD.compose_project_name
       OR NEW.daemon_id IS DISTINCT FROM OLD.daemon_id
       OR NEW.daemon_root_dir IS DISTINCT FROM OLD.daemon_root_dir
       OR NEW.docker_context IS DISTINCT FROM OLD.docker_context
       OR NEW.daemon_rootless IS DISTINCT FROM OLD.daemon_rootless
       OR NEW.amd64_manifest_digests IS DISTINCT FROM OLD.amd64_manifest_digests
       OR NEW.ports IS DISTINCT FROM OLD.ports
       OR NEW.container_env IS DISTINCT FROM OLD.container_env
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.project_id IS DISTINCT FROM OLD.project_id THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G13-ENVIRONMENT-PINNED-IMMUTABLE] environment identity '
                || 'and digest fields are immutable after create',
            ERRCODE = '23514';
    END IF;
    IF NEW.fencing_generation < OLD.fencing_generation THEN
        RAISE EXCEPTION '[G14-GENERATION-MONOTONIC] environment fencing_generation cannot decrease'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.fencing_generation <> OLD.fencing_generation THEN
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-GENERATION-STEP-ONE] environment '
                    || 'fencing_generation may only grow by exactly one on '
                    || 'a canonical lifecycle event',
                ERRCODE = '23514';
        END IF;
        IF NOT (
            (OLD.active_run_id IS NULL AND NEW.active_run_id IS NOT NULL)
            OR (OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE)
            OR (OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE)
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-GENERATION-ILLEGAL-EVENT] environment '
                    || 'fencing_generation may only change on slot '
                    || 'installation, quarantine or quarantine clearance',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.active_run_id IS NOT NULL AND NEW.active_run_id IS DISTINCT FROM OLD.active_run_id THEN
        IF OLD.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-ALREADY-OCCUPIED] cannot seize '
                    || 'an already occupied environment slot',
                ERRCODE = '23514';
        END IF;
        IF OLD.quarantined IS TRUE
           OR OLD.state <> 'ready'
           OR OLD.removed_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-INSTALL-PRECONDITIONS] the environment slot '
                    || 'may only be installed on a ready, '
                    || 'unquarantined and unremoved environment',
                ERRCODE = '23514';
        END IF;
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-INSTALL-INCREMENT-REQUIRED] installing the environment slot '
                    || 'requires incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.active_run_id IS NOT NULL AND NEW.active_run_id IS NULL THEN
        IF NEW.fencing_generation <> OLD.fencing_generation THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G14-SLOT-CLEAR-NO-BUMP] clearing the environment slot '
                    || 'must leave fencing_generation unchanged',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE THEN
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-QUARANTINE-INCREMENT-REQUIRED] entering quarantine '
                    || 'requires incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE THEN
        IF NEW.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-ACTIVE-RUN] clearing quarantine requires '
                    || 'an empty environment slot',
                ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM run r
            WHERE r.environment_id = OLD.id
              AND r.state IN ('running', 'reconciling')
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-LIVE-RUN] clearing quarantine requires '
                    || 'no run of the environment to be running or reconciling',
                ERRCODE = '23514';
        END IF;
        IF NEW.state <> 'unknown' THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-TARGET-STATE] clearing quarantine requires '
                    || 'NEW.state = unknown',
                ERRCODE = '23514';
        END IF;
        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G15-CLEARANCE-INCREMENT-REQUIRED] clearing quarantine requires '
                    || 'incrementing fencing_generation by exactly one',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state IS DISTINCT FROM NEW.state THEN
        IF OLD.state = 'unknown' AND NEW.state = 'ready' THEN
            IF NEW.quarantined IS TRUE THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G16-UNKNOWN-TO-READY-QUARANTINED] cannot transition '
                        || 'from unknown to ready while quarantined',
                    ERRCODE = '23514';
            END IF;
        END IF;
    END IF;
    IF NEW.removed_at IS DISTINCT FROM OLD.removed_at THEN
        IF OLD.removed_at IS NOT NULL THEN
            RAISE EXCEPTION '[G26-REMOVED-AT-WRITE-ONCE] removed_at is write-once'
                USING ERRCODE = '23514';
        END IF;
        IF OLD.state = 'unknown' OR NEW.state = 'unknown'
           OR OLD.quarantined OR NEW.quarantined
           OR OLD.active_run_id IS NOT NULL OR NEW.active_run_id IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G26-REMOVAL-PRECONDITIONS] an environment can only '
                    || 'be removed while it is ready, '
                    || 'unquarantined and unoccupied',
                ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""


def upgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql(GUARD_SETTINGS_STATEMENT)
    bind.exec_driver_sql(SETTINGS_GRANT_STATEMENT)


def downgrade() -> None:
    """Revoke the two column grants and restore the guard of revision 0002."""

    bind = op.get_bind()
    bind.exec_driver_sql(SETTINGS_REVOKE_STATEMENT)
    bind.exec_driver_sql(GUARD_RESTORE_STATEMENT)
