"""Role provisioning, privilege grants and database guards for the authsvc schema.

Three separated layers, each executed by a different credential:

``admin``
    The isolated cluster administrator (a superuser of the private test cluster)
    provisions the two application roles and the application database.  The
    administrator credential never reaches the application and is not shared with
    any application role.

``owner``
    ``authsvc_owner`` owns every schema object, runs the Alembic migrations and
    applies the grants below.  It is ``NOSUPERUSER NOCREATEROLE``, so it cannot
    create or alter any role, and it is never used by the running application.

``runtime``
    ``authsvc_runtime`` is ``LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT
    NOREPLICATION NOBYPASSRLS`` and holds no membership in ``authsvc_owner``.
    It performs the application's normal DML on the mutable tables, append-only
    writes on the audit tables, and nothing else.  It has no DDL right, no
    temporary-table right and no schema CREATE right, so it can never create,
    alter or drop a schema object.

No credential is embedded in this module: passwords are supplied by the caller,
are converted to a SCRAM verifier on the client before they are sent, and are
never written to a file, a command line or a log line.  A SCRAM verifier is
itself a credential, so the provisioning connection disables every built-in
logging path that can carry a statement text for its own session - the plain
statement log, the error statement log, the duration based statement log, the
sampled transaction log and the built-in debug output - and reads every one
of them back before the first credential statement is sent.  A guard that cannot be established
refuses the provisioning instead of risking the leak.

The sampled transaction log decides at the *start* of a transaction whether
that transaction is logged, so the guards only cover a transaction that
starts after they were established.  The provisioning therefore requires a
connection that is in autocommit mode or that carries no open transaction: it
establishes the guards in a transaction of its own, commits that transaction
of its own, and refuses a connection with an open transaction instead of
committing it.  The server wide configuration is never changed, and an
administrator who configures an external auditing extension or a statement
logger outside PostgreSQL stays outside the reach of a session setting; that
bound is stated, not denied.
"""

from __future__ import annotations

import contextlib
from typing import Any, Final

import psycopg
from psycopg import sql
from psycopg.pq import TransactionStatus

__all__ = [
    "APPEND_ONLY_TABLES",
    "GRANT_PLAN",
    "OWNER_ROLE",
    "RUNTIME_ROLE",
    "UPDATE_COLUMN_ALLOWLIST",
    "RoleProvisioningError",
    "collect_role_privileges",
    "create_application_database",
    "guard_statements",
    "owner_grant_statements",
    "provision_roles",
]


class RoleProvisioningError(RuntimeError):
    """Raised when provisioning must refuse instead of damaging the cluster.

    The message of this error is always safe to print: it carries no
    credential, no verifier and no DSN.
    """


OWNER_ROLE: Final = "authsvc_owner"
RUNTIME_ROLE: Final = "authsvc_runtime"

#: Tables the runtime role may write to with ordinary DML.
MUTABLE_TABLES: Final = (
    "app_user",
    "assignment",
    "session",
    "project",
    "environment",
    "plan",
    "approval",
    "run",
    "step",
    "secret_ref",
)

#: Tables the runtime role may only read from and append to.
APPEND_ONLY_TABLES: Final = (
    "audit_event",
    "ownership_manifest",
    "tombstone",
)

#: Seed-only table: the runtime role may read it and nothing else.
SEED_ONLY_TABLES: Final = ("role",)

#: Tables the runtime role may insert into.
INSERT_TABLES: Final = (
    "app_user",
    "assignment",
    "session",
    "project",
    "environment",
    "plan",
    "approval",
    "run",
    "step",
    "secret_ref",
    "audit_event",
    "ownership_manifest",
    "tombstone",
)

#: The single table whose rows the runtime role may delete.  Revocation of an
#: assignment is the accepted lifecycle; every other removal is a lifecycle
#: transition expressed as a state update instead of a delete.
DELETE_TABLES: Final = ("assignment",)

#: The one application sequence of revision 0001; the runtime role receives
#: USAGE on exactly this sequence and nothing broader.
APP_SEQUENCES: Final = ("audit_event_id_seq",)

#: Column allowlist for runtime UPDATE of revision 0002.  A column that is not
#: listed here cannot be changed by the runtime role at all, so write-once
#: identity columns stay write-once without needing a trigger for the runtime
#: path.  Revision 0004 adds ``ports`` and ``container_env`` of ``environment``:
#: the settings of an environment that no run occupies.
UPDATE_COLUMN_ALLOWLIST: Final[dict[str, tuple[str, ...]]] = {
    "app_user": ("password_scrypt", "is_disabled", "updated_at"),
    "assignment": (),  # empty means "the whole table"
    "session": ("last_seen_at", "revoked_at"),
    "project": ("name", "description", "archived_at"),
    "environment": (
        "state",
        "quarantined",
        "fencing_generation",
        "active_run_id",
        "removed_at",
    ),
    "plan": ("state", "resume_only"),
    "approval": ("readback_invalidated_at",),
    "run": (
        "state",
        "outcome",
        "lease_expires_at",
        "heartbeat_at",
        "owner_host",
        "owner_pid",
        "owner_pid_start_ticks",
        "owner_boot_id",
        "cancellation_requested",
        "started_at",
        "finished_at",
        "fencing_generation",
    ),
    "step": ("state", "result", "consequences", "started_at", "finished_at"),
    "secret_ref": ("active_version", "state"),
}

#: Column allowlist for runtime INSERT.  A column that is not listed here cannot
#: be inserted by the runtime role at all.  Lifecycle fields must arrive from
#: database defaults on INSERT.
INSERT_COLUMN_ALLOWLIST: Final[dict[str, tuple[str, ...]]] = {
    "run": (
        "id",
        "plan_id",
        "approval_id",
        "is_resume",
        "resume_of_run_id",
        "snapshot_sha256",
        "resume_step_subset",
        "submitted_by_user_id",
        "environment_id",
    ),
}

#: Table-level privilege map for the runtime role, used to build the GRANT and
#: REVOKE statements and to probe the resulting privileges.
GRANT_PLAN: Final[dict[str, dict[str, bool]]] = {
    table: {
        "select": True,
        "insert": table in INSERT_TABLES,
        "update": table in MUTABLE_TABLES,
        "delete": table in DELETE_TABLES,
        "truncate": False,
        "references": False,
        "trigger": False,
    }
    for table in (*MUTABLE_TABLES, *APPEND_ONLY_TABLES, *SEED_ONLY_TABLES)
}

#: The exact attribute set of both application roles.  Provisioning always
#: applies the full set, so a pre-existing role ends normalised and can never
#: keep SUPERUSER, CREATEROLE, CREATEDB, REPLICATION or BYPASSRLS.
_ROLE_ATTRIBUTES: Final = (
    "LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOINHERIT NOREPLICATION NOBYPASSRLS"
)

_APPEND_ONLY_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_refuse_append_only() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING
        MESSAGE = 'relation ' || TG_TABLE_NAME || ' is append-only: ' || TG_OP
            || ' is refused',
        ERRCODE = '42501';
END;
$function$
"""

_PLAN_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_plan() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    blocking_runs integer;
    unspent_approvals integer;
    transition_ok boolean;
BEGIN
    IF NEW.steps IS DISTINCT FROM OLD.steps
       OR NEW.template_version IS DISTINCT FROM OLD.template_version
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.environment_id IS DISTINCT FROM OLD.environment_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G02-PLAN-WRITE-ONCE] plan steps, template_version, author_id, '
                || 'environment_id and created_at are write-once at insert',
            ERRCODE = '23514';
    END IF;
    IF OLD.state IN ('rejected', 'completed', 'superseded') THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G01-PLAN-TERMINAL] plan in state ' || OLD.state
                || ' is terminal and cannot be updated',
            ERRCODE = '23514';
    END IF;
    IF NEW.state <> OLD.state THEN
        transition_ok :=
            (OLD.state = 'draft' AND NEW.state IN ('validated', 'rejected'))
            OR (OLD.state = 'validated' AND NEW.state IN ('approved', 'rejected'))
            OR (OLD.state = 'approved'
                AND NEW.state IN ('completed', 'superseded', 'validated'));
        IF NOT transition_ok THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G01-PLAN-STATE-TRANSITION] plan state cannot move from '
                    || OLD.state || ' to ' || NEW.state,
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state = 'approved' AND NEW.state = 'approved' THEN
        IF NOT (OLD.resume_only IS NOT TRUE AND NEW.resume_only IS TRUE) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G01-PLAN-APPROVED-SAME-STATE] '
                    || 'approved to approved is only permitted to set resume_only',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state = 'approved' AND NEW.state = 'completed' THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.run
            WHERE plan_id = NEW.id AND state = 'finished' AND outcome = 'succeeded'
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G01-PLAN-COMPLETED-REQUIRES-SUCCEEDED-RUN] approved to '
                    || 'completed requires a finished run of this plan with outcome succeeded',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.resume_only IS TRUE AND NEW.resume_only IS NOT TRUE THEN
        RAISE EXCEPTION '[G02-RESUME-ONLY-MONOTONIC] resume_only may only move from false to true'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.resume_only IS TRUE AND OLD.resume_only IS NOT TRUE THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.run
            WHERE plan_id = NEW.id AND state = 'finished'
              AND outcome IN ('failed', 'interrupted', 'partially_applied', 'cancelled')
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G02-RESUME-REQUIRES-FAILED-RUN] a plan may only be '
                    || 'marked resumable after a finished run of that plan',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state = 'approved' AND NEW.state = 'validated' THEN
        IF OLD.resume_only IS TRUE OR NEW.resume_only IS TRUE THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G03-PLAN-RESUME-ONLY-FORBIDDEN] '
                    || 'a resumable plan cannot be demoted to validated',
                ERRCODE = '23514';
        END IF;
        PERFORM id FROM public.approval
            WHERE plan_id = OLD.id
            ORDER BY id
            FOR UPDATE;
        IF EXISTS (
            SELECT 1 FROM public.approval
            WHERE plan_id = OLD.id AND readback_invalidated_at IS NULL
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G03-PLAN-UNSPENT-APPROVAL] '
                    || 'demotion requires every approval of the plan to be spent',
                ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM public.run
            WHERE plan_id = OLD.id
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G03-PLAN-RUN-EXISTS] '
                    || 'a plan cannot be demoted to validated if any run exists',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state = 'validated' AND NEW.state = 'approved' THEN
        IF OLD.resume_only IS TRUE OR NEW.resume_only IS TRUE THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G04B-PLAN-RESUME-ONLY] '
                    || 'validated to approved is refused when resume_only is true',
                ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM public.run WHERE plan_id = NEW.id
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G04B-PLAN-RUN-EXISTS] '
                    || 'validated to approved is refused when any run exists for the plan',
                ERRCODE = '23514';
        END IF;
        SELECT count(*) INTO unspent_approvals FROM public.approval
            WHERE plan_id = NEW.id AND readback_invalidated_at IS NULL;
        IF unspent_approvals <> 1 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G04A-PLAN-APPROVAL-COUNT] validated to approved requires '
                    || 'exactly one unspent approval of this plan, found '
                    || unspent_approvals,
                ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.state = 'superseded' AND OLD.state <> 'superseded' THEN
        SELECT count(*) INTO blocking_runs FROM public.run
            WHERE plan_id = NEW.id AND state IN ('queued', 'running', 'reconciling');
        IF blocking_runs > 0 THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G04-PLAN-BLOCKING-RUNS] a plan cannot be '
                    || 'superseded while a run is queued, running or reconciling',
                ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""

_APPROVAL_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_approval() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF OLD.decided_at IS NOT NULL THEN
        IF NEW.snapshot IS DISTINCT FROM OLD.snapshot
           OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256
           OR NEW.state_fingerprint IS DISTINCT FROM OLD.state_fingerprint
           OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
           OR NEW.plan_id IS DISTINCT FROM OLD.plan_id
           OR NEW.approver_id IS DISTINCT FROM OLD.approver_id THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G05-APPROVAL-IMMUTABLE] approval snapshot, '
                    || 'snapshot hash and decision identity are frozen',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.readback_invalidated_at IS NOT NULL
       AND NEW.readback_invalidated_at IS DISTINCT FROM OLD.readback_invalidated_at THEN
        RAISE EXCEPTION '[G07-APPROVAL-SPEND-MONOTONIC] readback_invalidated_at is write-once'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$
"""

_APPROVAL_INSERT_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_approval_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    target_plan_state text;
    target_plan_resume boolean;
    run_count integer;
BEGIN
    IF NEW.decided_at IS NULL THEN
        RAISE EXCEPTION '[G06-APPROVAL-DECIDED-AT-NULL] approval decided_at cannot be null'
            USING ERRCODE = '23514';
    END IF;
    SELECT state, resume_only INTO target_plan_state, target_plan_resume
        FROM public.plan WHERE id = NEW.plan_id FOR NO KEY UPDATE;
    IF target_plan_state IS NULL THEN
        RAISE EXCEPTION '[G06-APPROVAL-PLAN-NOT-FOUND] referenced plan does not exist'
            USING ERRCODE = '23514';
    END IF;
    IF target_plan_state <> 'validated' THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G06-APPROVAL-PLAN-NOT-VALIDATED] an approval may only be '
                || 'inserted for a validated plan, plan is in state ' || target_plan_state,
            ERRCODE = '23514';
    END IF;
    IF target_plan_resume IS TRUE THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G06-APPROVAL-PLAN-RESUME-ONLY] '
                || 'an approval cannot be inserted for a resumable plan',
            ERRCODE = '23514';
    END IF;
    SELECT count(*) INTO run_count FROM public.run WHERE plan_id = NEW.plan_id;
    IF run_count > 0 THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G06-APPROVAL-PLAN-RUN-EXISTS] '
                || 'an approval cannot be inserted for a plan with existing runs',
            ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$
"""

_SESSION_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_session() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF NEW.token_hash IS DISTINCT FROM OLD.token_hash
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
       OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
        RAISE EXCEPTION 'session identity fields are immutable'
            USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'revoked_at is write-once and is never cleared'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$function$
"""

_ROLE_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_role() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF NEW.code IS DISTINCT FROM OLD.code THEN
        RAISE EXCEPTION 'role code is immutable for every role'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$function$
"""

_PROJECT_GUARD_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_guard_project() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF OLD.archived_at IS NOT NULL
       AND NEW.archived_at IS DISTINCT FROM OLD.archived_at THEN
        RAISE EXCEPTION 'archived_at is write-once, an archived project cannot be resurrected'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$function$
"""

_ENVIRONMENT_GUARD_FUNCTION_SQL: Final = r"""
CREATE FUNCTION authsvc_guard_environment() RETURNS trigger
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

_RUN_GUARD_FUNCTION_SQL: Final = r"""
CREATE FUNCTION authsvc_guard_run() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    environment_generation bigint;
    environment_quarantined boolean;
    environment_state text;
    environment_removed_at timestamptz;
    environment_active_run_id uuid;
    starts_the_run boolean;
BEGIN
    IF OLD.state = 'finished' THEN
        RAISE EXCEPTION '[G10-RUN-FINISHED-IMMUTABLE] a finished run is entirely immutable'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.is_resume IS DISTINCT FROM OLD.is_resume
       OR NEW.resume_of_run_id IS DISTINCT FROM OLD.resume_of_run_id
       OR NEW.resume_step_subset IS DISTINCT FROM OLD.resume_step_subset THEN
        RAISE EXCEPTION '[G09-RESUME-FIELDS-IMMUTABLE] resume fields are immutable on update'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.plan_id IS DISTINCT FROM OLD.plan_id
       OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
       OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256
       OR NEW.submitted_by_user_id IS DISTINCT FROM OLD.submitted_by_user_id
       OR NEW.environment_id IS DISTINCT FROM OLD.environment_id THEN
        RAISE EXCEPTION '[G10-IDENTITY-WRITE-ONCE] run identity fields are write-once'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT (
            (OLD.state = 'queued' AND NEW.state IN ('running', 'finished'))
            OR (OLD.state = 'running' AND NEW.state IN ('reconciling', 'finished'))
            OR (OLD.state = 'reconciling' AND NEW.state = 'finished')
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G10-STATE-TRANSITION-ILLEGAL] the run state cannot move from '
                    || OLD.state || ' to ' || NEW.state,
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.started_at IS NOT NULL
       AND NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION '[G10-STARTED-AT-WRITE-ONCE] started_at is write-once once it is set'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.started_at IS DISTINCT FROM OLD.started_at
       AND NOT (OLD.state = 'queued' AND NEW.state = 'running') THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G10-STARTED-AT-START-ONLY] started_at may only be set on '
                || 'the queued to running transition',
            ERRCODE = '23514';
    END IF;
    starts_the_run := (OLD.state = 'queued' AND NEW.state = 'running');
    IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation
       AND NOT starts_the_run THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G12-GENERATION-WRITE-ONCE] run fencing_generation may only be set on '
                || 'the queued to running transition',
            ERRCODE = '23514';
    END IF;
    IF OLD.owner_host IS NOT NULL
       AND (NEW.owner_host IS DISTINCT FROM OLD.owner_host
            OR NEW.owner_pid IS DISTINCT FROM OLD.owner_pid
            OR NEW.owner_pid_start_ticks IS DISTINCT FROM OLD.owner_pid_start_ticks
            OR NEW.owner_boot_id IS DISTINCT FROM OLD.owner_boot_id) THEN
        RAISE EXCEPTION '[G12-OWNER-IDENTITY-IMMUTABLE] run owner identity is immutable once set'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.owner_host IS NULL
       AND (NEW.owner_host IS NOT NULL
            OR NEW.owner_pid IS NOT NULL
            OR NEW.owner_pid_start_ticks IS NOT NULL
            OR NEW.owner_boot_id IS NOT NULL)
       AND NOT starts_the_run THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G12-OWNER-IDENTITY-START-ONLY] run owner identity may only be set on start',
            ERRCODE = '23514';
    END IF;
    IF starts_the_run THEN
        IF NEW.lease_expires_at IS NULL THEN
            RAISE EXCEPTION '[G12-START-LEASE-REQUIRED] starting a run requires lease_expires_at'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.owner_host IS NULL THEN
            RAISE EXCEPTION '[G12-START-OWNER-REQUIRED] starting a run requires owner identity'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.lease_expires_at IS NOT NULL
       AND NEW.state <> 'finished'
       AND (NEW.lease_expires_at IS NULL OR NEW.lease_expires_at < OLD.lease_expires_at) THEN
        RAISE EXCEPTION '[G12-LEASE-MONOTONIC] lease_expires_at cannot move backwards on a live run'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.heartbeat_at IS NOT NULL
       AND (NEW.heartbeat_at IS NULL OR NEW.heartbeat_at < OLD.heartbeat_at) THEN
        RAISE EXCEPTION '[G12-HEARTBEAT-MONOTONIC] heartbeat_at cannot move backwards'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'queued' AND NOT starts_the_run
       AND (NEW.lease_expires_at IS NOT NULL OR NEW.heartbeat_at IS NOT NULL) THEN
        RAISE EXCEPTION '[G12-QUEUED-NO-LEASE] queued run cannot carry lease or heartbeat'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.cancellation_requested IS TRUE
       AND NEW.cancellation_requested IS NOT TRUE THEN
        RAISE EXCEPTION '[G12-CANCELLATION-FLAG-MONOTONIC] cancellation_requested cannot be cleared'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'queued' AND NEW.state = 'finished' THEN
        SELECT active_run_id INTO environment_active_run_id
            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;
        IF environment_active_run_id = NEW.id THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G10-QUEUED-SLOT-HELD] a queued run that holds the environment slot '
                    || 'cannot be cancelled',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.state IN ('running', 'reconciling') THEN
        SELECT fencing_generation, quarantined, active_run_id
            INTO environment_generation, environment_quarantined, environment_active_run_id
            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;
        IF environment_quarantined THEN
            IF NOT (NEW.state = 'finished' AND NEW.outcome = 'interrupted') THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G11-FENCED-TERMINAL-ONLY] the environment is quarantined; '
                        || 'only the fenced terminal finish is permitted',
                    ERRCODE = '23514';
            END IF;
            IF environment_active_run_id IS DISTINCT FROM OLD.id THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G11-FENCED-SLOT-NOT-HELD] quarantined run does not hold '
                        || 'the environment slot',
                    ERRCODE = '23514';
            END IF;
            IF OLD.fencing_generation >= environment_generation THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G11-FENCED-GENERATION-NOT-LOWER] quarantined run generation '
                        || 'must be lower than environment generation',
                    ERRCODE = '23514';
            END IF;
            IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation
               OR NEW.started_at IS DISTINCT FROM OLD.started_at
               OR NEW.plan_id IS DISTINCT FROM OLD.plan_id
               OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
               OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256
               OR NEW.submitted_by_user_id IS DISTINCT FROM OLD.submitted_by_user_id
               OR NEW.environment_id IS DISTINCT FROM OLD.environment_id
               OR NEW.is_resume IS DISTINCT FROM OLD.is_resume
               OR NEW.resume_of_run_id IS DISTINCT FROM OLD.resume_of_run_id
               OR NEW.resume_step_subset IS DISTINCT FROM OLD.resume_step_subset
               OR NEW.owner_host IS DISTINCT FROM OLD.owner_host
               OR NEW.owner_pid IS DISTINCT FROM OLD.owner_pid
               OR NEW.owner_pid_start_ticks IS DISTINCT FROM OLD.owner_pid_start_ticks
               OR NEW.owner_boot_id IS DISTINCT FROM OLD.owner_boot_id
               OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
               OR NEW.heartbeat_at IS DISTINCT FROM OLD.heartbeat_at
               OR NEW.cancellation_requested IS DISTINCT FROM OLD.cancellation_requested THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G11-FENCED-MUTATION-PROHIBITED] nonterminal fields cannot change '
                        || 'on fenced terminal finish',
                    ERRCODE = '23514';
            END IF;
        ELSIF NEW.fencing_generation <> environment_generation
           OR environment_active_run_id IS DISTINCT FROM OLD.id THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G11-RUN-SLOT-MISMATCH] the run does not hold '
                    || 'the environment slot and its generation',
                ERRCODE = '23514';
        END IF;
    END IF;
    IF starts_the_run THEN
        SELECT fencing_generation, quarantined, state, removed_at
            INTO environment_generation, environment_quarantined, environment_state,
                   environment_removed_at
            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;
        IF environment_quarantined
           OR environment_state <> 'ready'
           OR environment_removed_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G10-ENVIRONMENT-NOT-READY] a run may only start on a ready, '
                    || 'unquarantined and unremoved environment',
                ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""

_RUN_INSERT_GUARD_FUNCTION_SQL: Final = r"""
CREATE FUNCTION authsvc_guard_run_start() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    approval_plan_id uuid;
    approval_sha text;
    approval_spent timestamptz;
    approval_snapshot jsonb;
    plan_state text;
    plan_environment_id uuid;
    plan_resume_only boolean;
    plan_environment_quarantined boolean;
    plan_environment_state text;
    plan_environment_removed_at timestamptz;
    parent_is_resume boolean;
    parent_approval_id uuid;
    parent_environment_id uuid;
    parent_snapshot_sha256 text;
    prev_seq numeric;
    curr_seq numeric;
    elem jsonb;
    step_item jsonb;
    step_seq_val numeric;
    approved_seqs numeric[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state IS DISTINCT FROM 'queued' THEN
            RAISE EXCEPTION '[G08-INITIAL-STATE-QUEUED] a run must be inserted in the queued state'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.fencing_generation IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION '[G08-INITIAL-GENERATION-ZERO] a queued run starts generation zero'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.outcome IS NOT NULL
           OR NEW.started_at IS NOT NULL
           OR NEW.finished_at IS NOT NULL
           OR NEW.owner_host IS NOT NULL
           OR NEW.owner_pid IS NOT NULL
           OR NEW.owner_pid_start_ticks IS NOT NULL
           OR NEW.owner_boot_id IS NOT NULL
           OR NEW.lease_expires_at IS NOT NULL
           OR NEW.heartbeat_at IS NOT NULL
           OR NEW.cancellation_requested IS NOT FALSE THEN
            RAISE EXCEPTION '[G08-INITIAL-COLUMNS-DEFAULT] nondefault lifecycle columns'
                USING ERRCODE = '23514';
        END IF;

        SELECT p.state, p.environment_id, p.resume_only
            INTO plan_state, plan_environment_id, plan_resume_only
            FROM public.plan p
            WHERE p.id = NEW.plan_id
            FOR NO KEY UPDATE;

        IF plan_state IS NULL THEN
            RAISE EXCEPTION '[G08-PLAN-NOT-FOUND] the plan does not exist'
                USING ERRCODE = '23514';
        END IF;

        SELECT a.plan_id, a.snapshot_sha256, a.readback_invalidated_at, a.snapshot
            INTO approval_plan_id, approval_sha, approval_spent, approval_snapshot
            FROM public.approval a
            WHERE a.id = NEW.approval_id
            FOR UPDATE;

        IF approval_plan_id IS NULL THEN
            RAISE EXCEPTION '[G08-APPROVAL-NOT-FOUND] the approval does not exist'
                USING ERRCODE = '23514';
        END IF;
        IF approval_plan_id <> NEW.plan_id THEN
            RAISE EXCEPTION '[G08-APPROVAL-PLAN-MISMATCH] approval belongs to a different plan'
                USING ERRCODE = '23514';
        END IF;
        IF approval_spent IS NOT NULL THEN
            RAISE EXCEPTION '[G08-APPROVAL-SPENT] a spent approval can never start a run'
                USING ERRCODE = '23514';
        END IF;
        IF approval_sha <> NEW.snapshot_sha256 THEN
            RAISE EXCEPTION '[G08-HASH-MISMATCH] the run must carry the approved snapshot hash'
                USING ERRCODE = '23514';
        END IF;
        IF plan_state <> 'approved' THEN
            RAISE EXCEPTION '[G08-PLAN-NOT-APPROVED] a run may only start from an approved plan'
                USING ERRCODE = '23514';
        END IF;
        IF plan_environment_id <> NEW.environment_id THEN
            RAISE EXCEPTION '[G08-ENVIRONMENT-MISMATCH] run must name approved plan environment'
                USING ERRCODE = '23514';
        END IF;

        SELECT quarantined, state, removed_at
            INTO plan_environment_quarantined, plan_environment_state, plan_environment_removed_at
            FROM public.environment WHERE id = NEW.environment_id;
        IF plan_environment_quarantined
           OR plan_environment_state <> 'ready'
           OR plan_environment_removed_at IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G08-ENVIRONMENT-NOT-READY] unquarantined and unremoved environment',
                ERRCODE = '23514';
        END IF;

        IF NOT NEW.is_resume THEN
            IF EXISTS (
                SELECT 1 FROM public.run
                WHERE plan_id = NEW.plan_id
                  AND approval_id <> NEW.approval_id
                  AND is_resume = false
            ) THEN
                RAISE EXCEPTION '[G08-INITIAL-PER-PLAN-EXISTS] initial run already exists for plan'
                    USING ERRCODE = '23514';
            END IF;
        ELSE
            IF NOT plan_resume_only THEN
                RAISE EXCEPTION '[G08-RESUME-PLAN-NOT-RESUMABLE] plan resume_only must be true'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.resume_of_run_id IS NULL OR NEW.resume_step_subset IS NULL THEN
                RAISE EXCEPTION '[G08-RESUME-LINK-MANDATORY] missing resume_of_run_id or subset'
                    USING ERRCODE = '23514';
            END IF;
            IF jsonb_typeof(NEW.resume_step_subset) <> 'array' THEN
                RAISE EXCEPTION '[G09-SUBSET-NOT-ARRAY] resume_step_subset must be a json array'
                    USING ERRCODE = '23514';
            END IF;
            IF jsonb_array_length(NEW.resume_step_subset) = 0 THEN
                RAISE EXCEPTION '[G09-SUBSET-EMPTY] resume_step_subset cannot be empty'
                    USING ERRCODE = '23514';
            END IF;

            SELECT r.is_resume, r.approval_id, r.environment_id, r.snapshot_sha256
                INTO parent_is_resume, parent_approval_id, parent_environment_id,
                     parent_snapshot_sha256
                FROM public.run r
                WHERE r.id = NEW.resume_of_run_id;

            IF parent_is_resume IS NULL THEN
                RAISE EXCEPTION '[G09-PARENT-NOT-FOUND] resume_of_run_id must exist'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_is_resume IS NOT FALSE THEN
                RAISE EXCEPTION '[G09-PARENT-NOT-INITIAL] resume parent must be initial run'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_approval_id <> NEW.approval_id THEN
                RAISE EXCEPTION '[G09-PARENT-APPROVAL-MISMATCH] parent approval mismatch'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_environment_id <> NEW.environment_id THEN
                RAISE EXCEPTION '[G09-PARENT-ENV-MISMATCH] parent environment mismatch'
                    USING ERRCODE = '23514';
            END IF;
            IF parent_snapshot_sha256 <> NEW.snapshot_sha256 THEN
                RAISE EXCEPTION '[G09-PARENT-HASH-MISMATCH] parent snapshot hash mismatch'
                    USING ERRCODE = '23514';
            END IF;

            approved_seqs := ARRAY[]::numeric[];
            IF jsonb_typeof(approval_snapshot->'steps') = 'array' THEN
                FOR step_item IN SELECT * FROM jsonb_array_elements(approval_snapshot->'steps')
                LOOP
                    IF jsonb_typeof(step_item->'seq') = 'number' THEN
                        step_seq_val := (step_item->>'seq')::numeric;
                        IF trunc(step_seq_val) = step_seq_val THEN
                            approved_seqs := array_append(approved_seqs, step_seq_val);
                        END IF;
                    END IF;
                END LOOP;
            END IF;

            prev_seq := NULL;
            FOR elem IN SELECT * FROM jsonb_array_elements(NEW.resume_step_subset)
            LOOP
                IF jsonb_typeof(elem) <> 'number' THEN
                    RAISE EXCEPTION '[G09-SUBSET-NON-INTEGER] subset element is not a number'
                        USING ERRCODE = '23514';
                END IF;
                curr_seq := (elem::text)::numeric;
                IF trunc(curr_seq) <> curr_seq THEN
                    RAISE EXCEPTION '[G09-SUBSET-NON-INTEGER] subset element is not an integer'
                        USING ERRCODE = '23514';
                END IF;
                IF prev_seq IS NOT NULL AND curr_seq <= prev_seq THEN
                    RAISE EXCEPTION '[G09-SUBSET-NOT-STRICTLY-INCREASING] not strictly increasing'
                        USING ERRCODE = '23514';
                END IF;
                IF NOT (curr_seq = ANY(approved_seqs)) THEN
                    RAISE EXCEPTION '[G09-SUBSET-SEQ-NOT-IN-SNAPSHOT] seq not in approved snapshot'
                        USING ERRCODE = '23514';
                END IF;
                prev_seq := curr_seq;
            END LOOP;
        END IF;
    ELSE
        SELECT a.plan_id, a.snapshot_sha256, a.readback_invalidated_at, p.state, p.environment_id
            INTO approval_plan_id, approval_sha, approval_spent, plan_state, plan_environment_id
            FROM public.approval a
            JOIN public.plan p ON p.id = a.plan_id
            WHERE a.id = NEW.approval_id
            FOR NO KEY UPDATE OF a, p;
        IF approval_plan_id IS NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G10-APPROVAL-NOT-FOUND] a run may only reference an approval '
                    || 'and a plan that exist',
                ERRCODE = '23514';
        END IF;
        IF approval_spent IS NOT NULL THEN
            RAISE EXCEPTION '[G10-APPROVAL-SPENT] a spent approval can never start a run'
                USING ERRCODE = '23514';
        END IF;
        IF approval_plan_id <> NEW.plan_id THEN
            RAISE EXCEPTION '[G10-APPROVAL-PLAN-MISMATCH] the approval belongs to a different plan'
                USING ERRCODE = '23514';
        END IF;
        IF plan_environment_id <> NEW.environment_id THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G10-ENVIRONMENT-MISMATCH] the run must name the environment '
                    || 'of the approved plan',
                ERRCODE = '23514';
        END IF;
        IF approval_sha <> NEW.snapshot_sha256 THEN
            RAISE EXCEPTION '[G10-HASH-MISMATCH] the run must carry the approved snapshot hash'
                USING ERRCODE = '23514';
        END IF;
        IF plan_state <> 'approved' THEN
            RAISE EXCEPTION '[G10-PLAN-NOT-APPROVED] a run may only start from an approved plan'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""

_STEP_GUARD_FUNCTION_SQL: Final = r"""
CREATE FUNCTION authsvc_guard_step() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    parent_state text;
    parent_outcome text;
    parent_started_at timestamptz;
    parent_cancellation_requested boolean;
    parent_fencing_generation bigint;
    parent_environment_id uuid;
    env_generation bigint;
    env_quarantined boolean;
    env_active_run_id uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT state, environment_id INTO parent_state, parent_environment_id
            FROM public.run WHERE id = NEW.run_id;
        IF parent_state IS NULL THEN
            RAISE EXCEPTION '[G25-PARENT-RUN-NOT-FOUND] parent run does not exist'
                USING ERRCODE = '23514';
        END IF;
        IF parent_state = 'finished' THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G25-NO-STEPS-ON-FINISHED-RUN] a step cannot be inserted '
                    || 'into a finished run',
                ERRCODE = '23514';
        END IF;
        IF parent_state IN ('running', 'reconciling') THEN
            SELECT quarantined INTO env_quarantined
                FROM public.environment WHERE id = parent_environment_id;
            IF env_quarantined IS TRUE THEN
                RAISE EXCEPTION USING
                    MESSAGE = '[G25-ENVIRONMENT-QUARANTINED] step writes are prohibited '
                        || 'while environment is quarantined',
                    ERRCODE = '23514';
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.run_id IS DISTINCT FROM OLD.run_id
       OR NEW.seq IS DISTINCT FROM OLD.seq
       OR NEW.adapter_action IS DISTINCT FROM OLD.adapter_action
       OR NEW.args_frozen IS DISTINCT FROM OLD.args_frozen THEN
        RAISE EXCEPTION '[G20-STEP-IDENTITY-IMMUTABLE] step identity fields are write-once'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state IN ('SUCCEEDED', 'FAILED', 'SKIPPED', 'CANCELLED') THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G20-STEP-TERMINAL] step state ' || OLD.state
                || ' is terminal and cannot change',
            ERRCODE = '23514';
    END IF;
    IF OLD.state = 'PENDING'
       AND NEW.state NOT IN ('RUNNING', 'SKIPPED', 'FAILED', 'CANCELLED') THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G20-ILLEGAL-TRANSITION] step state cannot move from '
                || OLD.state || ' to ' || NEW.state,
            ERRCODE = '23514';
    END IF;
    IF OLD.state = 'RUNNING'
       AND NEW.state NOT IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELLED') THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G20-ILLEGAL-TRANSITION] step state cannot move from '
                || OLD.state || ' to ' || NEW.state,
            ERRCODE = '23514';
    END IF;
    SELECT r.state, r.outcome, r.started_at, r.cancellation_requested,
           r.fencing_generation, r.environment_id
        INTO parent_state, parent_outcome, parent_started_at,
             parent_cancellation_requested, parent_fencing_generation,
             parent_environment_id
        FROM public.run r
        WHERE r.id = OLD.run_id;
    IF parent_state IS NULL THEN
        RAISE EXCEPTION '[G25-PARENT-RUN-NOT-FOUND] parent run does not exist'
            USING ERRCODE = '23514';
    END IF;
    IF parent_state = 'finished' THEN
        IF NOT (
            OLD.state = 'PENDING'
            AND NEW.state = 'CANCELLED'
            AND parent_outcome = 'cancelled'
            AND parent_started_at IS NULL
            AND parent_cancellation_requested IS TRUE
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G25-STEP-PARENT-FINISHED] a step under a finished run '
                    || 'cannot change except by queued cancellation',
                ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF parent_state NOT IN ('running', 'reconciling') THEN
        RAISE EXCEPTION '[G25-PARENT-NOT-LIVE] step updates are only permitted under a live run'
            USING ERRCODE = '23514';
    END IF;
    SELECT fencing_generation, quarantined, active_run_id
        INTO env_generation, env_quarantined, env_active_run_id
        FROM public.environment
        WHERE id = parent_environment_id;
    IF env_quarantined IS TRUE THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G25-ENVIRONMENT-QUARANTINED] step writes are prohibited '
                || 'while environment is quarantined',
            ERRCODE = '23514';
    END IF;
    IF env_active_run_id IS DISTINCT FROM OLD.run_id
       OR env_generation <> parent_fencing_generation THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G25-PARENT-NOT-ACTIVE] parent run does not hold active environment slot '
                || 'or generation is stale',
            ERRCODE = '23514';
        END IF;
    RETURN NEW;
END;
$function$
"""

_APPROVAL_CURRENCY_FUNCTION_SQL: Final = """
CREATE FUNCTION authsvc_check_approval_currency() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    plan_state text;
    unspent integer;
    checked_plan_id uuid;
BEGIN
    IF TG_TABLE_NAME = 'approval' THEN
        checked_plan_id := NEW.plan_id;
    ELSE
        checked_plan_id := NEW.id;
    END IF;
    SELECT state INTO plan_state FROM public.plan WHERE id = checked_plan_id;
    IF plan_state IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT count(*) INTO unspent FROM public.approval
        WHERE plan_id = checked_plan_id AND readback_invalidated_at IS NULL;
    IF plan_state IN ('draft', 'validated') AND unspent > 0 THEN
        RAISE EXCEPTION USING
            MESSAGE = '[D2-APPROVAL-CURRENCY-UNSPENT] plan ' || checked_plan_id
                || ' in state ' || plan_state || ' must not carry an unspent approval',
            ERRCODE = '23514';
    END IF;
    IF plan_state = 'approved' AND unspent <> 1 THEN
        RAISE EXCEPTION USING
            MESSAGE = '[D2-APPROVAL-CURRENCY-APPROVED] an approved plan must carry '
                || 'exactly one unspent approval, found ' || unspent,
            ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$function$
"""


_RUN_SLOT_CONSISTENCY_FUNCTION_SQL: Final = r"""
CREATE FUNCTION authsvc_check_run_slot_consistency() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
DECLARE
    checked_environment_id uuid;
    environment_quarantined boolean;
    environment_generation bigint;
    environment_active_run_id uuid;
    live_run_id uuid;
    live_run_state text;
    live_run_generation bigint;
    live_run_environment_id uuid;
BEGIN
    IF TG_TABLE_NAME = 'run' THEN
        checked_environment_id := NEW.environment_id;
    ELSE
        checked_environment_id := NEW.id;
    END IF;
    SELECT quarantined, fencing_generation, active_run_id
        INTO environment_quarantined, environment_generation, environment_active_run_id
        FROM public.environment WHERE id = checked_environment_id;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF environment_active_run_id IS NOT NULL THEN
        SELECT id, state, fencing_generation, environment_id
            INTO live_run_id, live_run_state, live_run_generation, live_run_environment_id
            FROM public.run WHERE id = environment_active_run_id;
        IF live_run_id IS NULL
           OR live_run_environment_id IS DISTINCT FROM checked_environment_id
           OR live_run_state NOT IN ('running', 'reconciling') THEN
            RAISE EXCEPTION USING
                MESSAGE = '[INV-1-SLOT-LIVE-RUN] the environment slot '
                    || 'must reference a live run of the '
                    || 'same environment',
                ERRCODE = '23514';
        END IF;
    END IF;
    SELECT id, state, fencing_generation
        INTO live_run_id, live_run_state, live_run_generation
        FROM public.run
        WHERE environment_id = checked_environment_id
          AND state IN ('running', 'reconciling');
    IF live_run_id IS NULL THEN
        RETURN NULL;
    END IF;
    IF environment_quarantined THEN
        IF environment_active_run_id IS DISTINCT FROM live_run_id
           OR live_run_generation >= environment_generation THEN
            RAISE EXCEPTION USING
                MESSAGE = '[INV-3-QUARANTINED-FENCED] a quarantined live run '
                    || 'must hold the environment slot and '
                    || 'must be fenced off by a lower generation',
                ERRCODE = '23514';
        END IF;
    ELSIF environment_active_run_id IS DISTINCT FROM live_run_id
       OR live_run_generation <> environment_generation THEN
        RAISE EXCEPTION USING
            MESSAGE = '[INV-3-LIVE-RUN-SLOT-GENERATION] a live run must hold '
                || 'the environment slot and its generation',
            ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$function$
"""


_SECRET_REF_GUARD_FUNCTION_SQL: Final[str] = """
CREATE FUNCTION authsvc_guard_secret_ref() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G23-SECRET-REF-IDENTITY-IMMUTABLE] name and version '
                || 'are immutable for every role',
            ERRCODE = '23514';
    END IF;
    IF NEW.environment_id IS DISTINCT FROM OLD.environment_id
       OR NEW.class IS DISTINCT FROM OLD.class THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G23-SECRET-REF-FIELDS-IMMUTABLE] environment_id and class are immutable',
            ERRCODE = '23514';
    END IF;
    IF OLD.state = 'staged' AND NEW.state = 'active' THEN
        IF OLD.active_version IS NOT NULL THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G23-SECRET-REF-STAGED-CORRUPT] staged row cannot have active_version',
                ERRCODE = '23514';
        END IF;
        IF NEW.active_version IS NULL OR NEW.active_version > NEW.version THEN
            RAISE EXCEPTION USING
                MESSAGE = '[G23-SECRET-REF-ACTIVE-VERSION-BOUND] active_version must be '
                    || 'non-null and <= version upon activation',
                ERRCODE = '23514';
        END IF;
    ELSIF OLD.state = 'active' AND NEW.state = 'staged' THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G23-SECRET-REF-ACTIVE-TO-STAGED] active to staged is refused',
            ERRCODE = '23514';
    ELSIF NEW.active_version IS DISTINCT FROM OLD.active_version THEN
        RAISE EXCEPTION USING
            MESSAGE = '[G23-SECRET-REF-ACTIVE-VERSION-IMMUTABLE] active_version rewrite refused',
            ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$
"""

_QUARANTINE_CLEARANCE_AUDIT_FUNCTION_SQL: Final[str] = """
CREATE FUNCTION authsvc_check_quarantine_clearance_audit() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $function$
BEGIN
    IF OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE THEN
        IF NOT EXISTS (
            SELECT 1 FROM audit_event ae
            WHERE ae.environment_id = NEW.id
              AND ae.action_code = 'environment.quarantine_cleared'
              AND ae.xmin = pg_current_xact_id()::xid
        ) THEN
            RAISE EXCEPTION USING
                MESSAGE = '[d3-QUARANTINE-CLEARANCE-AUDIT] quarantine clearance requires '
                    || 'a same-transaction audit_event environment.quarantine_cleared',
                ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$
"""

def _guard_statements() -> list[str]:
    """Return the guard function, trigger and constraint-trigger statements."""

    statements: list[str] = [
        _APPEND_ONLY_FUNCTION_SQL,
        _PLAN_GUARD_FUNCTION_SQL,
        _APPROVAL_GUARD_FUNCTION_SQL,
        _APPROVAL_INSERT_GUARD_FUNCTION_SQL,
        _SESSION_GUARD_FUNCTION_SQL,
        _ROLE_GUARD_FUNCTION_SQL,
        _PROJECT_GUARD_FUNCTION_SQL,
        _ENVIRONMENT_GUARD_FUNCTION_SQL,
        _RUN_GUARD_FUNCTION_SQL,
        _RUN_INSERT_GUARD_FUNCTION_SQL,
        _STEP_GUARD_FUNCTION_SQL,
        _APPROVAL_CURRENCY_FUNCTION_SQL,
        _RUN_SLOT_CONSISTENCY_FUNCTION_SQL,
        _SECRET_REF_GUARD_FUNCTION_SQL,
        _QUARANTINE_CLEARANCE_AUDIT_FUNCTION_SQL,
    ]
    for table in APPEND_ONLY_TABLES:
        statements.append(
            f"CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_refuse_append_only()"
        )
        statements.append(
            f"CREATE TRIGGER trg_{table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION authsvc_refuse_append_only()"
        )
    statements.extend(
        [
            "CREATE TRIGGER trg_plan_guard BEFORE UPDATE ON plan "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_plan()",
            "CREATE TRIGGER trg_approval_guard BEFORE UPDATE ON approval "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_approval()",
            "CREATE TRIGGER trg_approval_insert_guard BEFORE INSERT ON approval "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_approval_insert()",
            "CREATE TRIGGER trg_session_guard BEFORE UPDATE ON session "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_session()",
            "CREATE TRIGGER trg_role_guard BEFORE UPDATE ON role "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_role()",
            "CREATE TRIGGER trg_project_guard BEFORE UPDATE ON project "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_project()",
            "CREATE TRIGGER trg_environment_guard BEFORE UPDATE ON environment "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_environment()",
            "CREATE TRIGGER trg_run_guard BEFORE UPDATE ON run "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_run()",
            "CREATE TRIGGER trg_run_insert_guard BEFORE INSERT ON run "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_run_start()",
            "CREATE TRIGGER trg_run_start_guard BEFORE UPDATE ON run "
            "FOR EACH ROW WHEN (OLD.state = 'queued' AND NEW.state = 'running') "
            "EXECUTE FUNCTION authsvc_guard_run_start()",
            "CREATE TRIGGER trg_step_guard BEFORE INSERT OR UPDATE ON step "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_step()",
            "CREATE CONSTRAINT TRIGGER dtrg_approval_currency "
            "AFTER INSERT OR UPDATE ON approval "
            "DEFERRABLE INITIALLY DEFERRED "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_check_approval_currency()",
            "CREATE CONSTRAINT TRIGGER dtrg_plan_currency "
            "AFTER INSERT OR UPDATE ON plan "
            "DEFERRABLE INITIALLY DEFERRED "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_check_approval_currency()",
            "CREATE CONSTRAINT TRIGGER dtrg_run_slot_consistency_run "
            "AFTER INSERT OR UPDATE ON run "
            "DEFERRABLE INITIALLY DEFERRED "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_check_run_slot_consistency()",
            "CREATE CONSTRAINT TRIGGER dtrg_run_slot_consistency_environment "
            "AFTER INSERT OR UPDATE ON environment "
            "DEFERRABLE INITIALLY DEFERRED "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_check_run_slot_consistency()",
            "CREATE TRIGGER trg_secret_ref_guard BEFORE UPDATE ON secret_ref "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_guard_secret_ref()",
            "CREATE CONSTRAINT TRIGGER dtrg_quarantine_clearance_audit "
            "AFTER UPDATE OF quarantined ON environment "
            "DEFERRABLE INITIALLY DEFERRED "
            "FOR EACH ROW EXECUTE FUNCTION authsvc_check_quarantine_clearance_audit()",
        ]
    )
    return statements


GUARD_STATEMENTS: Final[tuple[str, ...]] = tuple(_guard_statements())


def guard_statements() -> tuple[str, ...]:
    """Return the guard function, trigger and constraint-trigger statements."""

    return GUARD_STATEMENTS


def _quote_identifier(value: str) -> str:
    """Quote one SQL identifier.

    The identifiers used here are fixed role names and the current database
    name; quoting is defensive and keeps the statement text independent of the
    caller's driver.
    """

    if not isinstance(value, str) or not value:
        raise ValueError("identifier must be a non-empty string")
    return '"' + value.replace('"', '""') + '"'


def owner_grant_statements(
    *,
    database: str,
    owner_role: str = OWNER_ROLE,
    runtime_role: str = RUNTIME_ROLE,
) -> tuple[str, ...]:
    """Return the owner-side grant statements in execution order.

    The statements are plain SQL text so that the same list can be executed by
    the Alembic revision (through SQLAlchemy) and compared with the frozen copy
    of the revision without a second, drifting copy of the privilege model.
    Every statement is bounded to the application objects: there is no
    ``ALL TABLES``, no ``ALL SEQUENCES`` and no ``ALTER DEFAULT PRIVILEGES``
    clause, so a future owner-created object never inherits a runtime grant
    implicitly.  The owner receives no explicit entry on the schema ``public``
    (it holds the schema rights through ``pg_database_owner``) and no explicit
    entry on the database either: the owner keeps the ordinary owner rights
    (``CONNECT``, ``CREATE``, ``TEMPORARY``) through the materialised default
    owner entry of the database ACL, and an explicit grant would only add a
    redundant entry that the verified downgrade could not remove.
    """

    if not isinstance(database, str) or not database:
        raise ValueError("database name must be a non-empty string")
    if owner_role == runtime_role:
        raise ValueError("the owner role and the runtime role must differ")
    database_sql = _quote_identifier(database)
    runtime_sql = _quote_identifier(runtime_role)

    statements: list[str] = [
        f'REVOKE ALL ON DATABASE {database_sql} FROM PUBLIC',
        f'GRANT CONNECT ON DATABASE {database_sql} TO {runtime_sql}',
        "REVOKE ALL ON SCHEMA public FROM PUBLIC",
        f"GRANT USAGE ON SCHEMA public TO {runtime_sql}",
    ]
    for sequence in APP_SEQUENCES:
        statements.append(
            f"GRANT USAGE ON SEQUENCE {_quote_identifier(sequence)} TO {runtime_sql}"
        )

    for table, privileges in GRANT_PLAN.items():
        table_sql = _quote_identifier(table)
        for privilege, allowed in privileges.items():
            if not allowed:
                statements.append(f"REVOKE {privilege.upper()} ON {table_sql} FROM {runtime_sql}")
                continue
            if privilege == "update" and table in UPDATE_COLUMN_ALLOWLIST:
                continue
            if privilege == "insert" and table in INSERT_COLUMN_ALLOWLIST:
                continue
            statements.append(f"GRANT {privilege.upper()} ON {table_sql} TO {runtime_sql}")

    for table, columns in INSERT_COLUMN_ALLOWLIST.items():
        table_sql = _quote_identifier(table)
        statements.append(f"REVOKE INSERT ON {table_sql} FROM {runtime_sql}")
        if not columns:
            statements.append(f"GRANT INSERT ON {table_sql} TO {runtime_sql}")
            continue
        column_sql = ", ".join(_quote_identifier(column) for column in columns)
        statements.append(f"GRANT INSERT ({column_sql}) ON {table_sql} TO {runtime_sql}")

    for table, columns in UPDATE_COLUMN_ALLOWLIST.items():
        table_sql = _quote_identifier(table)
        statements.append(f"REVOKE UPDATE ON {table_sql} FROM {runtime_sql}")
        if not columns:
            statements.append(f"GRANT UPDATE ON {table_sql} TO {runtime_sql}")
            continue
        column_sql = ", ".join(_quote_identifier(column) for column in columns)
        statements.append(f"GRANT UPDATE ({column_sql}) ON {table_sql} TO {runtime_sql}")

    return tuple(statements)


def _role_exists(connection: psycopg.Connection[Any], role: str) -> bool:
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
        return cursor.fetchone() is not None


def _refuse_unexpected_memberships(
    connection: psycopg.Connection[Any],
    roles: tuple[str, ...],
) -> None:
    """Refuse provisioning when an application role carries a membership.

    A pre-existing membership (in either direction) is never silently revoked:
    it may exist for a reason the provisioning does not own.  The provisioning
    fails safely and the operator resolves the membership explicitly.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT r.rolname, m.rolname
            FROM pg_auth_members am
            JOIN pg_roles r ON r.oid = am.roleid
            JOIN pg_roles m ON m.oid = am.member
            WHERE r.rolname = ANY(%s) OR m.rolname = ANY(%s)
            """,
            (list(roles), list(roles)),
        )
        row = cursor.fetchone()
    if row is not None:
        raise RoleProvisioningError(
            f"the role {row[1]} is a member of {row[0]}; resolve the membership "
            "explicitly before provisioning"
        )


#: The session-level logging guards of the provisioning session.  Each entry
#: is the name of a built-in PostgreSQL logging setting, the value that
#: disables the corresponding logging path and the value the read-back of the
#: setting must report.  Every guard is *verified* after it is set: a guard
#: that cannot be established refuses the provisioning before any credential
#: statement is sent.
#:
#: ``log_statement`` covers the plain statement log, ``log_min_error_statement``
#: the statement log of a failing statement, ``log_min_duration_statement`` the
#: duration based statement log, ``log_min_duration_sample`` its sampled
#: variant, ``log_transaction_sample_rate`` the sampled transaction log and
#: ``log_duration`` the per-statement duration log.  The built-in debug output
#: is a separate path: ``debug_print_parse``, ``debug_print_rewritten`` and
#: ``debug_print_plan`` emit the parse tree, the rewritten tree and the plan
#: of *every* statement as an independent ``LOG`` record, so they carry the
#: verifier of a credential statement even when every statement log is
#: disabled.  ``log_min_messages`` is raised above the debug levels, so no
#: debug record of any kind can reach the log of this session.  Only the
#: settings the server actually knows are applied; the three core settings
#: must exist.
_LOGGING_GUARDS: Final = (
    ("log_statement", "none", "none"),
    ("log_min_error_statement", "panic", "panic"),
    ("log_min_duration_statement", "-1", "-1"),
    ("log_min_duration_sample", "-1", "-1"),
    ("log_transaction_sample_rate", "0", "0"),
    ("log_duration", "off", "off"),
    ("debug_print_parse", "off", "off"),
    ("debug_print_rewritten", "off", "off"),
    ("debug_print_plan", "off", "off"),
    ("log_min_messages", "warning", "warning"),
)

#: The logging settings without which no credential statement is safe.
_REQUIRED_LOGGING_GUARDS: Final = (
    "log_statement",
    "log_min_error_statement",
    "log_min_duration_statement",
)


def _refuse_an_open_transaction(connection: psycopg.Connection[Any]) -> None:
    """Refuse a provisioning connection that carries an open transaction.

    The sampling decision of the sampled transaction log
    (``log_transaction_sample_rate``) is taken when a transaction *starts*,
    not when a statement runs.  A transaction that was started before the
    logging guards were established therefore keeps the sampling decision of
    its start, and its statements - the credential statements among them -
    would reach the server log even though the guards are in place now.

    Such a transaction belongs to the caller: the provisioning never commits
    it and never rolls it back.  It refuses instead, before any credential
    statement is sent.
    """

    status = connection.info.transaction_status
    if status is not None and status != TransactionStatus.IDLE:
        raise RoleProvisioningError(
            "the provisioning connection carries an open transaction; the "
            "transaction sampling of the server log is decided when a "
            "transaction starts, so the credential statements could still be "
            "logged; close the transaction before provisioning"
        )


def _suppress_statement_logging(connection: psycopg.Connection[Any]) -> None:
    """Stop the server from logging the statements of this session.

    The provisioning session sends the SCRAM verifiers of the two application
    roles.  A verifier is a credential: it authenticates the role it belongs
    to, so it must never reach the server log.  The client side encryption of
    the password protects the plaintext, but it does not make the verifier
    safe to disclose.

    Every built-in logging path that can carry a statement text is therefore
    disabled for this session and read back: ``log_statement`` (plain
    statement log), ``log_min_error_statement`` (statement log of a failing
    statement), ``log_min_duration_statement`` and its sampled variant
    ``log_min_duration_sample`` (duration based statement log), the sampled
    transaction log ``log_transaction_sample_rate`` and the built-in debug
    output ``debug_print_parse``, ``debug_print_rewritten`` and
    ``debug_print_plan``.  The debug output is an independent path: it emits
    the parse tree, the rewritten tree and the plan of every statement as its
    own log record, so it carries the verifier of a credential statement even
    when every statement log is disabled and even when the record is
    pretty-printed across several lines.  ``log_min_messages`` is raised above
    the debug levels as the second line of that defence.  The settings are
    session scoped: the server wide configuration is never changed.

    A guard that the server does not know is skipped, because the logging path
    it covers does not exist in that server.  A guard that exists but cannot be
    established - the setting is refused, the read-back reports a different
    value - refuses the provisioning *before* the first credential statement
    is sent.

    **The connection contract.**  The sampled transaction log decides at the
    *start* of a transaction whether that transaction is logged, so the
    guards are only effective for a transaction that starts after they were
    established.  Two connection states are therefore supported:

    * a connection in autocommit mode: every statement is a transaction of
      its own, and every one of them starts after the guards were
      established;
    * a connection that is not in autocommit mode and carries no open
      transaction: the provisioning establishes the guards in a transaction
      of its own and commits *that* transaction, so the credential statements
      run in a fresh transaction whose sampling decision is taken with the
      guards in place.  The transaction that is committed here is the one the
      provisioning itself opened; a transaction of the caller is never
      committed - such a connection is refused by
      :func:`_refuse_an_open_transaction` instead.

    The bound of this guard is the session: an administrator who configures an
    external auditing extension, a statement logger outside PostgreSQL or a
    packet capture of the connection can still observe what the session sends.
    That is outside the reach of a session setting and is stated as such
    instead of being claimed impossible.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT name FROM pg_settings WHERE name = ANY(%s)",
            ([name for name, _value, _expected in _LOGGING_GUARDS],),
        )
        available = {row[0] for row in cursor.fetchall()}
        missing = [name for name in _REQUIRED_LOGGING_GUARDS if name not in available]
        if missing:
            raise RoleProvisioningError(
                "the server does not offer the statement logging guards this "
                "provisioning needs; provisioning is refused"
            )
        for name, value, expected in _LOGGING_GUARDS:
            if name not in available:
                continue
            cursor.execute("SELECT set_config(%s, %s, false)", (name, value))
            cursor.execute("SELECT current_setting(%s)", (name,))
            current = cursor.fetchone()[0]
            if str(current) != expected:
                raise RoleProvisioningError(
                    f"the statement log guard {name} could not be engaged; "
                    "provisioning is refused"
                )


def _close_own_transaction(connection: psycopg.Connection[Any]) -> None:
    """Close the transaction that this provisioning opened itself.

    A connection that carries a transaction of the caller is refused before
    the provisioning opens a transaction of its own, so the transaction that
    is rolled back here is always a transaction of this provisioning.  The
    caller's transaction is never committed and never rolled back.
    """

    if connection.autocommit:
        return
    with contextlib.suppress(psycopg.Error):
        connection.rollback()



def provision_roles(
    connection: psycopg.Connection[Any],
    *,
    owner_password: str,
    runtime_password: str,
    owner_role: str = OWNER_ROLE,
    runtime_role: str = RUNTIME_ROLE,
) -> None:
    """Provision the owner and runtime roles as the isolated cluster administrator.

    The administrator is the only credential allowed to create roles.  The two
    application roles receive separate passwords, the exact unprivileged
    attribute set, and no membership in any role.  A pre-existing role is
    normalised to the same attribute set, but a pre-existing membership is
    refused, never silently revoked.

    The passwords are converted to SCRAM verifiers on the client
    (``PQencryptPasswordConn``), so only the verifier - never the plaintext
    password - is sent, and the session logging guards keep both the verifier
    and every failing credential statement out of the server log.

    The connection contract of the provisioning is part of the guard: the
    connection must be in autocommit mode or must carry no open transaction,
    because the sampled transaction log decides at the start of a transaction
    whether that transaction is logged.  A connection with an open transaction
    is refused - never committed - before any credential statement is sent.
    """

    if not isinstance(owner_password, str) or not owner_password:
        raise ValueError("owner password must be a non-empty string")
    if not isinstance(runtime_password, str) or not runtime_password:
        raise ValueError("runtime password must be a non-empty string")
    if owner_password == runtime_password:
        raise ValueError("owner and runtime roles must not share a credential")

    _refuse_an_open_transaction(connection)
    try:
        _refuse_unexpected_memberships(connection, (owner_role, runtime_role))
        _suppress_statement_logging(connection)
        if not connection.autocommit:
            # The guards were established in a transaction of the provisioning
            # itself.  Committing that transaction closes it, so the credential
            # statements run in a *fresh* transaction whose sampling decision
            # is taken with the guards in place.  Only a transaction of this
            # provisioning is ever committed here.
            connection.commit()
    except RoleProvisioningError:
        # a refused membership or a guard that could not be established must
        # not leave the transaction of this provisioning open
        _close_own_transaction(connection)
        raise
    except psycopg.Error as exc:
        _close_own_transaction(connection)
        raise RoleProvisioningError(
            "the role provisioning could not be executed against the cluster"
        ) from exc

    try:
        with connection.cursor() as cursor:
            for role in (owner_role, runtime_role):
                if _role_exists(connection, role):
                    cursor.execute(
                        sql.SQL("ALTER ROLE {} WITH {}").format(
                            sql.Identifier(role),
                            sql.SQL(_ROLE_ATTRIBUTES),
                        )
                    )
                else:
                    cursor.execute(
                        sql.SQL("CREATE ROLE {} {}").format(
                            sql.Identifier(role),
                            sql.SQL(_ROLE_ATTRIBUTES),
                        )
                    )
            for role, password in (
                (owner_role, owner_password),
                (runtime_role, runtime_password),
            ):
                verifier = connection.pgconn.encrypt_password(
                    password.encode("utf-8"),
                    role.encode("utf-8"),
                    algorithm=b"scram-sha-256",
                ).decode("ascii")
                cursor.execute(
                    sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                        sql.Identifier(role),
                        sql.Literal(verifier),
                    )
                )
            cursor.execute(
                sql.SQL("ALTER ROLE {} SET search_path = pg_catalog, public").format(
                    sql.Identifier(runtime_role)
                )
            )
    except RoleProvisioningError:
        _close_own_transaction(connection)
        raise
    except psycopg.Error as exc:
        _close_own_transaction(connection)
        raise RoleProvisioningError(
            "the role provisioning could not be executed against the cluster"
        ) from exc
    connection.commit()


def create_application_database(
    connection: psycopg.Connection[Any],
    *,
    database: str,
    owner_role: str = OWNER_ROLE,
) -> None:
    """Create the application database owned by the owner role.

    The administrator performs this step so that the owner role never needs
    CREATEDB or CREATEROLE.  A database that already exists is only accepted
    when it is owned by the owner role; anything else is refused instead of
    being reported as provisioned.
    """

    if not isinstance(database, str) or not database:
        raise ValueError("database name must be a non-empty string")
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT datdba::regrole::text FROM pg_database WHERE datname = %s",
            (database,),
        )
        row = cursor.fetchone()
        if row is None:
            cursor.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(database),
                    sql.Identifier(owner_role),
                )
            )
        elif row[0] != owner_role:
            raise RoleProvisioningError(
                f"the database {database} already exists and is owned by {row[0]}, "
                f"not by {owner_role}"
            )
    connection.commit()


def collect_role_privileges(
    connection: psycopg.Connection[Any],
    *,
    runtime_role: str = RUNTIME_ROLE,
    owner_role: str = OWNER_ROLE,
) -> dict[str, Any]:
    """Probe the effective privileges of the runtime role.

    The result is a plain data structure suitable for an evidence file: it
    records privilege names and boolean outcomes only, never a credential.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT table_name, privilege_type
            FROM information_schema.role_table_grants
            WHERE grantee = %s AND table_schema = 'public'
            """,
            (runtime_role,),
        )
        granted = {(row[0], row[1]) for row in cursor.fetchall()}
        cursor.execute(
            """
            SELECT table_name, column_name
            FROM information_schema.column_privileges
            WHERE grantee = %s AND table_schema = 'public'
              AND privilege_type = 'UPDATE'
            """,
            (runtime_role,),
        )
        granted_columns = {(row[0], row[1]) for row in cursor.fetchall()}
        cursor.execute(
            """
            SELECT table_name, column_name
            FROM information_schema.column_privileges
            WHERE grantee = %s AND table_schema = 'public'
              AND privilege_type = 'INSERT'
            """,
            (runtime_role,),
        )
        granted_insert_columns = {(row[0], row[1]) for row in cursor.fetchall()}
        cursor.execute(
            "SELECT pg_has_role(%s, %s, 'MEMBER')",
            (runtime_role, owner_role),
        )
        is_member = bool(cursor.fetchone()[0])
        cursor.execute(
            "SELECT has_database_privilege(%s, current_database(), 'TEMP'), "
            "has_database_privilege(%s, current_database(), 'CREATE')",
            (runtime_role, runtime_role),
        )
        temp_privilege, create_privilege = cursor.fetchone()
        cursor.execute(
            "SELECT has_schema_privilege(%s, 'public', 'CREATE'), "
            "has_schema_privilege(%s, 'public', 'USAGE')",
            (runtime_role, runtime_role),
        )
        schema_create, schema_usage = cursor.fetchone()
        cursor.execute(
            "SELECT has_sequence_privilege(%s, 'public.audit_event_id_seq', 'USAGE'), "
            "has_sequence_privilege(%s, 'public.audit_event_id_seq', 'UPDATE'), "
            "has_sequence_privilege(%s, 'public.audit_event_id_seq', 'SELECT')",
            (runtime_role, runtime_role, runtime_role),
        )
        sequence_usage, sequence_update, sequence_select = cursor.fetchone()

    return {
        "runtime_role": runtime_role,
        "owner_role": owner_role,
        "table_grants": sorted(f"{table}:{privilege}" for table, privilege in granted),
        "column_update_grants": sorted(
            f"{table}:{column}" for table, column in granted_columns
        ),
        "column_insert_grants": sorted(
            f"{table}:{column}" for table, column in granted_insert_columns
        ),
        "runtime_is_owner_member": is_member,
        "runtime_has_database_temp": bool(temp_privilege),
        "runtime_has_database_create": bool(create_privilege),
        "runtime_has_schema_create": bool(schema_create),
        "runtime_has_schema_usage": bool(schema_usage),
        "runtime_has_sequence_usage": bool(sequence_usage),
        "runtime_has_sequence_update": bool(sequence_update),
        "runtime_has_sequence_select": bool(sequence_select),
    }
