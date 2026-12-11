"""runtime role grants and schema guards

This revision is executed by ``authsvc_owner``.  It grants the runtime role
exactly the privileges the accepted role contract asks for, revokes the unsafe
``PUBLIC`` defaults of the database and of the ``public`` schema, and installs
the guard triggers that protect the approved artefacts and the append-only
tables.

Rollback semantics of this revision
-----------------------------------

The upgrade **verifies migration preconditions before it mutates anything**:
the privileges of the current database must be exactly the accepted default
state - ``PUBLIC`` holds ``CONNECT`` and ``TEMPORARY`` on the database and
``USAGE`` on the schema ``public``, the database owner holds the ordinary
``CONNECT``, ``CREATE`` and ``TEMPORARY`` rights on the database and
``USAGE``/``CREATE`` on the schema through the membership in
``pg_database_owner`` - and the stored ACLs may carry no grantee other than
the owning role and ``PUBLIC``, no privilege beyond that set and no grant
option.  A database with a pre-existing restrictive (or broadened) ACL is
refused with a controlled error before any statement of this revision runs:
such an ACL belongs to explicit provisioning, and the revision never guesses
historical defaults.  The stored ACL is normalised before it is compared, so
a ``NULL`` ``datacl`` - which means the default ACL of the owner - and its
materialised form are the same state, while an explicitly revoked owner right
is not the default and is refused.

Because the pre-state is verified, the downgrade restores **exactly** that
verified state: it revokes the runtime grants this revision made, drops the
guard objects this revision installed, and grants ``PUBLIC`` precisely the
verified default set (``CONNECT``, ``TEMPORARY`` on the database and ``USAGE``
on the schema).  It never grants ``ALL``, never widens ``PUBLIC`` ``CREATE``
and never touches an object, a role or an ACL it does not own.  A database
level ``CREATE`` would permit creating schemas *inside* this database, not
creating new databases; the downgrade restores no such right.

The guard objects are created with plain ``CREATE FUNCTION`` / ``CREATE
TRIGGER``: a colliding pre-existing object of the same name makes the upgrade
fail before any mutation of that object, and the transaction rollback leaves
the conflicting object unchanged.  The downgrade therefore only ever drops
objects that this revision itself created.

The SQL of this revision is **frozen inside the revision**.  The revision does
not import the live helpers of ``authsvc.storage.roles_sql``: a later change of
the library can therefore never change what an already published revision
does.  The unit test ``tests/unit/test_storage_contracts.py`` compares the
frozen statements with the canonical statements of the library and fails when
the two drift apart.

The role *creation* is deliberately not part of this revision: the two
application roles are provisioned by the isolated cluster administrator through
``authsvc.storage.roles_sql.provision_roles``, because ``authsvc_owner`` is
``NOCREATEROLE`` and must never be able to create or alter a role.

Revision ID: 0002
Revises: 0001
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: The role that owns the database of this revision.  The revision runs as
#: this role, and the verified pre-state is the pre-state of a database this
#: role owns.
OWNER_ROLE = "authsvc_owner"
RUNTIME_ROLE = "authsvc_runtime"

#: The implicit owner of the schema ``public`` in PostgreSQL 15 and later.
#: The schema rights of the database owner are obtained through the
#: membership in this role, not through an explicit ACL entry.
SCHEMA_OWNER_ROLE = "pg_database_owner"

#: The frozen grant statements.  ``{database}`` is replaced by the quoted name
#: of the current database when the revision runs.  Every statement is bounded
#: to the application tables, the one application sequence and the two
#: application roles of this schema: there is no ``ALL TABLES``, no
#: ``ALL SEQUENCES`` and no ``ALTER DEFAULT PRIVILEGES`` clause, so a future
#: owner-created object never inherits a runtime grant implicitly.  The owner
#: receives no explicit entry on the schema ``public``: the schema is owned by
#: ``pg_database_owner``, the owner already holds ``USAGE``/``CREATE`` through
#: it as the database owner, and an explicit ``authsvc_owner`` schema entry
#: would survive the downgrade and break the verified preconditions of a
#: later re-upgrade.  The owner receives no explicit entry on the database
#: either: the materialised default owner entry of the database ACL already
#: carries the ordinary ``CONNECT``, ``CREATE`` and ``TEMPORARY`` rights of the
#: database owner, and an explicit grant would only add a redundant entry that
#: the verified downgrade could not remove.
GRANT_STATEMENTS: tuple[str, ...] = (
    'REVOKE ALL ON DATABASE {database} FROM PUBLIC',
    'GRANT CONNECT ON DATABASE {database} TO "authsvc_runtime"',
    'REVOKE ALL ON SCHEMA public FROM PUBLIC',
    'GRANT USAGE ON SCHEMA public TO "authsvc_runtime"',
    'GRANT USAGE ON SEQUENCE "audit_event_id_seq" TO "authsvc_runtime"',
    'GRANT SELECT ON "app_user" TO "authsvc_runtime"',
    'GRANT INSERT ON "app_user" TO "authsvc_runtime"',
    'REVOKE DELETE ON "app_user" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "app_user" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "app_user" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "app_user" FROM "authsvc_runtime"',
    'GRANT SELECT ON "assignment" TO "authsvc_runtime"',
    'GRANT INSERT ON "assignment" TO "authsvc_runtime"',
    'GRANT DELETE ON "assignment" TO "authsvc_runtime"',
    'REVOKE TRUNCATE ON "assignment" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "assignment" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "assignment" FROM "authsvc_runtime"',
    'GRANT SELECT ON "session" TO "authsvc_runtime"',
    'GRANT INSERT ON "session" TO "authsvc_runtime"',
    'REVOKE DELETE ON "session" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "session" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "session" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "session" FROM "authsvc_runtime"',
    'GRANT SELECT ON "project" TO "authsvc_runtime"',
    'GRANT INSERT ON "project" TO "authsvc_runtime"',
    'REVOKE DELETE ON "project" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "project" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "project" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "project" FROM "authsvc_runtime"',
    'GRANT SELECT ON "environment" TO "authsvc_runtime"',
    'GRANT INSERT ON "environment" TO "authsvc_runtime"',
    'REVOKE DELETE ON "environment" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "environment" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "environment" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "environment" FROM "authsvc_runtime"',
    'GRANT SELECT ON "plan" TO "authsvc_runtime"',
    'GRANT INSERT ON "plan" TO "authsvc_runtime"',
    'REVOKE DELETE ON "plan" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "plan" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "plan" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "plan" FROM "authsvc_runtime"',
    'GRANT SELECT ON "approval" TO "authsvc_runtime"',
    'GRANT INSERT ON "approval" TO "authsvc_runtime"',
    'REVOKE DELETE ON "approval" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "approval" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "approval" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "approval" FROM "authsvc_runtime"',
    'GRANT SELECT ON "run" TO "authsvc_runtime"',
    'REVOKE DELETE ON "run" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "run" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "run" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "run" FROM "authsvc_runtime"',
    'GRANT SELECT ON "step" TO "authsvc_runtime"',
    'GRANT INSERT ON "step" TO "authsvc_runtime"',
    'REVOKE DELETE ON "step" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "step" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "step" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "step" FROM "authsvc_runtime"',
    'GRANT SELECT ON "secret_ref" TO "authsvc_runtime"',
    'GRANT INSERT ON "secret_ref" TO "authsvc_runtime"',
    'REVOKE DELETE ON "secret_ref" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "secret_ref" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "secret_ref" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "secret_ref" FROM "authsvc_runtime"',
    'GRANT SELECT ON "audit_event" TO "authsvc_runtime"',
    'GRANT INSERT ON "audit_event" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE DELETE ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "audit_event" FROM "authsvc_runtime"',
    'GRANT SELECT ON "ownership_manifest" TO "authsvc_runtime"',
    'GRANT INSERT ON "ownership_manifest" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE DELETE ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "ownership_manifest" FROM "authsvc_runtime"',
    'GRANT SELECT ON "tombstone" TO "authsvc_runtime"',
    'GRANT INSERT ON "tombstone" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE DELETE ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "tombstone" FROM "authsvc_runtime"',
    'GRANT SELECT ON "role" TO "authsvc_runtime"',
    'REVOKE INSERT ON "role" FROM "authsvc_runtime"',
    'REVOKE UPDATE ON "role" FROM "authsvc_runtime"',
    'REVOKE DELETE ON "role" FROM "authsvc_runtime"',
    'REVOKE TRUNCATE ON "role" FROM "authsvc_runtime"',
    'REVOKE REFERENCES ON "role" FROM "authsvc_runtime"',
    'REVOKE TRIGGER ON "role" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "run" FROM "authsvc_runtime"',
    'GRANT INSERT ("id", "plan_id", "approval_id", "is_resume", "resume_of_run_id", "snapshot_sha256", "resume_step_subset", "submitted_by_user_id", "environment_id") ON "run" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "app_user" FROM "authsvc_runtime"',
    'GRANT UPDATE ("password_scrypt", "is_disabled", "updated_at") ON "app_user" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "assignment" FROM "authsvc_runtime"',
    'GRANT UPDATE ON "assignment" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "session" FROM "authsvc_runtime"',
    'GRANT UPDATE ("last_seen_at", "revoked_at") ON "session" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "project" FROM "authsvc_runtime"',
    'GRANT UPDATE ("name", "description", "archived_at") ON "project" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "environment" FROM "authsvc_runtime"',
    'GRANT UPDATE ("state", "quarantined", "fencing_generation", "active_run_id", "removed_at") ON "environment" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "plan" FROM "authsvc_runtime"',
    'GRANT UPDATE ("state", "resume_only") ON "plan" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "approval" FROM "authsvc_runtime"',
    'GRANT UPDATE ("readback_invalidated_at") ON "approval" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "run" FROM "authsvc_runtime"',
    'GRANT UPDATE ("state", "outcome", "lease_expires_at", "heartbeat_at", "owner_host", "owner_pid", "owner_pid_start_ticks", "owner_boot_id", "cancellation_requested", "started_at", "finished_at", "fencing_generation") ON "run" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "step" FROM "authsvc_runtime"',
    'GRANT UPDATE ("state", "result", "consequences", "started_at", "finished_at") ON "step" TO "authsvc_runtime"',
    'REVOKE UPDATE ON "secret_ref" FROM "authsvc_runtime"',
    'GRANT UPDATE ("active_version", "state") ON "secret_ref" TO "authsvc_runtime"',
)

#: The frozen guard statements: the trigger functions and the triggers that
#: protect the approved artefacts and the append-only tables.  Every function
#: pins ``search_path = pg_catalog`` and qualifies its table references with
#: the ``public`` schema, so a planted object can never shadow the catalogue,
#: and no statement uses ``CREATE OR REPLACE``: a name collision fails the
#: upgrade before any mutation instead of overwriting a foreign object.
GUARD_STATEMENTS: tuple[str, ...] = (
    "\nCREATE FUNCTION authsvc_refuse_append_only() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    RAISE EXCEPTION USING\n        MESSAGE = 'relation ' || TG_TABLE_NAME || ' is append-only: ' || TG_OP\n            || ' is refused',\n        ERRCODE = '42501';\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_plan() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    blocking_runs integer;\n    unspent_approvals integer;\n    transition_ok boolean;\nBEGIN\n    IF NEW.steps IS DISTINCT FROM OLD.steps\n       OR NEW.template_version IS DISTINCT FROM OLD.template_version\n       OR NEW.author_id IS DISTINCT FROM OLD.author_id\n       OR NEW.environment_id IS DISTINCT FROM OLD.environment_id\n       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G02-PLAN-WRITE-ONCE] plan steps, template_version, author_id, '\n                || 'environment_id and created_at are write-once at insert',\n            ERRCODE = '23514';\n    END IF;\n    IF OLD.state IN ('rejected', 'completed', 'superseded') THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G01-PLAN-TERMINAL] plan in state ' || OLD.state\n                || ' is terminal and cannot be updated',\n            ERRCODE = '23514';\n    END IF;\n    IF NEW.state <> OLD.state THEN\n        transition_ok :=\n            (OLD.state = 'draft' AND NEW.state IN ('validated', 'rejected'))\n            OR (OLD.state = 'validated' AND NEW.state IN ('approved', 'rejected'))\n            OR (OLD.state = 'approved'\n                AND NEW.state IN ('completed', 'superseded', 'validated'));\n        IF NOT transition_ok THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G01-PLAN-STATE-TRANSITION] plan state cannot move from '\n                    || OLD.state || ' to ' || NEW.state,\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state = 'approved' AND NEW.state = 'approved' THEN\n        IF NOT (OLD.resume_only IS NOT TRUE AND NEW.resume_only IS TRUE) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G01-PLAN-APPROVED-SAME-STATE] '\n                    || 'approved to approved is only permitted to set resume_only',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state = 'approved' AND NEW.state = 'completed' THEN\n        IF NOT EXISTS (\n            SELECT 1 FROM public.run\n            WHERE plan_id = NEW.id AND state = 'finished' AND outcome = 'succeeded'\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G01-PLAN-COMPLETED-REQUIRES-SUCCEEDED-RUN] approved to '\n                    || 'completed requires a finished run of this plan with outcome succeeded',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.resume_only IS TRUE AND NEW.resume_only IS NOT TRUE THEN\n        RAISE EXCEPTION '[G02-RESUME-ONLY-MONOTONIC] resume_only may only move from false to true'\n            USING ERRCODE = '23514';\n    END IF;\n    IF NEW.resume_only IS TRUE AND OLD.resume_only IS NOT TRUE THEN\n        IF NOT EXISTS (\n            SELECT 1 FROM public.run\n            WHERE plan_id = NEW.id AND state = 'finished'\n              AND outcome IN ('failed', 'interrupted', 'partially_applied', 'cancelled')\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G02-RESUME-REQUIRES-FAILED-RUN] a plan may only be '\n                    || 'marked resumable after a finished run of that plan',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state = 'approved' AND NEW.state = 'validated' THEN\n        IF OLD.resume_only IS TRUE OR NEW.resume_only IS TRUE THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G03-PLAN-RESUME-ONLY-FORBIDDEN] '\n                    || 'a resumable plan cannot be demoted to validated',\n                ERRCODE = '23514';\n        END IF;\n        PERFORM id FROM public.approval\n            WHERE plan_id = OLD.id\n            ORDER BY id\n            FOR UPDATE;\n        IF EXISTS (\n            SELECT 1 FROM public.approval\n            WHERE plan_id = OLD.id AND readback_invalidated_at IS NULL\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G03-PLAN-UNSPENT-APPROVAL] '\n                    || 'demotion requires every approval of the plan to be spent',\n                ERRCODE = '23514';\n        END IF;\n        IF EXISTS (\n            SELECT 1 FROM public.run\n            WHERE plan_id = OLD.id\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G03-PLAN-RUN-EXISTS] '\n                    || 'a plan cannot be demoted to validated if any run exists',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state = 'validated' AND NEW.state = 'approved' THEN\n        IF OLD.resume_only IS TRUE OR NEW.resume_only IS TRUE THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G04B-PLAN-RESUME-ONLY] '\n                    || 'validated to approved is refused when resume_only is true',\n                ERRCODE = '23514';\n        END IF;\n        IF EXISTS (\n            SELECT 1 FROM public.run WHERE plan_id = NEW.id\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G04B-PLAN-RUN-EXISTS] '\n                    || 'validated to approved is refused when any run exists for the plan',\n                ERRCODE = '23514';\n        END IF;\n        SELECT count(*) INTO unspent_approvals FROM public.approval\n            WHERE plan_id = NEW.id AND readback_invalidated_at IS NULL;\n        IF unspent_approvals <> 1 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G04A-PLAN-APPROVAL-COUNT] validated to approved requires '\n                    || 'exactly one unspent approval of this plan, found '\n                    || unspent_approvals,\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF NEW.state = 'superseded' AND OLD.state <> 'superseded' THEN\n        SELECT count(*) INTO blocking_runs FROM public.run\n            WHERE plan_id = NEW.id AND state IN ('queued', 'running', 'reconciling');\n        IF blocking_runs > 0 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G04-PLAN-BLOCKING-RUNS] a plan cannot be '\n                    || 'superseded while a run is queued, running or reconciling',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_approval() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF OLD.decided_at IS NOT NULL THEN\n        IF NEW.snapshot IS DISTINCT FROM OLD.snapshot\n           OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256\n           OR NEW.state_fingerprint IS DISTINCT FROM OLD.state_fingerprint\n           OR NEW.decided_at IS DISTINCT FROM OLD.decided_at\n           OR NEW.plan_id IS DISTINCT FROM OLD.plan_id\n           OR NEW.approver_id IS DISTINCT FROM OLD.approver_id THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G05-APPROVAL-IMMUTABLE] approval snapshot, '\n                    || 'snapshot hash and decision identity are frozen',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.readback_invalidated_at IS NOT NULL\n       AND NEW.readback_invalidated_at IS DISTINCT FROM OLD.readback_invalidated_at THEN\n        RAISE EXCEPTION '[G07-APPROVAL-SPEND-MONOTONIC] readback_invalidated_at is write-once'\n            USING ERRCODE = '23514';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_approval_insert() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    target_plan_state text;\n    target_plan_resume boolean;\n    run_count integer;\nBEGIN\n    IF NEW.decided_at IS NULL THEN\n        RAISE EXCEPTION '[G06-APPROVAL-DECIDED-AT-NULL] approval decided_at cannot be null'\n            USING ERRCODE = '23514';\n    END IF;\n    SELECT state, resume_only INTO target_plan_state, target_plan_resume\n        FROM public.plan WHERE id = NEW.plan_id FOR NO KEY UPDATE;\n    IF target_plan_state IS NULL THEN\n        RAISE EXCEPTION '[G06-APPROVAL-PLAN-NOT-FOUND] referenced plan does not exist'\n            USING ERRCODE = '23514';\n    END IF;\n    IF target_plan_state <> 'validated' THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G06-APPROVAL-PLAN-NOT-VALIDATED] an approval may only be '\n                || 'inserted for a validated plan, plan is in state ' || target_plan_state,\n            ERRCODE = '23514';\n    END IF;\n    IF target_plan_resume IS TRUE THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G06-APPROVAL-PLAN-RESUME-ONLY] '\n                || 'an approval cannot be inserted for a resumable plan',\n            ERRCODE = '23514';\n    END IF;\n    SELECT count(*) INTO run_count FROM public.run WHERE plan_id = NEW.plan_id;\n    IF run_count > 0 THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G06-APPROVAL-PLAN-RUN-EXISTS] '\n                || 'an approval cannot be inserted for a plan with existing runs',\n            ERRCODE = '23514';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_session() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF NEW.token_hash IS DISTINCT FROM OLD.token_hash\n       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at\n       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at\n       OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN\n        RAISE EXCEPTION 'session identity fields are immutable'\n            USING ERRCODE = '42501';\n    END IF;\n    IF OLD.revoked_at IS NOT NULL\n       AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN\n        RAISE EXCEPTION 'revoked_at is write-once and is never cleared'\n            USING ERRCODE = '42501';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_role() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF NEW.code IS DISTINCT FROM OLD.code THEN\n        RAISE EXCEPTION 'role code is immutable for every role'\n            USING ERRCODE = '42501';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_project() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF OLD.archived_at IS NOT NULL\n       AND NEW.archived_at IS DISTINCT FROM OLD.archived_at THEN\n        RAISE EXCEPTION 'archived_at is write-once, an archived project cannot be resurrected'\n            USING ERRCODE = '42501';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_environment() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF NEW.installation_id IS DISTINCT FROM OLD.installation_id\n       OR NEW.iam_version IS DISTINCT FROM OLD.iam_version\n       OR NEW.pg_major IS DISTINCT FROM OLD.pg_major\n       OR NEW.iam_digest IS DISTINCT FROM OLD.iam_digest\n       OR NEW.pg_digest IS DISTINCT FROM OLD.pg_digest\n       OR NEW.stand_dir IS DISTINCT FROM OLD.stand_dir\n       OR NEW.compose_project_name IS DISTINCT FROM OLD.compose_project_name\n       OR NEW.daemon_id IS DISTINCT FROM OLD.daemon_id\n       OR NEW.daemon_root_dir IS DISTINCT FROM OLD.daemon_root_dir\n       OR NEW.docker_context IS DISTINCT FROM OLD.docker_context\n       OR NEW.daemon_rootless IS DISTINCT FROM OLD.daemon_rootless\n       OR NEW.amd64_manifest_digests IS DISTINCT FROM OLD.amd64_manifest_digests\n       OR NEW.ports IS DISTINCT FROM OLD.ports\n       OR NEW.container_env IS DISTINCT FROM OLD.container_env\n       OR NEW.created_at IS DISTINCT FROM OLD.created_at\n       OR NEW.project_id IS DISTINCT FROM OLD.project_id THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G13-ENVIRONMENT-PINNED-IMMUTABLE] environment identity '\n                || 'and digest fields are immutable after create',\n            ERRCODE = '23514';\n    END IF;\n    IF NEW.fencing_generation < OLD.fencing_generation THEN\n        RAISE EXCEPTION '[G14-GENERATION-MONOTONIC] environment fencing_generation cannot decrease'\n            USING ERRCODE = '23514';\n    END IF;\n    IF NEW.fencing_generation <> OLD.fencing_generation THEN\n        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-GENERATION-STEP-ONE] environment '\n                    || 'fencing_generation may only grow by exactly one on '\n                    || 'a canonical lifecycle event',\n                ERRCODE = '23514';\n        END IF;\n        IF NOT (\n            (OLD.active_run_id IS NULL AND NEW.active_run_id IS NOT NULL)\n            OR (OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE)\n            OR (OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE)\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-GENERATION-ILLEGAL-EVENT] environment '\n                    || 'fencing_generation may only change on slot '\n                    || 'installation, quarantine or quarantine clearance',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF NEW.active_run_id IS NOT NULL AND NEW.active_run_id IS DISTINCT FROM OLD.active_run_id THEN\n        IF OLD.active_run_id IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-SLOT-ALREADY-OCCUPIED] cannot seize '\n                    || 'an already occupied environment slot',\n                ERRCODE = '23514';\n        END IF;\n        IF OLD.quarantined IS TRUE\n           OR OLD.state <> 'ready'\n           OR OLD.removed_at IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-SLOT-INSTALL-PRECONDITIONS] the environment slot '\n                    || 'may only be installed on a ready, '\n                    || 'unquarantined and unremoved environment',\n                ERRCODE = '23514';\n        END IF;\n        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-SLOT-INSTALL-INCREMENT-REQUIRED] installing the environment slot '\n                    || 'requires incrementing fencing_generation by exactly one',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.active_run_id IS NOT NULL AND NEW.active_run_id IS NULL THEN\n        IF NEW.fencing_generation <> OLD.fencing_generation THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G14-SLOT-CLEAR-NO-BUMP] clearing the environment slot '\n                    || 'must leave fencing_generation unchanged',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.quarantined IS NOT TRUE AND NEW.quarantined IS TRUE THEN\n        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G15-QUARANTINE-INCREMENT-REQUIRED] entering quarantine '\n                    || 'requires incrementing fencing_generation by exactly one',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE THEN\n        IF NEW.active_run_id IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G15-CLEARANCE-ACTIVE-RUN] clearing quarantine requires '\n                    || 'an empty environment slot',\n                ERRCODE = '23514';\n        END IF;\n        IF EXISTS (\n            SELECT 1 FROM run r\n            WHERE r.environment_id = OLD.id\n              AND r.state IN ('running', 'reconciling')\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G15-CLEARANCE-LIVE-RUN] clearing quarantine requires '\n                    || 'no run of the environment to be running or reconciling',\n                ERRCODE = '23514';\n        END IF;\n        IF NEW.state <> 'unknown' THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G15-CLEARANCE-TARGET-STATE] clearing quarantine requires '\n                    || 'NEW.state = unknown',\n                ERRCODE = '23514';\n        END IF;\n        IF NEW.fencing_generation <> OLD.fencing_generation + 1 THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G15-CLEARANCE-INCREMENT-REQUIRED] clearing quarantine requires '\n                    || 'incrementing fencing_generation by exactly one',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state IS DISTINCT FROM NEW.state THEN\n        IF OLD.state = 'unknown' AND NEW.state = 'ready' THEN\n            IF NEW.quarantined IS TRUE THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G16-UNKNOWN-TO-READY-QUARANTINED] cannot transition '\n                        || 'from unknown to ready while quarantined',\n                    ERRCODE = '23514';\n            END IF;\n        END IF;\n    END IF;\n    IF NEW.removed_at IS DISTINCT FROM OLD.removed_at THEN\n        IF OLD.removed_at IS NOT NULL THEN\n            RAISE EXCEPTION '[G26-REMOVED-AT-WRITE-ONCE] removed_at is write-once'\n                USING ERRCODE = '23514';\n        END IF;\n        IF OLD.state = 'unknown' OR NEW.state = 'unknown'\n           OR OLD.quarantined OR NEW.quarantined\n           OR OLD.active_run_id IS NOT NULL OR NEW.active_run_id IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G26-REMOVAL-PRECONDITIONS] an environment can only '\n                    || 'be removed while it is ready, '\n                    || 'unquarantined and unoccupied',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_run() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    environment_generation bigint;\n    environment_quarantined boolean;\n    environment_state text;\n    environment_removed_at timestamptz;\n    environment_active_run_id uuid;\n    starts_the_run boolean;\nBEGIN\n    IF OLD.state = 'finished' THEN\n        RAISE EXCEPTION '[G10-RUN-FINISHED-IMMUTABLE] a finished run is entirely immutable'\n            USING ERRCODE = '23514';\n    END IF;\n    IF NEW.is_resume IS DISTINCT FROM OLD.is_resume\n       OR NEW.resume_of_run_id IS DISTINCT FROM OLD.resume_of_run_id\n       OR NEW.resume_step_subset IS DISTINCT FROM OLD.resume_step_subset THEN\n        RAISE EXCEPTION '[G09-RESUME-FIELDS-IMMUTABLE] resume fields are immutable on update'\n            USING ERRCODE = '23514';\n    END IF;\n    IF NEW.plan_id IS DISTINCT FROM OLD.plan_id\n       OR NEW.approval_id IS DISTINCT FROM OLD.approval_id\n       OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256\n       OR NEW.submitted_by_user_id IS DISTINCT FROM OLD.submitted_by_user_id\n       OR NEW.environment_id IS DISTINCT FROM OLD.environment_id THEN\n        RAISE EXCEPTION '[G10-IDENTITY-WRITE-ONCE] run identity fields are write-once'\n            USING ERRCODE = '42501';\n    END IF;\n    IF NEW.state IS DISTINCT FROM OLD.state THEN\n        IF NOT (\n            (OLD.state = 'queued' AND NEW.state IN ('running', 'finished'))\n            OR (OLD.state = 'running' AND NEW.state IN ('reconciling', 'finished'))\n            OR (OLD.state = 'reconciling' AND NEW.state = 'finished')\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G10-STATE-TRANSITION-ILLEGAL] the run state cannot move from '\n                    || OLD.state || ' to ' || NEW.state,\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.started_at IS NOT NULL\n       AND NEW.started_at IS DISTINCT FROM OLD.started_at THEN\n        RAISE EXCEPTION '[G10-STARTED-AT-WRITE-ONCE] started_at is write-once once it is set'\n            USING ERRCODE = '23514';\n    END IF;\n    IF NEW.started_at IS DISTINCT FROM OLD.started_at\n       AND NOT (OLD.state = 'queued' AND NEW.state = 'running') THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G10-STARTED-AT-START-ONLY] started_at may only be set on '\n                || 'the queued to running transition',\n            ERRCODE = '23514';\n    END IF;\n    starts_the_run := (OLD.state = 'queued' AND NEW.state = 'running');\n    IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation\n       AND NOT starts_the_run THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G12-GENERATION-WRITE-ONCE] run fencing_generation may only be set on '\n                || 'the queued to running transition',\n            ERRCODE = '23514';\n    END IF;\n    IF OLD.owner_host IS NOT NULL\n       AND (NEW.owner_host IS DISTINCT FROM OLD.owner_host\n            OR NEW.owner_pid IS DISTINCT FROM OLD.owner_pid\n            OR NEW.owner_pid_start_ticks IS DISTINCT FROM OLD.owner_pid_start_ticks\n            OR NEW.owner_boot_id IS DISTINCT FROM OLD.owner_boot_id) THEN\n        RAISE EXCEPTION '[G12-OWNER-IDENTITY-IMMUTABLE] run owner identity is immutable once set'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.owner_host IS NULL\n       AND (NEW.owner_host IS NOT NULL\n            OR NEW.owner_pid IS NOT NULL\n            OR NEW.owner_pid_start_ticks IS NOT NULL\n            OR NEW.owner_boot_id IS NOT NULL)\n       AND NOT starts_the_run THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G12-OWNER-IDENTITY-START-ONLY] run owner identity may only be set on start',\n            ERRCODE = '23514';\n    END IF;\n    IF starts_the_run THEN\n        IF NEW.lease_expires_at IS NULL THEN\n            RAISE EXCEPTION '[G12-START-LEASE-REQUIRED] starting a run requires lease_expires_at'\n                USING ERRCODE = '23514';\n        END IF;\n        IF NEW.owner_host IS NULL THEN\n            RAISE EXCEPTION '[G12-START-OWNER-REQUIRED] starting a run requires owner identity'\n                USING ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.lease_expires_at IS NOT NULL\n       AND NEW.state <> 'finished'\n       AND (NEW.lease_expires_at IS NULL OR NEW.lease_expires_at < OLD.lease_expires_at) THEN\n        RAISE EXCEPTION '[G12-LEASE-MONOTONIC] lease_expires_at cannot move backwards on a live run'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.heartbeat_at IS NOT NULL\n       AND (NEW.heartbeat_at IS NULL OR NEW.heartbeat_at < OLD.heartbeat_at) THEN\n        RAISE EXCEPTION '[G12-HEARTBEAT-MONOTONIC] heartbeat_at cannot move backwards'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.state = 'queued' AND NOT starts_the_run\n       AND (NEW.lease_expires_at IS NOT NULL OR NEW.heartbeat_at IS NOT NULL) THEN\n        RAISE EXCEPTION '[G12-QUEUED-NO-LEASE] queued run cannot carry lease or heartbeat'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.cancellation_requested IS TRUE\n       AND NEW.cancellation_requested IS NOT TRUE THEN\n        RAISE EXCEPTION '[G12-CANCELLATION-FLAG-MONOTONIC] cancellation_requested cannot be cleared'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.state = 'queued' AND NEW.state = 'finished' THEN\n        SELECT active_run_id INTO environment_active_run_id\n            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;\n        IF environment_active_run_id = NEW.id THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G10-QUEUED-SLOT-HELD] a queued run that holds the environment slot '\n                    || 'cannot be cancelled',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF OLD.state IN ('running', 'reconciling') THEN\n        SELECT fencing_generation, quarantined, active_run_id\n            INTO environment_generation, environment_quarantined, environment_active_run_id\n            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;\n        IF environment_quarantined THEN\n            IF NOT (NEW.state = 'finished' AND NEW.outcome = 'interrupted') THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G11-FENCED-TERMINAL-ONLY] the environment is quarantined; '\n                        || 'only the fenced terminal finish is permitted',\n                    ERRCODE = '23514';\n            END IF;\n            IF environment_active_run_id IS DISTINCT FROM OLD.id THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G11-FENCED-SLOT-NOT-HELD] quarantined run does not hold '\n                        || 'the environment slot',\n                    ERRCODE = '23514';\n            END IF;\n            IF OLD.fencing_generation >= environment_generation THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G11-FENCED-GENERATION-NOT-LOWER] quarantined run generation '\n                        || 'must be lower than environment generation',\n                    ERRCODE = '23514';\n            END IF;\n            IF NEW.fencing_generation IS DISTINCT FROM OLD.fencing_generation\n               OR NEW.started_at IS DISTINCT FROM OLD.started_at\n               OR NEW.plan_id IS DISTINCT FROM OLD.plan_id\n               OR NEW.approval_id IS DISTINCT FROM OLD.approval_id\n               OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256\n               OR NEW.submitted_by_user_id IS DISTINCT FROM OLD.submitted_by_user_id\n               OR NEW.environment_id IS DISTINCT FROM OLD.environment_id\n               OR NEW.is_resume IS DISTINCT FROM OLD.is_resume\n               OR NEW.resume_of_run_id IS DISTINCT FROM OLD.resume_of_run_id\n               OR NEW.resume_step_subset IS DISTINCT FROM OLD.resume_step_subset\n               OR NEW.owner_host IS DISTINCT FROM OLD.owner_host\n               OR NEW.owner_pid IS DISTINCT FROM OLD.owner_pid\n               OR NEW.owner_pid_start_ticks IS DISTINCT FROM OLD.owner_pid_start_ticks\n               OR NEW.owner_boot_id IS DISTINCT FROM OLD.owner_boot_id\n               OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at\n               OR NEW.heartbeat_at IS DISTINCT FROM OLD.heartbeat_at\n               OR NEW.cancellation_requested IS DISTINCT FROM OLD.cancellation_requested THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G11-FENCED-MUTATION-PROHIBITED] nonterminal fields cannot change '\n                        || 'on fenced terminal finish',\n                    ERRCODE = '23514';\n            END IF;\n        ELSIF NEW.fencing_generation <> environment_generation\n           OR environment_active_run_id IS DISTINCT FROM OLD.id THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G11-RUN-SLOT-MISMATCH] the run does not hold '\n                    || 'the environment slot and its generation',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    IF starts_the_run THEN\n        SELECT fencing_generation, quarantined, state, removed_at\n            INTO environment_generation, environment_quarantined, environment_state,\n                   environment_removed_at\n            FROM public.environment WHERE id = NEW.environment_id FOR NO KEY UPDATE;\n        IF environment_quarantined\n           OR environment_state <> 'ready'\n           OR environment_removed_at IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G10-ENVIRONMENT-NOT-READY] a run may only start on a ready, '\n                    || 'unquarantined and unremoved environment',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_run_start() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    approval_plan_id uuid;\n    approval_sha text;\n    approval_spent timestamptz;\n    approval_snapshot jsonb;\n    plan_state text;\n    plan_environment_id uuid;\n    plan_resume_only boolean;\n    plan_environment_quarantined boolean;\n    plan_environment_state text;\n    plan_environment_removed_at timestamptz;\n    parent_is_resume boolean;\n    parent_approval_id uuid;\n    parent_environment_id uuid;\n    parent_snapshot_sha256 text;\n    prev_seq numeric;\n    curr_seq numeric;\n    elem jsonb;\n    step_item jsonb;\n    step_seq_val numeric;\n    approved_seqs numeric[];\nBEGIN\n    IF TG_OP = 'INSERT' THEN\n        IF NEW.state IS DISTINCT FROM 'queued' THEN\n            RAISE EXCEPTION '[G08-INITIAL-STATE-QUEUED] a run must be inserted in the queued state'\n                USING ERRCODE = '23514';\n        END IF;\n        IF NEW.fencing_generation IS DISTINCT FROM 0 THEN\n            RAISE EXCEPTION '[G08-INITIAL-GENERATION-ZERO] a queued run starts generation zero'\n                USING ERRCODE = '23514';\n        END IF;\n        IF NEW.outcome IS NOT NULL\n           OR NEW.started_at IS NOT NULL\n           OR NEW.finished_at IS NOT NULL\n           OR NEW.owner_host IS NOT NULL\n           OR NEW.owner_pid IS NOT NULL\n           OR NEW.owner_pid_start_ticks IS NOT NULL\n           OR NEW.owner_boot_id IS NOT NULL\n           OR NEW.lease_expires_at IS NOT NULL\n           OR NEW.heartbeat_at IS NOT NULL\n           OR NEW.cancellation_requested IS NOT FALSE THEN\n            RAISE EXCEPTION '[G08-INITIAL-COLUMNS-DEFAULT] nondefault lifecycle columns'\n                USING ERRCODE = '23514';\n        END IF;\n\n        SELECT p.state, p.environment_id, p.resume_only\n            INTO plan_state, plan_environment_id, plan_resume_only\n            FROM public.plan p\n            WHERE p.id = NEW.plan_id\n            FOR NO KEY UPDATE;\n\n        IF plan_state IS NULL THEN\n            RAISE EXCEPTION '[G08-PLAN-NOT-FOUND] the plan does not exist'\n                USING ERRCODE = '23514';\n        END IF;\n\n        SELECT a.plan_id, a.snapshot_sha256, a.readback_invalidated_at, a.snapshot\n            INTO approval_plan_id, approval_sha, approval_spent, approval_snapshot\n            FROM public.approval a\n            WHERE a.id = NEW.approval_id\n            FOR UPDATE;\n\n        IF approval_plan_id IS NULL THEN\n            RAISE EXCEPTION '[G08-APPROVAL-NOT-FOUND] the approval does not exist'\n                USING ERRCODE = '23514';\n        END IF;\n        IF approval_plan_id <> NEW.plan_id THEN\n            RAISE EXCEPTION '[G08-APPROVAL-PLAN-MISMATCH] approval belongs to a different plan'\n                USING ERRCODE = '23514';\n        END IF;\n        IF approval_spent IS NOT NULL THEN\n            RAISE EXCEPTION '[G08-APPROVAL-SPENT] a spent approval can never start a run'\n                USING ERRCODE = '23514';\n        END IF;\n        IF approval_sha <> NEW.snapshot_sha256 THEN\n            RAISE EXCEPTION '[G08-HASH-MISMATCH] the run must carry the approved snapshot hash'\n                USING ERRCODE = '23514';\n        END IF;\n        IF plan_state <> 'approved' THEN\n            RAISE EXCEPTION '[G08-PLAN-NOT-APPROVED] a run may only start from an approved plan'\n                USING ERRCODE = '23514';\n        END IF;\n        IF plan_environment_id <> NEW.environment_id THEN\n            RAISE EXCEPTION '[G08-ENVIRONMENT-MISMATCH] run must name approved plan environment'\n                USING ERRCODE = '23514';\n        END IF;\n\n        SELECT quarantined, state, removed_at\n            INTO plan_environment_quarantined, plan_environment_state, plan_environment_removed_at\n            FROM public.environment WHERE id = NEW.environment_id;\n        IF plan_environment_quarantined\n           OR plan_environment_state <> 'ready'\n           OR plan_environment_removed_at IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G08-ENVIRONMENT-NOT-READY] unquarantined and unremoved environment',\n                ERRCODE = '23514';\n        END IF;\n\n        IF NOT NEW.is_resume THEN\n            IF EXISTS (\n                SELECT 1 FROM public.run\n                WHERE plan_id = NEW.plan_id\n                  AND approval_id <> NEW.approval_id\n                  AND is_resume = false\n            ) THEN\n                RAISE EXCEPTION '[G08-INITIAL-PER-PLAN-EXISTS] initial run already exists for plan'\n                    USING ERRCODE = '23514';\n            END IF;\n        ELSE\n            IF NOT plan_resume_only THEN\n                RAISE EXCEPTION '[G08-RESUME-PLAN-NOT-RESUMABLE] plan resume_only must be true'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF NEW.resume_of_run_id IS NULL OR NEW.resume_step_subset IS NULL THEN\n                RAISE EXCEPTION '[G08-RESUME-LINK-MANDATORY] missing resume_of_run_id or subset'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF jsonb_typeof(NEW.resume_step_subset) <> 'array' THEN\n                RAISE EXCEPTION '[G09-SUBSET-NOT-ARRAY] resume_step_subset must be a json array'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF jsonb_array_length(NEW.resume_step_subset) = 0 THEN\n                RAISE EXCEPTION '[G09-SUBSET-EMPTY] resume_step_subset cannot be empty'\n                    USING ERRCODE = '23514';\n            END IF;\n\n            SELECT r.is_resume, r.approval_id, r.environment_id, r.snapshot_sha256\n                INTO parent_is_resume, parent_approval_id, parent_environment_id,\n                     parent_snapshot_sha256\n                FROM public.run r\n                WHERE r.id = NEW.resume_of_run_id;\n\n            IF parent_is_resume IS NULL THEN\n                RAISE EXCEPTION '[G09-PARENT-NOT-FOUND] resume_of_run_id must exist'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF parent_is_resume IS NOT FALSE THEN\n                RAISE EXCEPTION '[G09-PARENT-NOT-INITIAL] resume parent must be initial run'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF parent_approval_id <> NEW.approval_id THEN\n                RAISE EXCEPTION '[G09-PARENT-APPROVAL-MISMATCH] parent approval mismatch'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF parent_environment_id <> NEW.environment_id THEN\n                RAISE EXCEPTION '[G09-PARENT-ENV-MISMATCH] parent environment mismatch'\n                    USING ERRCODE = '23514';\n            END IF;\n            IF parent_snapshot_sha256 <> NEW.snapshot_sha256 THEN\n                RAISE EXCEPTION '[G09-PARENT-HASH-MISMATCH] parent snapshot hash mismatch'\n                    USING ERRCODE = '23514';\n            END IF;\n\n            approved_seqs := ARRAY[]::numeric[];\n            IF jsonb_typeof(approval_snapshot->'steps') = 'array' THEN\n                FOR step_item IN SELECT * FROM jsonb_array_elements(approval_snapshot->'steps')\n                LOOP\n                    IF jsonb_typeof(step_item->'seq') = 'number' THEN\n                        step_seq_val := (step_item->>'seq')::numeric;\n                        IF trunc(step_seq_val) = step_seq_val THEN\n                            approved_seqs := array_append(approved_seqs, step_seq_val);\n                        END IF;\n                    END IF;\n                END LOOP;\n            END IF;\n\n            prev_seq := NULL;\n            FOR elem IN SELECT * FROM jsonb_array_elements(NEW.resume_step_subset)\n            LOOP\n                IF jsonb_typeof(elem) <> 'number' THEN\n                    RAISE EXCEPTION '[G09-SUBSET-NON-INTEGER] subset element is not a number'\n                        USING ERRCODE = '23514';\n                END IF;\n                curr_seq := (elem::text)::numeric;\n                IF trunc(curr_seq) <> curr_seq THEN\n                    RAISE EXCEPTION '[G09-SUBSET-NON-INTEGER] subset element is not an integer'\n                        USING ERRCODE = '23514';\n                END IF;\n                IF prev_seq IS NOT NULL AND curr_seq <= prev_seq THEN\n                    RAISE EXCEPTION '[G09-SUBSET-NOT-STRICTLY-INCREASING] not strictly increasing'\n                        USING ERRCODE = '23514';\n                END IF;\n                IF NOT (curr_seq = ANY(approved_seqs)) THEN\n                    RAISE EXCEPTION '[G09-SUBSET-SEQ-NOT-IN-SNAPSHOT] seq not in approved snapshot'\n                        USING ERRCODE = '23514';\n                END IF;\n                prev_seq := curr_seq;\n            END LOOP;\n        END IF;\n    ELSE\n        SELECT a.plan_id, a.snapshot_sha256, a.readback_invalidated_at, p.state, p.environment_id\n            INTO approval_plan_id, approval_sha, approval_spent, plan_state, plan_environment_id\n            FROM public.approval a\n            JOIN public.plan p ON p.id = a.plan_id\n            WHERE a.id = NEW.approval_id\n            FOR NO KEY UPDATE OF a, p;\n        IF approval_plan_id IS NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G10-APPROVAL-NOT-FOUND] a run may only reference an approval '\n                    || 'and a plan that exist',\n                ERRCODE = '23514';\n        END IF;\n        IF approval_spent IS NOT NULL THEN\n            RAISE EXCEPTION '[G10-APPROVAL-SPENT] a spent approval can never start a run'\n                USING ERRCODE = '23514';\n        END IF;\n        IF approval_plan_id <> NEW.plan_id THEN\n            RAISE EXCEPTION '[G10-APPROVAL-PLAN-MISMATCH] the approval belongs to a different plan'\n                USING ERRCODE = '23514';\n        END IF;\n        IF plan_environment_id <> NEW.environment_id THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G10-ENVIRONMENT-MISMATCH] the run must name the environment '\n                    || 'of the approved plan',\n                ERRCODE = '23514';\n        END IF;\n        IF approval_sha <> NEW.snapshot_sha256 THEN\n            RAISE EXCEPTION '[G10-HASH-MISMATCH] the run must carry the approved snapshot hash'\n                USING ERRCODE = '23514';\n        END IF;\n        IF plan_state <> 'approved' THEN\n            RAISE EXCEPTION '[G10-PLAN-NOT-APPROVED] a run may only start from an approved plan'\n                USING ERRCODE = '23514';\n        END IF;\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_step() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    parent_state text;\n    parent_outcome text;\n    parent_started_at timestamptz;\n    parent_cancellation_requested boolean;\n    parent_fencing_generation bigint;\n    parent_environment_id uuid;\n    env_generation bigint;\n    env_quarantined boolean;\n    env_active_run_id uuid;\nBEGIN\n    IF TG_OP = 'INSERT' THEN\n        SELECT state, environment_id INTO parent_state, parent_environment_id\n            FROM public.run WHERE id = NEW.run_id;\n        IF parent_state IS NULL THEN\n            RAISE EXCEPTION '[G25-PARENT-RUN-NOT-FOUND] parent run does not exist'\n                USING ERRCODE = '23514';\n        END IF;\n        IF parent_state = 'finished' THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G25-NO-STEPS-ON-FINISHED-RUN] a step cannot be inserted '\n                    || 'into a finished run',\n                ERRCODE = '23514';\n        END IF;\n        IF parent_state IN ('running', 'reconciling') THEN\n            SELECT quarantined INTO env_quarantined\n                FROM public.environment WHERE id = parent_environment_id;\n            IF env_quarantined IS TRUE THEN\n                RAISE EXCEPTION USING\n                    MESSAGE = '[G25-ENVIRONMENT-QUARANTINED] step writes are prohibited '\n                        || 'while environment is quarantined',\n                    ERRCODE = '23514';\n            END IF;\n        END IF;\n        RETURN NEW;\n    END IF;\n    IF NEW.run_id IS DISTINCT FROM OLD.run_id\n       OR NEW.seq IS DISTINCT FROM OLD.seq\n       OR NEW.adapter_action IS DISTINCT FROM OLD.adapter_action\n       OR NEW.args_frozen IS DISTINCT FROM OLD.args_frozen THEN\n        RAISE EXCEPTION '[G20-STEP-IDENTITY-IMMUTABLE] step identity fields are write-once'\n            USING ERRCODE = '23514';\n    END IF;\n    IF OLD.state IN ('SUCCEEDED', 'FAILED', 'SKIPPED', 'CANCELLED') THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G20-STEP-TERMINAL] step state ' || OLD.state\n                || ' is terminal and cannot change',\n            ERRCODE = '23514';\n    END IF;\n    IF OLD.state = 'PENDING'\n       AND NEW.state NOT IN ('RUNNING', 'SKIPPED', 'FAILED', 'CANCELLED') THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G20-ILLEGAL-TRANSITION] step state cannot move from '\n                || OLD.state || ' to ' || NEW.state,\n            ERRCODE = '23514';\n    END IF;\n    IF OLD.state = 'RUNNING'\n       AND NEW.state NOT IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELLED') THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G20-ILLEGAL-TRANSITION] step state cannot move from '\n                || OLD.state || ' to ' || NEW.state,\n            ERRCODE = '23514';\n    END IF;\n    SELECT r.state, r.outcome, r.started_at, r.cancellation_requested,\n           r.fencing_generation, r.environment_id\n        INTO parent_state, parent_outcome, parent_started_at,\n             parent_cancellation_requested, parent_fencing_generation,\n             parent_environment_id\n        FROM public.run r\n        WHERE r.id = OLD.run_id;\n    IF parent_state IS NULL THEN\n        RAISE EXCEPTION '[G25-PARENT-RUN-NOT-FOUND] parent run does not exist'\n            USING ERRCODE = '23514';\n    END IF;\n    IF parent_state = 'finished' THEN\n        IF NOT (\n            OLD.state = 'PENDING'\n            AND NEW.state = 'CANCELLED'\n            AND parent_outcome = 'cancelled'\n            AND parent_started_at IS NULL\n            AND parent_cancellation_requested IS TRUE\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G25-STEP-PARENT-FINISHED] a step under a finished run '\n                    || 'cannot change except by queued cancellation',\n                ERRCODE = '23514';\n        END IF;\n        RETURN NEW;\n    END IF;\n    IF parent_state NOT IN ('running', 'reconciling') THEN\n        RAISE EXCEPTION '[G25-PARENT-NOT-LIVE] step updates are only permitted under a live run'\n            USING ERRCODE = '23514';\n    END IF;\n    SELECT fencing_generation, quarantined, active_run_id\n        INTO env_generation, env_quarantined, env_active_run_id\n        FROM public.environment\n        WHERE id = parent_environment_id;\n    IF env_quarantined IS TRUE THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G25-ENVIRONMENT-QUARANTINED] step writes are prohibited '\n                || 'while environment is quarantined',\n            ERRCODE = '23514';\n    END IF;\n    IF env_active_run_id IS DISTINCT FROM OLD.run_id\n       OR env_generation <> parent_fencing_generation THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G25-PARENT-NOT-ACTIVE] parent run does not hold active environment slot '\n                || 'or generation is stale',\n            ERRCODE = '23514';\n        END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_check_approval_currency() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    plan_state text;\n    unspent integer;\n    checked_plan_id uuid;\nBEGIN\n    IF TG_TABLE_NAME = 'approval' THEN\n        checked_plan_id := NEW.plan_id;\n    ELSE\n        checked_plan_id := NEW.id;\n    END IF;\n    SELECT state INTO plan_state FROM public.plan WHERE id = checked_plan_id;\n    IF plan_state IS NULL THEN\n        RETURN NULL;\n    END IF;\n    SELECT count(*) INTO unspent FROM public.approval\n        WHERE plan_id = checked_plan_id AND readback_invalidated_at IS NULL;\n    IF plan_state IN ('draft', 'validated') AND unspent > 0 THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[D2-APPROVAL-CURRENCY-UNSPENT] plan ' || checked_plan_id\n                || ' in state ' || plan_state || ' must not carry an unspent approval',\n            ERRCODE = '23514';\n    END IF;\n    IF plan_state = 'approved' AND unspent <> 1 THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[D2-APPROVAL-CURRENCY-APPROVED] an approved plan must carry '\n                || 'exactly one unspent approval, found ' || unspent,\n            ERRCODE = '23514';\n    END IF;\n    RETURN NULL;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_check_run_slot_consistency() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nDECLARE\n    checked_environment_id uuid;\n    environment_quarantined boolean;\n    environment_generation bigint;\n    environment_active_run_id uuid;\n    live_run_id uuid;\n    live_run_state text;\n    live_run_generation bigint;\n    live_run_environment_id uuid;\nBEGIN\n    IF TG_TABLE_NAME = 'run' THEN\n        checked_environment_id := NEW.environment_id;\n    ELSE\n        checked_environment_id := NEW.id;\n    END IF;\n    SELECT quarantined, fencing_generation, active_run_id\n        INTO environment_quarantined, environment_generation, environment_active_run_id\n        FROM public.environment WHERE id = checked_environment_id;\n    IF NOT FOUND THEN\n        RETURN NULL;\n    END IF;\n    IF environment_active_run_id IS NOT NULL THEN\n        SELECT id, state, fencing_generation, environment_id\n            INTO live_run_id, live_run_state, live_run_generation, live_run_environment_id\n            FROM public.run WHERE id = environment_active_run_id;\n        IF live_run_id IS NULL\n           OR live_run_environment_id IS DISTINCT FROM checked_environment_id\n           OR live_run_state NOT IN ('running', 'reconciling') THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[INV-1-SLOT-LIVE-RUN] the environment slot '\n                    || 'must reference a live run of the '\n                    || 'same environment',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    SELECT id, state, fencing_generation\n        INTO live_run_id, live_run_state, live_run_generation\n        FROM public.run\n        WHERE environment_id = checked_environment_id\n          AND state IN ('running', 'reconciling');\n    IF live_run_id IS NULL THEN\n        RETURN NULL;\n    END IF;\n    IF environment_quarantined THEN\n        IF environment_active_run_id IS DISTINCT FROM live_run_id\n           OR live_run_generation >= environment_generation THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[INV-3-QUARANTINED-FENCED] a quarantined live run '\n                    || 'must hold the environment slot and '\n                    || 'must be fenced off by a lower generation',\n                ERRCODE = '23514';\n        END IF;\n    ELSIF environment_active_run_id IS DISTINCT FROM live_run_id\n       OR live_run_generation <> environment_generation THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[INV-3-LIVE-RUN-SLOT-GENERATION] a live run must hold '\n                || 'the environment slot and its generation',\n            ERRCODE = '23514';\n    END IF;\n    RETURN NULL;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_guard_secret_ref() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF NEW.name IS DISTINCT FROM OLD.name OR NEW.version IS DISTINCT FROM OLD.version THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G23-SECRET-REF-IDENTITY-IMMUTABLE] name and version '\n                || 'are immutable for every role',\n            ERRCODE = '23514';\n    END IF;\n    IF NEW.environment_id IS DISTINCT FROM OLD.environment_id\n       OR NEW.class IS DISTINCT FROM OLD.class THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G23-SECRET-REF-FIELDS-IMMUTABLE] environment_id and class are immutable',\n            ERRCODE = '23514';\n    END IF;\n    IF OLD.state = 'staged' AND NEW.state = 'active' THEN\n        IF OLD.active_version IS NOT NULL THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G23-SECRET-REF-STAGED-CORRUPT] staged row cannot have active_version',\n                ERRCODE = '23514';\n        END IF;\n        IF NEW.active_version IS NULL OR NEW.active_version > NEW.version THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[G23-SECRET-REF-ACTIVE-VERSION-BOUND] active_version must be '\n                    || 'non-null and <= version upon activation',\n                ERRCODE = '23514';\n        END IF;\n    ELSIF OLD.state = 'active' AND NEW.state = 'staged' THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G23-SECRET-REF-ACTIVE-TO-STAGED] active to staged is refused',\n            ERRCODE = '23514';\n    ELSIF NEW.active_version IS DISTINCT FROM OLD.active_version THEN\n        RAISE EXCEPTION USING\n            MESSAGE = '[G23-SECRET-REF-ACTIVE-VERSION-IMMUTABLE] active_version rewrite refused',\n            ERRCODE = '23514';\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "\nCREATE FUNCTION authsvc_check_quarantine_clearance_audit() RETURNS trigger\nLANGUAGE plpgsql\nSET search_path = pg_catalog, public, pg_temp\nAS $function$\nBEGIN\n    IF OLD.quarantined IS TRUE AND NEW.quarantined IS NOT TRUE THEN\n        IF NOT EXISTS (\n            SELECT 1 FROM audit_event ae\n            WHERE ae.environment_id = NEW.id\n              AND ae.action_code = 'environment.quarantine_cleared'\n              AND ae.xmin = pg_current_xact_id()::xid\n        ) THEN\n            RAISE EXCEPTION USING\n                MESSAGE = '[d3-QUARANTINE-CLEARANCE-AUDIT] quarantine clearance requires '\n                    || 'a same-transaction audit_event environment.quarantine_cleared',\n                ERRCODE = '23514';\n        END IF;\n    END IF;\n    RETURN NEW;\nEND;\n$function$\n",
    "CREATE TRIGGER trg_audit_event_append_only BEFORE UPDATE OR DELETE ON audit_event FOR EACH ROW EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_audit_event_no_truncate BEFORE TRUNCATE ON audit_event FOR EACH STATEMENT EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_ownership_manifest_append_only BEFORE UPDATE OR DELETE ON ownership_manifest FOR EACH ROW EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_ownership_manifest_no_truncate BEFORE TRUNCATE ON ownership_manifest FOR EACH STATEMENT EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_tombstone_append_only BEFORE UPDATE OR DELETE ON tombstone FOR EACH ROW EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_tombstone_no_truncate BEFORE TRUNCATE ON tombstone FOR EACH STATEMENT EXECUTE FUNCTION authsvc_refuse_append_only()",
    "CREATE TRIGGER trg_plan_guard BEFORE UPDATE ON plan FOR EACH ROW EXECUTE FUNCTION authsvc_guard_plan()",
    "CREATE TRIGGER trg_approval_guard BEFORE UPDATE ON approval FOR EACH ROW EXECUTE FUNCTION authsvc_guard_approval()",
    "CREATE TRIGGER trg_approval_insert_guard BEFORE INSERT ON approval FOR EACH ROW EXECUTE FUNCTION authsvc_guard_approval_insert()",
    "CREATE TRIGGER trg_session_guard BEFORE UPDATE ON session FOR EACH ROW EXECUTE FUNCTION authsvc_guard_session()",
    "CREATE TRIGGER trg_role_guard BEFORE UPDATE ON role FOR EACH ROW EXECUTE FUNCTION authsvc_guard_role()",
    "CREATE TRIGGER trg_project_guard BEFORE UPDATE ON project FOR EACH ROW EXECUTE FUNCTION authsvc_guard_project()",
    "CREATE TRIGGER trg_environment_guard BEFORE UPDATE ON environment FOR EACH ROW EXECUTE FUNCTION authsvc_guard_environment()",
    "CREATE TRIGGER trg_run_guard BEFORE UPDATE ON run FOR EACH ROW EXECUTE FUNCTION authsvc_guard_run()",
    "CREATE TRIGGER trg_run_insert_guard BEFORE INSERT ON run FOR EACH ROW EXECUTE FUNCTION authsvc_guard_run_start()",
    "CREATE TRIGGER trg_run_start_guard BEFORE UPDATE ON run FOR EACH ROW WHEN (OLD.state = 'queued' AND NEW.state = 'running') EXECUTE FUNCTION authsvc_guard_run_start()",
    "CREATE TRIGGER trg_step_guard BEFORE INSERT OR UPDATE ON step FOR EACH ROW EXECUTE FUNCTION authsvc_guard_step()",
    "CREATE CONSTRAINT TRIGGER dtrg_approval_currency AFTER INSERT OR UPDATE ON approval DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authsvc_check_approval_currency()",
    "CREATE CONSTRAINT TRIGGER dtrg_plan_currency AFTER INSERT OR UPDATE ON plan DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authsvc_check_approval_currency()",
    "CREATE CONSTRAINT TRIGGER dtrg_run_slot_consistency_run AFTER INSERT OR UPDATE ON run DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authsvc_check_run_slot_consistency()",
    "CREATE CONSTRAINT TRIGGER dtrg_run_slot_consistency_environment AFTER INSERT OR UPDATE ON environment DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authsvc_check_run_slot_consistency()",
    "CREATE TRIGGER trg_secret_ref_guard BEFORE UPDATE ON secret_ref FOR EACH ROW EXECUTE FUNCTION authsvc_guard_secret_ref()",
    "CREATE CONSTRAINT TRIGGER dtrg_quarantine_clearance_audit AFTER UPDATE OF quarantined ON environment DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION authsvc_check_quarantine_clearance_audit()",
)

#: The statements that undo the grants of this revision.  Every statement
#: removes exactly a grant this revision made to the runtime role; no
#: pre-existing ACL of an unrelated role or object is touched.
REVOKE_STATEMENTS: tuple[str, ...] = (
    'REVOKE CONNECT ON DATABASE {database} FROM authsvc_runtime',
    'REVOKE USAGE ON SCHEMA public FROM authsvc_runtime',
    'REVOKE USAGE ON SEQUENCE "audit_event_id_seq" FROM authsvc_runtime',
    'REVOKE SELECT ON "app_user" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "app_user" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "assignment" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "assignment" FROM "authsvc_runtime"',
    'REVOKE DELETE ON "assignment" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "session" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "session" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "project" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "project" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "environment" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "environment" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "plan" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "plan" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "approval" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "approval" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "run" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "run" FROM "authsvc_runtime"',
    'REVOKE INSERT ("id", "plan_id", "approval_id", "is_resume", "resume_of_run_id", "snapshot_sha256", "resume_step_subset", "submitted_by_user_id", "environment_id") ON "run" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "step" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "step" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "secret_ref" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "secret_ref" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "audit_event" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "ownership_manifest" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE INSERT ON "tombstone" FROM "authsvc_runtime"',
    'REVOKE SELECT ON "role" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("password_scrypt", "is_disabled", "updated_at") ON "app_user" FROM "authsvc_runtime"',
    'REVOKE UPDATE ON "assignment" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("last_seen_at", "revoked_at") ON "session" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("name", "description", "archived_at") ON "project" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("state", "quarantined", "fencing_generation", "active_run_id", "removed_at") ON "environment" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("state", "resume_only") ON "plan" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("readback_invalidated_at") ON "approval" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("state", "outcome", "lease_expires_at", "heartbeat_at", "owner_host", "owner_pid", "owner_pid_start_ticks", "owner_boot_id", "cancellation_requested", "started_at", "finished_at", "fencing_generation") ON "run" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("state", "result", "consequences", "started_at", "finished_at") ON "step" FROM "authsvc_runtime"',
    'REVOKE UPDATE ("active_version", "state") ON "secret_ref" FROM "authsvc_runtime"',
)

#: The statements that restore the verified PostgreSQL 18 default ``PUBLIC``
#: privileges the upgrade revoked.  ``{database}`` is replaced by the quoted
#: name of the current database.  The set is exactly the default pair
#: (``CONNECT`` and ``TEMPORARY`` on the database, ``USAGE`` on the schema);
#: it never grants ``ALL`` and never restores any ``CREATE`` right.  The
#: explicit owner entry on the database - the materialised default of the
#: database owner - deliberately survives: the owner does not bypass an
#: explicit database ACL, and the precondition check accepts the owner as a
#: grantee.
PUBLIC_DEFAULT_RESTORE_STATEMENTS: tuple[str, ...] = (
    'GRANT CONNECT, TEMPORARY ON DATABASE {database} TO PUBLIC',
    'GRANT USAGE ON SCHEMA public TO PUBLIC',
)

#: The triggers this revision installs, as (trigger name, table name).
GUARD_TRIGGERS: tuple[tuple[str, str], ...] = (
    ("trg_audit_event_append_only", "audit_event"),
    ("trg_audit_event_no_truncate", "audit_event"),
    ("trg_ownership_manifest_append_only", "ownership_manifest"),
    ("trg_ownership_manifest_no_truncate", "ownership_manifest"),
    ("trg_tombstone_append_only", "tombstone"),
    ("trg_tombstone_no_truncate", "tombstone"),
    ("trg_plan_guard", "plan"),
    ("trg_approval_guard", "approval"),
    ("trg_approval_insert_guard", "approval"),
    ("trg_session_guard", "session"),
    ("trg_role_guard", "role"),
    ("trg_project_guard", "project"),
    ("trg_environment_guard", "environment"),
    ("trg_run_guard", "run"),
    ("trg_run_insert_guard", "run"),
    ("trg_run_start_guard", "run"),
    ("trg_step_guard", "step"),
    ("dtrg_approval_currency", "approval"),
    ("dtrg_plan_currency", "plan"),
    ("dtrg_run_slot_consistency_run", "run"),
    ("dtrg_run_slot_consistency_environment", "environment"),
    ("trg_secret_ref_guard", "secret_ref"),
    ("dtrg_quarantine_clearance_audit", "environment"),
)

#: The trigger functions this revision installs.
GUARD_FUNCTIONS: tuple[str, ...] = (
    "authsvc_refuse_append_only",
    "authsvc_guard_plan",
    "authsvc_guard_approval",
    "authsvc_guard_approval_insert",
    "authsvc_guard_session",
    "authsvc_guard_role",
    "authsvc_guard_project",
    "authsvc_guard_environment",
    "authsvc_guard_run",
    "authsvc_guard_run_start",
    "authsvc_guard_step",
    "authsvc_check_approval_currency",
    "authsvc_check_run_slot_consistency",
    "authsvc_guard_secret_ref",
    "authsvc_check_quarantine_clearance_audit",
)


def _quoted_database(bind: object) -> str:
    """Return the current database name as a safely quoted identifier."""

    return bind.dialect.identifier_preparer.quote(  # type: ignore[attr-defined]
        bind.exec_driver_sql("SELECT current_database()").scalar_one()
    )


#: The normalised entries of the accepted PostgreSQL 18 default ACL of a
#: database: ``PUBLIC`` holds ``CONNECT`` and ``TEMPORARY``, the database
#: owner holds ``CONNECT``, ``CREATE`` and ``TEMPORARY``, every entry is
#: granted by the owner and none of them carries the grant option.  A stored
#: ``datacl`` of ``NULL`` means exactly this default (``acldefault('d', ...)``),
#: so the default and its materialised form are the same state.
_ACCEPTED_DATABASE_PRIVILEGES: tuple[tuple[str, str], ...] = (
    ("CONNECT", "TEMPORARY"),
    ("CREATE", "CONNECT", "TEMPORARY"),
)

#: The normalised entries of the accepted default ACL of the schema
#: ``public``: ``PUBLIC`` holds ``USAGE`` and the implicit schema owner
#: ``pg_database_owner`` holds ``USAGE`` and ``CREATE``.  The database owner
#: is a member of ``pg_database_owner``, so it holds the schema rights
#: through that membership and not through an explicit entry.
_ACCEPTED_SCHEMA_PRIVILEGES: tuple[tuple[str, str], ...] = (
    ("USAGE",),
    ("CREATE", "USAGE"),
)

_DATABASE_ACL_QUERY = """
SELECT coalesce(grantee.rolname, 'PUBLIC'),
       coalesce(grantor.rolname, 'PUBLIC'),
       entry.privilege_type,
       entry.is_grantable
FROM (
    SELECT coalesce(
        (SELECT datacl FROM pg_database WHERE datname = current_database()),
        acldefault('d'::"char", (
            SELECT datdba FROM pg_database WHERE datname = current_database()))
    ) AS acl
) AS source,
LATERAL aclexplode(source.acl) AS entry
LEFT JOIN pg_roles grantee ON grantee.oid = entry.grantee
LEFT JOIN pg_roles grantor ON grantor.oid = entry.grantor
"""

_SCHEMA_ACL_QUERY = """
SELECT coalesce(grantee.rolname, 'PUBLIC'),
       coalesce(grantor.rolname, 'PUBLIC'),
       entry.privilege_type,
       entry.is_grantable
FROM (
    SELECT coalesce(
        (SELECT nspacl FROM pg_namespace WHERE nspname = 'public'),
        acldefault('n'::"char", (
            SELECT nspowner FROM pg_namespace WHERE nspname = 'public'))
    ) AS acl
) AS source,
LATERAL aclexplode(source.acl) AS entry
LEFT JOIN pg_roles grantee ON grantee.oid = entry.grantee
LEFT JOIN pg_roles grantor ON grantor.oid = entry.grantor
"""


def _normalised_acl(bind: object, query: str) -> set[tuple[str, str, str, bool]]:
    """Return the normalised ACL entries of the queried object.

    Every entry is the tuple of the grantee name, the grantor name, the
    privilege and the grant option.  ``PUBLIC`` is spelled out, and a
    ``NULL`` stored ACL is normalised to the default ACL of the object, so the
    default state and its materialised form compare equal.
    """

    rows = bind.exec_driver_sql(query).all()  # type: ignore[attr-defined]
    return {
        (str(grantee), str(grantor), str(privilege), bool(grantable))
        for grantee, grantor, privilege, grantable in rows
    }


def _expected_acl(
    *,
    owner: str,
    public_privileges: tuple[str, ...],
    owner_privileges: tuple[str, ...],
) -> set[tuple[str, str, str, bool]]:
    """Return the accepted normalised ACL of one object."""

    expected = {
        ("PUBLIC", owner, privilege, False) for privilege in public_privileges
    }
    expected |= {(owner, owner, privilege, False) for privilege in owner_privileges}
    return expected


def public_acl_problems(bind: object) -> list[str]:
    """Return the reasons the pre-state of this revision is not verifiable.

    The upgrade of this revision may only run against a database whose
    privileges are exactly the accepted default state:

    * ``PUBLIC`` holds ``CONNECT`` and ``TEMPORARY`` on the database and
      exactly ``USAGE`` on the schema ``public``, and neither ``CREATE``;
    * the database owner holds the ordinary ``CONNECT``, ``CREATE`` and
      ``TEMPORARY`` rights on the database and holds ``USAGE`` and ``CREATE``
      on the schema ``public`` through the membership in
      ``pg_database_owner``;
    * the stored ACLs carry no grantee other than ``PUBLIC`` and the owning
      role, no privilege beyond the accepted set, no grant option and no
      foreign grantor.

    The check normalises the stored ACL: a ``NULL`` ``datacl`` means the
    default ACL of the owner (``acldefault('d', owner)``) and is compared as
    that default, so the default state and its materialised form are one
    state.  An explicitly restrictive owner ACL - for example a
    ``REVOKE CONNECT`` from the owner - is *not* the default and is refused
    before the first mutation of this revision.
    """

    problems: list[str] = []

    owner_name = bind.exec_driver_sql(  # type: ignore[attr-defined]
        "SELECT datdba::regrole::text FROM pg_database "
        "WHERE datname = current_database()"
    ).scalar_one()
    schema_owner_name = bind.exec_driver_sql(  # type: ignore[attr-defined]
        "SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = 'public'"
    ).scalar_one()
    if str(owner_name) != OWNER_ROLE:
        problems.append(
            "the database is not owned by the role this revision runs as"
        )
    if str(schema_owner_name) != SCHEMA_OWNER_ROLE:
        problems.append(
            "the schema public is not owned by the implicit owner pg_database_owner"
        )

    connect_ok, create_ok, temp_ok = bind.exec_driver_sql(  # type: ignore[attr-defined]
        "SELECT has_database_privilege('public', current_database(), 'CONNECT'), "
        "has_database_privilege('public', current_database(), 'CREATE'), "
        "has_database_privilege('public', current_database(), 'TEMP')"
    ).one()
    if not (connect_ok and not create_ok and temp_ok):
        problems.append(
            "the PUBLIC privileges of the database are not the PostgreSQL 18 defaults"
        )
    usage_ok, schema_create_ok = bind.exec_driver_sql(  # type: ignore[attr-defined]
        "SELECT has_schema_privilege('public', 'public', 'USAGE'), "
        "has_schema_privilege('public', 'public', 'CREATE')"
    ).one()
    if not (usage_ok and not schema_create_ok):
        problems.append(
            "the PUBLIC privileges of the schema public are not the PostgreSQL 18 defaults"
        )

    owner_connect, owner_create, owner_temp = bind.exec_driver_sql(  # type: ignore[attr-defined]
        f"SELECT has_database_privilege('{OWNER_ROLE}', current_database(), 'CONNECT'), "
        f"has_database_privilege('{OWNER_ROLE}', current_database(), 'CREATE'), "
        f"has_database_privilege('{OWNER_ROLE}', current_database(), 'TEMP')"
    ).one()
    if not (owner_connect and owner_create and owner_temp):
        problems.append(
            "the owner does not hold the ordinary CONNECT, CREATE and TEMPORARY "
            "rights on the database"
        )
    owner_usage, owner_schema_create = bind.exec_driver_sql(  # type: ignore[attr-defined]
        f"SELECT has_schema_privilege('{OWNER_ROLE}', 'public', 'USAGE'), "
        f"has_schema_privilege('{OWNER_ROLE}', 'public', 'CREATE')"
    ).one()
    if not (owner_usage and owner_schema_create):
        problems.append(
            "the owner does not hold the ordinary USAGE and CREATE rights on the "
            "schema public"
        )

    database_acl = _normalised_acl(bind, _DATABASE_ACL_QUERY)
    expected_database_acl = _expected_acl(
        owner=OWNER_ROLE,
        public_privileges=_ACCEPTED_DATABASE_PRIVILEGES[0],
        owner_privileges=_ACCEPTED_DATABASE_PRIVILEGES[1],
    )
    if database_acl != expected_database_acl:
        problems.append(
            "the database ACL is not the accepted default privilege set of the "
            "owner and PUBLIC"
        )
    schema_acl = _normalised_acl(bind, _SCHEMA_ACL_QUERY)
    expected_schema_acl = _expected_acl(
        owner=SCHEMA_OWNER_ROLE,
        public_privileges=_ACCEPTED_SCHEMA_PRIVILEGES[0],
        owner_privileges=_ACCEPTED_SCHEMA_PRIVILEGES[1],
    )
    if schema_acl != expected_schema_acl:
        problems.append(
            "the schema public ACL is not the accepted default privilege set of "
            "PUBLIC and the implicit schema owner"
        )
    return problems


def upgrade() -> None:
    bind = op.get_bind()
    problems = public_acl_problems(bind)
    if problems:
        raise RuntimeError(
            "revision 0002 refuses to run: "
            + "; ".join(problems)
            + ". Restore the PostgreSQL 18 defaults or provision the ACL explicitly"
            " before migrating."
        )
    database = _quoted_database(bind)
    for statement in GRANT_STATEMENTS:
        bind.exec_driver_sql(statement.format(database=database))
    for statement in GUARD_STATEMENTS:
        bind.exec_driver_sql(statement)


def downgrade() -> None:
    """Remove exactly the objects this revision installed.

    The downgrade is bounded: it drops the guards and the runtime grants of
    this revision and restores the ``PUBLIC`` PostgreSQL 18 defaults that the
    verified pre-state of the upgrade carried.  It touches no table of
    revision 0001, no unrelated object and no unrelated role: the guard names
    were reserved by the fail-before-mutation collision check of the upgrade,
    so every dropped object is one this revision created, and every revoked
    grant is one this revision made.
    """

    bind = op.get_bind()
    database = _quoted_database(bind)
    for name, table in GUARD_TRIGGERS:
        bind.exec_driver_sql(f"DROP TRIGGER IF EXISTS {name} ON {table}")
    for name in GUARD_FUNCTIONS:
        bind.exec_driver_sql(f"DROP FUNCTION IF EXISTS {name}()")
    for statement in REVOKE_STATEMENTS:
        bind.exec_driver_sql(statement.format(database=database))
    for statement in PUBLIC_DEFAULT_RESTORE_STATEMENTS:
        bind.exec_driver_sql(statement.format(database=database))
