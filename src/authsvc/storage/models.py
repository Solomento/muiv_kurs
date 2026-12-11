"""SQLAlchemy ORM models for all domain tables in authsvc storage.

Single responsibility: define complete declarative metadata models corresponding to the
database schema of the migrations (excluding alembic_version).
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from authsvc.core.ids import new_env_id
from authsvc.storage.base import Base
from authsvc.storage.ids import new_storage_id

__all__ = [
    "AppUser",
    "Approval",
    "Assignment",
    "AuditEvent",
    "Environment",
    "OwnershipManifest",
    "Plan",
    "Project",
    "Role",
    "Run",
    "SecretRef",
    "Session",
    "Step",
    "Tombstone",
]


class AppUser(Base):
    """User account model."""

    __tablename__ = "app_user"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    username: Mapped[str] = mapped_column(Text, nullable=False)
    password_scrypt: Mapped[str] = mapped_column(Text, nullable=False)
    is_disabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("username", name="uq_app_user_username"),
        CheckConstraint("updated_at >= created_at", name="ck_app_user_times"),
        Index("ix_app_user_username_disabled", "username", "is_disabled"),
    )


class Role(Base):
    """Role definition model."""

    __tablename__ = "role"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, autoincrement=False)
    code: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        UniqueConstraint("code", name="uq_role_code"),
        CheckConstraint("code IN ('administrator','operator','observer')", name="ck_role_code"),
    )


class Assignment(Base):
    """Role assignment model."""

    __tablename__ = "assignment"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_assignment_app_user", ondelete="CASCADE"),
        nullable=False,
    )
    role_id: Mapped[int] = mapped_column(
        SmallInteger,
        ForeignKey("role.id", name="fk_assignment_role", ondelete="RESTRICT"),
        nullable=False,
    )
    scope_type: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", name="fk_assignment_project", ondelete="CASCADE"),
        nullable=True,
    )
    environment_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_assignment_environment", ondelete="CASCADE"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "scope_type IN ('all','project','environment')",
            name="ck_assignment_scope_type",
        ),
        CheckConstraint(
            "((scope_type='all' AND project_id IS NULL AND environment_id IS NULL) OR "
            "(scope_type='project' AND project_id IS NOT NULL AND environment_id IS NULL) OR "
            "(scope_type='environment' AND project_id IS NOT NULL AND environment_id IS NOT NULL))",
            name="ck_assignment_scope",
        ),
        UniqueConstraint(
            "user_id",
            "role_id",
            "scope_type",
            "project_id",
            "environment_id",
            name="uq_assignment_scope",
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_assignment_user", "user_id"),
        Index("ix_assignment_project", "project_id"),
        Index("ix_assignment_environment", "environment_id"),
    )


class Session(Base):
    """User session model."""

    __tablename__ = "session"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False)
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_session_app_user", ondelete="CASCADE"),
        nullable=False,
    )
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_session_token_hash"),
        CheckConstraint(
            "expires_at > issued_at AND last_seen_at >= issued_at",
            name="ck_session_times",
        ),
        CheckConstraint("revoked_at IS NULL OR revoked_at >= issued_at", name="ck_session_revoked"),
        Index(
            "ix_session_user_live",
            "user_id",
            "expires_at",
            postgresql_where="revoked_at IS NULL",
        ),
    )


class Project(Base):
    """Project model."""

    __tablename__ = "project"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "archived_at IS NULL OR archived_at >= created_at",
            name="ck_project_archived",
        ),
        Index("ix_project_name", "name"),
    )


class Environment(Base):
    """Deployment environment model."""

    __tablename__ = "environment"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=new_env_id)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", name="fk_environment_project", ondelete="RESTRICT"),
        nullable=False,
    )
    iam_version: Mapped[str] = mapped_column(Text, nullable=False)
    pg_major: Mapped[int] = mapped_column(Integer, nullable=False)
    iam_digest: Mapped[str] = mapped_column(Text, nullable=False)
    pg_digest: Mapped[str] = mapped_column(Text, nullable=False)
    amd64_manifest_digests: Mapped[dict] = mapped_column(JSONB, nullable=False)
    stand_dir: Mapped[str] = mapped_column(Text, nullable=False)
    compose_project_name: Mapped[str] = mapped_column(Text, nullable=False)
    ports: Mapped[dict] = mapped_column(JSONB, nullable=False)
    container_env: Mapped[dict] = mapped_column(JSONB, nullable=False)
    state: Mapped[str] = mapped_column(
        Text, nullable=False, default="unknown", server_default=text("'unknown'")
    )
    quarantined: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    fencing_generation: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    active_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "run.id",
            name="fk_environment_run",
            ondelete="RESTRICT",
            use_alter=True,
        ),
        nullable=True,
    )
    daemon_id: Mapped[str] = mapped_column(Text, nullable=False)
    daemon_root_dir: Mapped[str] = mapped_column(Text, nullable=False)
    docker_context: Mapped[str] = mapped_column(Text, nullable=False)
    daemon_rootless: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("installation_id", name="uq_environment_installation"),
        CheckConstraint("state IN ('ready','unknown')", name="ck_environment_state"),
        CheckConstraint("fencing_generation >= 0", name="ck_environment_fencing"),
        CheckConstraint(
            "removed_at IS NULL OR removed_at >= created_at",
            name="ck_environment_removed",
        ),
        CheckConstraint(
            "jsonb_typeof(amd64_manifest_digests) = 'object' AND "
            "amd64_manifest_digests <> '{}'::jsonb AND "
            "jsonb_typeof(ports) = 'object' AND "
            "jsonb_typeof(container_env) = 'object'",
            name="ck_environment_json",
        ),
        CheckConstraint(
            "iam_digest ~ '^sha256:[0-9a-f]{64}$' AND pg_digest ~ '^sha256:[0-9a-f]{64}$'",
            name="ck_environment_digests",
        ),
        CheckConstraint(
            "(ports - ARRAY['keycloak_http','keycloak_https','postgres']) = '{}'::jsonb AND "
            "ports ?& ARRAY['keycloak_http','postgres'] AND "
            "(CASE WHEN jsonb_typeof(ports->'keycloak_http') = 'number' THEN "
            "(ports->>'keycloak_http')::numeric = trunc((ports->>'keycloak_http')::numeric) AND "
            "(ports->>'keycloak_http')::numeric BETWEEN 1 AND 65535 ELSE false END) AND "
            "(CASE WHEN jsonb_typeof(ports->'postgres') = 'number' THEN "
            "(ports->>'postgres')::numeric = trunc((ports->>'postgres')::numeric) AND "
            "(ports->>'postgres')::numeric BETWEEN 1 AND 65535 ELSE false END) AND "
            "(NOT (ports ? 'keycloak_https') OR (CASE WHEN "
            "jsonb_typeof(ports->'keycloak_https') = 'number' THEN "
            "(ports->>'keycloak_https')::numeric = "
            "trunc((ports->>'keycloak_https')::numeric) AND "
            "(ports->>'keycloak_https')::numeric BETWEEN 1 AND 65535 ELSE false END))",
            name="ck_environment_ports",
        ),
        CheckConstraint(
            "(container_env - ARRAY['KC_HEALTH_ENABLED','KC_HTTP_ENABLED',"
            "'KC_HOSTNAME','PG_MAX_CONNECTIONS']) = '{}'::jsonb AND "
            "(NOT (container_env ? 'KC_HEALTH_ENABLED') OR "
            "jsonb_typeof(container_env->'KC_HEALTH_ENABLED') = 'boolean') AND "
            "(NOT (container_env ? 'KC_HTTP_ENABLED') OR "
            "jsonb_typeof(container_env->'KC_HTTP_ENABLED') = 'boolean') AND "
            "(NOT (container_env ? 'KC_HOSTNAME') OR "
            "(jsonb_typeof(container_env->'KC_HOSTNAME') = 'string' AND "
            "(container_env->>'KC_HOSTNAME') ~ '^[A-Za-z0-9.-]{1,253}$')) AND "
            "(NOT (container_env ? 'PG_MAX_CONNECTIONS') OR (CASE WHEN "
            "jsonb_typeof(container_env->'PG_MAX_CONNECTIONS') = 'number' THEN "
            "(container_env->>'PG_MAX_CONNECTIONS')::numeric = "
            "trunc((container_env->>'PG_MAX_CONNECTIONS')::numeric) AND "
            "(container_env->>'PG_MAX_CONNECTIONS')::numeric BETWEEN 1 AND 10000 "
            "ELSE false END))",
            name="ck_environment_container_env",
        ),
        Index("ix_environment_project_state", "project_id", "state"),
        Index(
            "ix_environment_active_run",
            "active_run_id",
            postgresql_where="active_run_id IS NOT NULL",
        ),
        Index("ix_environment_quarantined", "id", postgresql_where="quarantined"),
    )


class OwnershipManifest(Base):
    """Ownership manifest model."""

    __tablename__ = "ownership_manifest"

    env_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey(
            "environment.id",
            name="fk_ownership_manifest_environment",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    compose_project: Mapped[str] = mapped_column(Text, nullable=False)
    daemon_id: Mapped[str] = mapped_column(Text, nullable=False)
    daemon_root_dir: Mapped[str] = mapped_column(Text, nullable=False)
    docker_context: Mapped[str] = mapped_column(Text, nullable=False)
    daemon_rootless: Mapped[bool] = mapped_column(Boolean, nullable=False)
    resources: Mapped[dict] = mapped_column(JSONB, nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint("env_id", "captured_at", name="pk_ownership_manifest"),
        CheckConstraint("jsonb_typeof(resources)='object'", name="ck_ownership_manifest_resources"),
        Index("ix_ownership_manifest_env_time", "env_id", text("captured_at DESC")),
    )


class Tombstone(Base):
    """Environment tombstone model."""

    __tablename__ = "tombstone"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    environment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_tombstone_environment", ondelete="RESTRICT"),
        nullable=False,
    )
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    resources: Mapped[dict] = mapped_column(JSONB, nullable=False)
    volumes_kept: Mapped[dict] = mapped_column(JSONB, nullable=False)
    origin: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "jsonb_typeof(resources)='object' AND "
            "jsonb_typeof(volumes_kept)='object' AND "
            "jsonb_typeof(origin)='object'",
            name="ck_tombstone_json",
        ),
        UniqueConstraint("installation_id", name="uq_tombstone_installation"),
        Index("ix_tombstone_installation", "installation_id"),
    )


class Plan(Base):
    """Execution plan model."""

    __tablename__ = "plan"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    environment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_plan_environment", ondelete="RESTRICT"),
        nullable=False,
    )
    author_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_plan_app_user", ondelete="RESTRICT"),
        nullable=False,
    )
    template_version: Mapped[str] = mapped_column(Text, nullable=False)
    steps: Mapped[list] = mapped_column(JSONB, nullable=False)
    state: Mapped[str] = mapped_column(
        Text, nullable=False, default="draft", server_default=text("'draft'")
    )
    resume_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "state IN ('draft','validated','approved','rejected','completed','superseded')",
            name="ck_plan_state",
        ),
        CheckConstraint(
            "jsonb_typeof(steps)='array' AND jsonb_array_length(steps) > 0",
            name="ck_plan_steps",
        ),
        Index(
            "ux_plan_approved_per_env",
            "environment_id",
            unique=True,
            postgresql_where="state = 'approved'",
        ),
        Index("ix_plan_env_state", "environment_id", "state"),
        Index("ix_plan_author", "author_id", text("created_at DESC")),
    )


class Approval(Base):
    """Plan approval model."""

    __tablename__ = "approval"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    plan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("plan.id", name="fk_approval_plan", ondelete="RESTRICT"),
        nullable=False,
    )
    approver_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_approval_app_user", ondelete="RESTRICT"),
        nullable=False,
    )
    snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    snapshot_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    state_fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    readback_invalidated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint("snapshot_sha256 ~ '^[0-9a-f]{64}$'", name="ck_approval_snapshot_sha256"),
        CheckConstraint(
            "readback_invalidated_at IS NULL OR readback_invalidated_at >= decided_at",
            name="ck_approval_readback",
        ),
        Index("ix_approval_plan", "plan_id", text("decided_at DESC")),
    )


class Run(Base):
    """Execution run model."""

    __tablename__ = "run"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    plan_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("plan.id", name="fk_run_plan", ondelete="RESTRICT"),
        nullable=False,
    )
    approval_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("approval.id", name="fk_run_approval", ondelete="RESTRICT"),
        nullable=False,
    )
    is_resume: Mapped[bool] = mapped_column(Boolean, nullable=False)
    resume_of_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("run.id", name="fk_run_run", ondelete="RESTRICT"),
        nullable=True,
    )
    snapshot_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    # none_as_null: a Python None must reach the database as SQL NULL, not as the JSON
    # value 'null'. ck_run_resume_link ties is_resume to "resume_step_subset IS NOT NULL",
    # so a JSON 'null' would make an initial run impossible to insert.
    resume_step_subset: Mapped[list | dict | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    submitted_by_user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_run_app_user", ondelete="RESTRICT"),
        nullable=False,
    )
    environment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_run_environment", ondelete="RESTRICT"),
        nullable=False,
    )
    state: Mapped[str] = mapped_column(
        Text, nullable=False, default="queued", server_default=text("'queued'")
    )
    outcome: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fencing_generation: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    owner_host: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    owner_pid_start_ticks: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    owner_boot_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    cancellation_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "state IN ('queued','running','reconciling','finished')", name="ck_run_state"
        ),
        CheckConstraint(
            "outcome IS NULL OR outcome IN ('succeeded','failed','cancelled',"
            "'interrupted','partially_applied')",
            name="ck_run_outcome",
        ),
        CheckConstraint(
            "(state = 'finished') = (outcome IS NOT NULL)",
            name="ck_run_outcome_iff_finished",
        ),
        CheckConstraint(
            "(state = 'finished') = (finished_at IS NOT NULL)",
            name="ck_run_finished_at_iff_finished",
        ),
        CheckConstraint(
            "((state IN ('running','reconciling') AND started_at IS NOT NULL) OR "
            "(state = 'queued' AND started_at IS NULL) OR "
            "(state = 'finished' AND (started_at IS NOT NULL OR outcome = 'cancelled')))",
            name="ck_run_started_consistency",
        ),
        CheckConstraint(
            "is_resume = (resume_of_run_id IS NOT NULL) AND "
            "is_resume = (resume_step_subset IS NOT NULL)",
            name="ck_run_resume_link",
        ),
        CheckConstraint("snapshot_sha256 ~ '^[0-9a-f]{64}$'", name="ck_run_hash"),
        CheckConstraint("fencing_generation >= 0", name="ck_run_fencing"),
        CheckConstraint(
            "((owner_host IS NULL AND owner_pid IS NULL AND "
            "owner_pid_start_ticks IS NULL AND owner_boot_id IS NULL) OR "
            "(owner_host IS NOT NULL AND owner_pid IS NOT NULL AND "
            "owner_pid_start_ticks IS NOT NULL AND owner_boot_id IS NOT NULL))",
            name="ck_run_identity",
        ),
        CheckConstraint("finished_at IS NULL OR finished_at >= started_at", name="ck_run_times"),
        Index(
            "ux_run_active_per_env",
            "environment_id",
            unique=True,
            postgresql_where="state IN ('running','reconciling')",
        ),
        Index(
            "ux_run_initial_per_approval",
            "approval_id",
            unique=True,
            postgresql_where="is_resume = false",
        ),
        Index(
            "ux_run_initial_per_plan",
            "plan_id",
            unique=True,
            postgresql_where="is_resume = false",
        ),
        Index("ix_run_plan", "plan_id"),
        Index("ix_run_resume_chain", "resume_of_run_id"),
        Index(
            "ix_run_submitter",
            "submitted_by_user_id",
            text("started_at DESC NULLS FIRST"),
        ),
    )


class Step(Base):
    """Execution step model."""

    __tablename__ = "step"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("run.id", name="fk_step_run", ondelete="CASCADE"),
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    adapter_action: Mapped[str] = mapped_column(Text, nullable=False)
    args_frozen: Mapped[dict] = mapped_column(JSONB, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False)
    # none_as_null: None means "no result recorded yet" and must be SQL NULL. A JSON
    # 'null' would be indistinguishable from a recorded empty result downstream.
    result: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True), nullable=True)
    consequences: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("run_id", "seq", name="uq_step_run_seq"),
        CheckConstraint("seq >= 0", name="ck_step_seq"),
        CheckConstraint(
            "state IN ('PENDING','RUNNING','SUCCEEDED','FAILED','SKIPPED','CANCELLED')",
            name="ck_step_state",
        ),
        CheckConstraint("jsonb_typeof(args_frozen)='object'", name="ck_step_json"),
        CheckConstraint(
            "finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at",
            name="ck_step_times",
        ),
        Index("ix_step_run_state", "run_id", "state"),
    )


class AuditEvent(Base):
    """Audit event model."""

    __tablename__ = "audit_event"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app_user.id", name="fk_audit_event_app_user", ondelete="RESTRICT"),
        nullable=True,
    )
    actor_role: Mapped[str] = mapped_column(Text, nullable=False)
    action_code: Mapped[str] = mapped_column(Text, nullable=False)
    target_type: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    project_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("project.id", name="fk_audit_event_project", ondelete="RESTRICT"),
        nullable=True,
    )
    environment_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_audit_event_environment", ondelete="RESTRICT"),
        nullable=True,
    )
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        CheckConstraint("jsonb_typeof(detail)='object'", name="ck_audit_detail"),
        Index("ix_audit_env_time", "environment_id", "occurred_at", "id"),
        Index("ix_audit_project_time", "project_id", "occurred_at", "id"),
        Index("ix_audit_actor_time", "actor_user_id", "occurred_at", "id"),
    )


class SecretRef(Base):
    """Secret reference model."""

    __tablename__ = "secret_ref"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=new_storage_id
    )
    environment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("environment.id", name="fk_secret_ref_environment", ondelete="RESTRICT"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    secret_class: Mapped[str] = mapped_column("class", Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    active_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    state: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        CheckConstraint("class IN ('init_only','runtime')", name="ck_secret_ref_class"),
        CheckConstraint("state IN ('staged','active')", name="ck_secret_ref_state"),
        CheckConstraint(
            "version >= 1 AND (active_version IS NULL OR active_version BETWEEN 1 AND version)",
            name="ck_secret_ref_version",
        ),
        CheckConstraint(
            "(state='active' AND active_version IS NOT NULL) OR "
            "(state='staged' AND active_version IS NULL)",
            name="ck_secret_ref_state_active",
        ),
        UniqueConstraint(
            "environment_id", "name", "version", name="uq_secret_ref_env_name_version"
        ),
        Index("ix_secret_ref_env_name", "environment_id", "name", text("version DESC")),
    )
