"""initial schema

The initial revision freezes the declarative schema of
``authsvc.storage.models`` as explicit ``op.create_table`` and
``op.create_index`` calls.  It never calls ``metadata.create_all``: a future
change of the declarative models can therefore never rewrite this published
revision.

Revision ID: 0001
Revises:
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql
revision: str = '0001'
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('app_user',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('username', sa.Text(), nullable=False),
    sa.Column('password_scrypt', sa.Text(), nullable=False),
    sa.Column('is_disabled', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint('updated_at >= created_at', name='ck_app_user_times'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('username', name='uq_app_user_username')
    )
    op.create_index('ix_app_user_username_disabled', 'app_user', ['username', 'is_disabled'], unique=False)
    op.create_table('project',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('name', sa.Text(), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint('archived_at IS NULL OR archived_at >= created_at', name='ck_project_archived'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_project_name', 'project', ['name'], unique=False)
    op.create_table('role',
    sa.Column('id', sa.SmallInteger(), autoincrement=False, nullable=False),
    sa.Column('code', sa.Text(), nullable=False),
    sa.CheckConstraint("code IN ('administrator','operator','observer')", name='ck_role_code'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code', name='uq_role_code')
    )
    op.create_table('environment',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('installation_id', sa.UUID(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('iam_version', sa.Text(), nullable=False),
    sa.Column('pg_major', sa.Integer(), nullable=False),
    sa.Column('iam_digest', sa.Text(), nullable=False),
    sa.Column('pg_digest', sa.Text(), nullable=False),
    sa.Column('amd64_manifest_digests', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('stand_dir', sa.Text(), nullable=False),
    sa.Column('compose_project_name', sa.Text(), nullable=False),
    sa.Column('ports', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('container_env', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('state', sa.Text(), server_default=sa.text("'unknown'"), nullable=False),
    sa.Column('quarantined', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('fencing_generation', sa.BigInteger(), server_default=sa.text('0'), nullable=False),
    sa.Column('active_run_id', sa.UUID(), nullable=True),
    sa.Column('daemon_id', sa.Text(), nullable=False),
    sa.Column('daemon_root_dir', sa.Text(), nullable=False),
    sa.Column('docker_context', sa.Text(), nullable=False),
    sa.Column('daemon_rootless', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('removed_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("(container_env - ARRAY['KC_HEALTH_ENABLED','KC_HTTP_ENABLED','KC_HOSTNAME','PG_MAX_CONNECTIONS']) = '{}'::jsonb AND (NOT (container_env ? 'KC_HEALTH_ENABLED') OR jsonb_typeof(container_env->'KC_HEALTH_ENABLED') = 'boolean') AND (NOT (container_env ? 'KC_HTTP_ENABLED') OR jsonb_typeof(container_env->'KC_HTTP_ENABLED') = 'boolean') AND (NOT (container_env ? 'KC_HOSTNAME') OR (jsonb_typeof(container_env->'KC_HOSTNAME') = 'string' AND (container_env->>'KC_HOSTNAME') ~ '^[A-Za-z0-9.-]{1,253}$')) AND (NOT (container_env ? 'PG_MAX_CONNECTIONS') OR (CASE WHEN jsonb_typeof(container_env->'PG_MAX_CONNECTIONS') = 'number' THEN (container_env->>'PG_MAX_CONNECTIONS')::numeric = trunc((container_env->>'PG_MAX_CONNECTIONS')::numeric) AND (container_env->>'PG_MAX_CONNECTIONS')::numeric BETWEEN 1 AND 10000 ELSE false END))", name='ck_environment_container_env'),
    sa.CheckConstraint("(ports - ARRAY['keycloak_http','keycloak_https','postgres']) = '{}'::jsonb AND ports ?& ARRAY['keycloak_http','postgres'] AND (CASE WHEN jsonb_typeof(ports->'keycloak_http') = 'number' THEN (ports->>'keycloak_http')::numeric = trunc((ports->>'keycloak_http')::numeric) AND (ports->>'keycloak_http')::numeric BETWEEN 1 AND 65535 ELSE false END) AND (CASE WHEN jsonb_typeof(ports->'postgres') = 'number' THEN (ports->>'postgres')::numeric = trunc((ports->>'postgres')::numeric) AND (ports->>'postgres')::numeric BETWEEN 1 AND 65535 ELSE false END) AND (NOT (ports ? 'keycloak_https') OR (CASE WHEN jsonb_typeof(ports->'keycloak_https') = 'number' THEN (ports->>'keycloak_https')::numeric = trunc((ports->>'keycloak_https')::numeric) AND (ports->>'keycloak_https')::numeric BETWEEN 1 AND 65535 ELSE false END))", name='ck_environment_ports'),
    sa.CheckConstraint("iam_digest ~ '^sha256:[0-9a-f]{64}$' AND pg_digest ~ '^sha256:[0-9a-f]{64}$'", name='ck_environment_digests'),
    sa.CheckConstraint("jsonb_typeof(amd64_manifest_digests) = 'object' AND amd64_manifest_digests <> '{}'::jsonb AND jsonb_typeof(ports) = 'object' AND jsonb_typeof(container_env) = 'object'", name='ck_environment_json'),
    sa.CheckConstraint("state IN ('ready','unknown')", name='ck_environment_state'),
    sa.CheckConstraint('fencing_generation >= 0', name='ck_environment_fencing'),
    sa.CheckConstraint('removed_at IS NULL OR removed_at >= created_at', name='ck_environment_removed'),
    sa.ForeignKeyConstraint(['active_run_id'], ['run.id'], name='fk_environment_run', ondelete='RESTRICT', use_alter=True),
    sa.ForeignKeyConstraint(['project_id'], ['project.id'], name='fk_environment_project', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('installation_id', name='uq_environment_installation')
    )
    op.create_index('ix_environment_active_run', 'environment', ['active_run_id'], unique=False, postgresql_where='active_run_id IS NOT NULL')
    op.create_index('ix_environment_project_state', 'environment', ['project_id', 'state'], unique=False)
    op.create_index('ix_environment_quarantined', 'environment', ['id'], unique=False, postgresql_where='quarantined')
    op.create_table('session',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('token_hash', sa.Text(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('issued_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint('expires_at > issued_at AND last_seen_at >= issued_at', name='ck_session_times'),
    sa.CheckConstraint('revoked_at IS NULL OR revoked_at >= issued_at', name='ck_session_revoked'),
    sa.ForeignKeyConstraint(['user_id'], ['app_user.id'], name='fk_session_app_user', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash', name='uq_session_token_hash')
    )
    op.create_index('ix_session_user_live', 'session', ['user_id', 'expires_at'], unique=False, postgresql_where='revoked_at IS NULL')
    op.create_table('assignment',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('role_id', sa.SmallInteger(), nullable=False),
    sa.Column('scope_type', sa.Text(), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=True),
    sa.Column('environment_id', sa.UUID(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("((scope_type='all' AND project_id IS NULL AND environment_id IS NULL) OR (scope_type='project' AND project_id IS NOT NULL AND environment_id IS NULL) OR (scope_type='environment' AND project_id IS NOT NULL AND environment_id IS NOT NULL))", name='ck_assignment_scope'),
    sa.CheckConstraint("scope_type IN ('all','project','environment')", name='ck_assignment_scope_type'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_assignment_environment', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['project_id'], ['project.id'], name='fk_assignment_project', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['role_id'], ['role.id'], name='fk_assignment_role', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['user_id'], ['app_user.id'], name='fk_assignment_app_user', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'role_id', 'scope_type', 'project_id', 'environment_id', name='uq_assignment_scope', postgresql_nulls_not_distinct=True)
    )
    op.create_index('ix_assignment_environment', 'assignment', ['environment_id'], unique=False)
    op.create_index('ix_assignment_project', 'assignment', ['project_id'], unique=False)
    op.create_index('ix_assignment_user', 'assignment', ['user_id'], unique=False)
    op.create_table('audit_event',
    sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
    sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('actor_user_id', sa.UUID(), nullable=True),
    sa.Column('actor_role', sa.Text(), nullable=False),
    sa.Column('action_code', sa.Text(), nullable=False),
    sa.Column('target_type', sa.Text(), nullable=False),
    sa.Column('target_id', sa.Text(), nullable=True),
    sa.Column('project_id', sa.UUID(), nullable=True),
    sa.Column('environment_id', sa.UUID(), nullable=True),
    sa.Column('outcome', sa.Text(), nullable=False),
    sa.Column('detail', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.CheckConstraint("jsonb_typeof(detail)='object'", name='ck_audit_detail'),
    sa.ForeignKeyConstraint(['actor_user_id'], ['app_user.id'], name='fk_audit_event_app_user', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_audit_event_environment', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['project_id'], ['project.id'], name='fk_audit_event_project', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_audit_actor_time', 'audit_event', ['actor_user_id', 'occurred_at', 'id'], unique=False)
    op.create_index('ix_audit_env_time', 'audit_event', ['environment_id', 'occurred_at', 'id'], unique=False)
    op.create_index('ix_audit_project_time', 'audit_event', ['project_id', 'occurred_at', 'id'], unique=False)
    op.create_table('ownership_manifest',
    sa.Column('env_id', sa.UUID(), nullable=False),
    sa.Column('captured_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('compose_project', sa.Text(), nullable=False),
    sa.Column('daemon_id', sa.Text(), nullable=False),
    sa.Column('daemon_root_dir', sa.Text(), nullable=False),
    sa.Column('docker_context', sa.Text(), nullable=False),
    sa.Column('daemon_rootless', sa.Boolean(), nullable=False),
    sa.Column('resources', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.CheckConstraint("jsonb_typeof(resources)='object'", name='ck_ownership_manifest_resources'),
    sa.ForeignKeyConstraint(['env_id'], ['environment.id'], name='fk_ownership_manifest_environment', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('env_id', 'captured_at', name='pk_ownership_manifest')
    )
    op.create_index('ix_ownership_manifest_env_time', 'ownership_manifest', ['env_id', sa.literal_column('captured_at DESC')], unique=False)
    op.create_table('plan',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('environment_id', sa.UUID(), nullable=False),
    sa.Column('author_id', sa.UUID(), nullable=False),
    sa.Column('template_version', sa.Text(), nullable=False),
    sa.Column('steps', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('state', sa.Text(), server_default=sa.text("'draft'"), nullable=False),
    sa.Column('resume_only', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("jsonb_typeof(steps)='array' AND jsonb_array_length(steps) > 0", name='ck_plan_steps'),
    sa.CheckConstraint("state IN ('draft','validated','approved','rejected','completed','superseded')", name='ck_plan_state'),
    sa.ForeignKeyConstraint(['author_id'], ['app_user.id'], name='fk_plan_app_user', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_plan_environment', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_plan_author', 'plan', ['author_id', sa.literal_column('created_at DESC')], unique=False)
    op.create_index('ix_plan_env_state', 'plan', ['environment_id', 'state'], unique=False)
    op.create_index('ux_plan_approved_per_env', 'plan', ['environment_id'], unique=True, postgresql_where="state = 'approved'")
    op.create_table('secret_ref',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('environment_id', sa.UUID(), nullable=False),
    sa.Column('name', sa.Text(), nullable=False),
    sa.Column('class', sa.Text(), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('active_version', sa.Integer(), nullable=True),
    sa.Column('state', sa.Text(), nullable=False),
    sa.CheckConstraint("(state='active' AND active_version IS NOT NULL) OR (state='staged' AND active_version IS NULL)", name='ck_secret_ref_state_active'),
    sa.CheckConstraint("class IN ('init_only','runtime')", name='ck_secret_ref_class'),
    sa.CheckConstraint("state IN ('staged','active')", name='ck_secret_ref_state'),
    sa.CheckConstraint('version >= 1 AND (active_version IS NULL OR active_version BETWEEN 1 AND version)', name='ck_secret_ref_version'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_secret_ref_environment', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('environment_id', 'name', 'version', name='uq_secret_ref_env_name_version')
    )
    op.create_index('ix_secret_ref_env_name', 'secret_ref', ['environment_id', 'name', sa.literal_column('version DESC')], unique=False)
    op.create_table('tombstone',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('environment_id', sa.UUID(), nullable=False),
    sa.Column('installation_id', sa.UUID(), nullable=False),
    sa.Column('resources', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('volumes_kept', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('origin', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("jsonb_typeof(resources)='object' AND jsonb_typeof(volumes_kept)='object' AND jsonb_typeof(origin)='object'", name='ck_tombstone_json'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_tombstone_environment', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('installation_id', name='uq_tombstone_installation')
    )
    op.create_index('ix_tombstone_installation', 'tombstone', ['installation_id'], unique=False)
    op.create_table('approval',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('plan_id', sa.UUID(), nullable=False),
    sa.Column('approver_id', sa.UUID(), nullable=False),
    sa.Column('snapshot', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('snapshot_sha256', sa.Text(), nullable=False),
    sa.Column('state_fingerprint', sa.Text(), nullable=False),
    sa.Column('decided_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('readback_invalidated_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("snapshot_sha256 ~ '^[0-9a-f]{64}$'", name='ck_approval_snapshot_sha256'),
    sa.CheckConstraint('readback_invalidated_at IS NULL OR readback_invalidated_at >= decided_at', name='ck_approval_readback'),
    sa.ForeignKeyConstraint(['approver_id'], ['app_user.id'], name='fk_approval_app_user', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['plan_id'], ['plan.id'], name='fk_approval_plan', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_approval_plan', 'approval', ['plan_id', sa.literal_column('decided_at DESC')], unique=False)
    op.create_table('run',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('plan_id', sa.UUID(), nullable=False),
    sa.Column('approval_id', sa.UUID(), nullable=False),
    sa.Column('is_resume', sa.Boolean(), nullable=False),
    sa.Column('resume_of_run_id', sa.UUID(), nullable=True),
    sa.Column('snapshot_sha256', sa.Text(), nullable=False),
    sa.Column('resume_step_subset', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('submitted_by_user_id', sa.UUID(), nullable=False),
    sa.Column('environment_id', sa.UUID(), nullable=False),
    sa.Column('state', sa.Text(), server_default=sa.text("'queued'"), nullable=False),
    sa.Column('outcome', sa.Text(), nullable=True),
    sa.Column('lease_expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('fencing_generation', sa.BigInteger(), server_default=sa.text('0'), nullable=False),
    sa.Column('owner_host', sa.Text(), nullable=True),
    sa.Column('owner_pid', sa.Integer(), nullable=True),
    sa.Column('owner_pid_start_ticks', sa.BigInteger(), nullable=True),
    sa.Column('owner_boot_id', sa.UUID(), nullable=True),
    sa.Column('cancellation_requested', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("((state IN ('running','reconciling') AND started_at IS NOT NULL) OR (state = 'queued' AND started_at IS NULL) OR (state = 'finished' AND (started_at IS NOT NULL OR outcome = 'cancelled')))", name='ck_run_started_consistency'),
    sa.CheckConstraint("(state = 'finished') = (finished_at IS NOT NULL)", name='ck_run_finished_at_iff_finished'),
    sa.CheckConstraint("(state = 'finished') = (outcome IS NOT NULL)", name='ck_run_outcome_iff_finished'),
    sa.CheckConstraint("outcome IS NULL OR outcome IN ('succeeded','failed','cancelled','interrupted','partially_applied')", name='ck_run_outcome'),
    sa.CheckConstraint("snapshot_sha256 ~ '^[0-9a-f]{64}$'", name='ck_run_hash'),
    sa.CheckConstraint("state IN ('queued','running','reconciling','finished')", name='ck_run_state'),
    sa.CheckConstraint('((owner_host IS NULL AND owner_pid IS NULL AND owner_pid_start_ticks IS NULL AND owner_boot_id IS NULL) OR (owner_host IS NOT NULL AND owner_pid IS NOT NULL AND owner_pid_start_ticks IS NOT NULL AND owner_boot_id IS NOT NULL))', name='ck_run_identity'),
    sa.CheckConstraint('fencing_generation >= 0', name='ck_run_fencing'),
    sa.CheckConstraint('finished_at IS NULL OR finished_at >= started_at', name='ck_run_times'),
    sa.CheckConstraint('is_resume = (resume_of_run_id IS NOT NULL) AND is_resume = (resume_step_subset IS NOT NULL)', name='ck_run_resume_link'),
    sa.ForeignKeyConstraint(['approval_id'], ['approval.id'], name='fk_run_approval', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['environment_id'], ['environment.id'], name='fk_run_environment', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['plan_id'], ['plan.id'], name='fk_run_plan', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['resume_of_run_id'], ['run.id'], name='fk_run_run', ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['submitted_by_user_id'], ['app_user.id'], name='fk_run_app_user', ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_run_plan', 'run', ['plan_id'], unique=False)
    op.create_index('ix_run_resume_chain', 'run', ['resume_of_run_id'], unique=False)
    op.create_index('ix_run_submitter', 'run', ['submitted_by_user_id', sa.literal_column('started_at DESC NULLS FIRST')], unique=False)
    op.create_index('ux_run_active_per_env', 'run', ['environment_id'], unique=True, postgresql_where="state IN ('running','reconciling')")
    op.create_index('ux_run_initial_per_approval', 'run', ['approval_id'], unique=True, postgresql_where='is_resume = false')
    op.create_index('ux_run_initial_per_plan', 'run', ['plan_id'], unique=True, postgresql_where='is_resume = false')
    op.create_table('step',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('run_id', sa.UUID(), nullable=False),
    sa.Column('seq', sa.Integer(), nullable=False),
    sa.Column('adapter_action', sa.Text(), nullable=False),
    sa.Column('args_frozen', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('state', sa.Text(), nullable=False),
    sa.Column('result', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('consequences', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("jsonb_typeof(args_frozen)='object'", name='ck_step_json'),
    sa.CheckConstraint("state IN ('PENDING','RUNNING','SUCCEEDED','FAILED','SKIPPED','CANCELLED')", name='ck_step_state'),
    sa.CheckConstraint('finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at', name='ck_step_times'),
    sa.CheckConstraint('seq >= 0', name='ck_step_seq'),
    sa.ForeignKeyConstraint(['run_id'], ['run.id'], name='fk_step_run', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('run_id', 'seq', name='uq_step_run_seq')
    )
    op.create_index('ix_step_run_state', 'step', ['run_id', 'state'], unique=False)
    # The environment -> run reference is circular (a run names its environment and an
    # environment names its active run), so it is added after both tables exist.
    op.execute(
        'ALTER TABLE environment ADD CONSTRAINT fk_environment_run '
        'FOREIGN KEY (active_run_id) REFERENCES run (id) ON DELETE RESTRICT'
    )


def downgrade() -> None:
    op.drop_index('ix_step_run_state', table_name='step')
    op.drop_table('step')
    op.drop_constraint('fk_environment_run', 'environment', type_='foreignkey')
    op.drop_index('ux_run_initial_per_plan', table_name='run', postgresql_where='is_resume = false')
    op.drop_index('ux_run_initial_per_approval', table_name='run', postgresql_where='is_resume = false')
    op.drop_index('ux_run_active_per_env', table_name='run', postgresql_where="state IN ('running','reconciling')")
    op.drop_index('ix_run_submitter', table_name='run')
    op.drop_index('ix_run_resume_chain', table_name='run')
    op.drop_index('ix_run_plan', table_name='run')
    op.drop_table('run')
    op.drop_index('ix_approval_plan', table_name='approval')
    op.drop_table('approval')
    op.drop_index('ix_tombstone_installation', table_name='tombstone')
    op.drop_table('tombstone')
    op.drop_index('ix_secret_ref_env_name', table_name='secret_ref')
    op.drop_table('secret_ref')
    op.drop_index('ux_plan_approved_per_env', table_name='plan', postgresql_where="state = 'approved'")
    op.drop_index('ix_plan_env_state', table_name='plan')
    op.drop_index('ix_plan_author', table_name='plan')
    op.drop_table('plan')
    op.drop_index('ix_ownership_manifest_env_time', table_name='ownership_manifest')
    op.drop_table('ownership_manifest')
    op.drop_index('ix_audit_project_time', table_name='audit_event')
    op.drop_index('ix_audit_env_time', table_name='audit_event')
    op.drop_index('ix_audit_actor_time', table_name='audit_event')
    op.drop_table('audit_event')
    op.drop_index('ix_assignment_user', table_name='assignment')
    op.drop_index('ix_assignment_project', table_name='assignment')
    op.drop_index('ix_assignment_environment', table_name='assignment')
    op.drop_table('assignment')
    op.drop_index('ix_session_user_live', table_name='session', postgresql_where='revoked_at IS NULL')
    op.drop_table('session')
    op.drop_index('ix_environment_quarantined', table_name='environment', postgresql_where='quarantined')
    op.drop_index('ix_environment_project_state', table_name='environment')
    op.drop_index('ix_environment_active_run', table_name='environment', postgresql_where='active_run_id IS NOT NULL')
    op.drop_table('environment')
    op.drop_table('role')
    op.drop_index('ix_project_name', table_name='project')
    op.drop_table('project')
    op.drop_index('ix_app_user_username_disabled', table_name='app_user')
    op.drop_table('app_user')
