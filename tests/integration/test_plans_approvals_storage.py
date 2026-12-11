from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session
from tests.integration.conftest import DatabaseUnderTest
from tests.integration.seed import (
    create_environment,
    create_project,
    create_run,
    create_user,
    now,
)

from authsvc.core.errors import AuthSvcError
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.session import DatabaseTransactions, UnitOfWork, runtime_engine

pytestmark = pytest.mark.integration_db


@pytest.fixture
def runtime_tx_runner(database: DatabaseUnderTest) -> Iterator[DatabaseTransactions]:
    url = make_url(database.runtime_dsn)
    host = url.host or "localhost"
    port = int(url.port) if url.port is not None else database.port
    database_name = url.database or database.database
    user = url.username or database.runtime_role
    password = url.password or ""

    engine: Engine = runtime_engine(
        host=host,
        port=port,
        database=database_name,
        user=user,
        password_provider=lambda: password,
    )
    runner = DatabaseTransactions(session_factory=lambda: Session(bind=engine))
    try:
        yield runner
    finally:
        engine.dispose()


def _now() -> datetime:
    return datetime.now(UTC)


def test_runtime_role_verified(runtime_tx_runner: DatabaseTransactions) -> None:
    def check_user(uow: UnitOfWork) -> str:
        res = uow.session.execute(text("SELECT current_user")).scalar()
        return str(res)

    current = runtime_tx_runner.run_db_tx(check_user)
    assert current == "authsvc_runtime"


def test_plan_draft_crud_and_empty_steps_check(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    user_id = uuid.UUID(create_user(runtime_connection, f"user_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "prepare"}, {"seq": 1, "action": "apply"}]
    now_time = _now()

    def do_create(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )

    created = runtime_tx_runner.run_db_tx(do_create)
    assert created.id == plan_id
    assert created.state == "draft"
    assert created.steps == steps
    assert created.resume_only is False

    def do_get(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.get(plan_id)

    readback = runtime_tx_runner.run_db_tx(do_get)
    assert readback is not None
    assert readback.id == plan_id
    assert readback.environment_id == env_id
    assert readback.author_id == user_id
    assert readback.template_version == "v1.0"
    assert readback.steps == steps
    assert readback.state == "draft"
    assert readback.resume_only is False

    def get_missing(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.get(uuid.uuid4())

    missing = runtime_tx_runner.run_db_tx(get_missing)
    assert missing is None

    empty_steps_id = uuid.uuid4()

    def create_empty(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.create_draft(
            plan_id=empty_steps_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="v1.0",
            steps=[],
            created_at=_now(),
        )

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(create_empty)
    assert "23514" in str(exc_info.value)

    fresh_empty_check = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(empty_steps_id))
    assert fresh_empty_check is None


def test_plan_validation_legal_and_illegal_transitions(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    user_id = uuid.UUID(create_user(runtime_connection, f"user_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "validate_step"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )

    def try_jump_to_approved(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.transition_state(plan_id, from_state="draft", to_state="approved")

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(try_jump_to_approved)
    assert "23514" in str(exc_info.value)

    fresh_after_illegal = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_after_illegal is not None
    assert fresh_after_illegal.state == "draft"

    def do_validate(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.transition_state(plan_id, from_state="draft", to_state="validated")

    success = runtime_tx_runner.run_db_tx(do_validate)
    assert success is True

    fresh_validated = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_validated is not None
    assert fresh_validated.state == "validated"

    def do_mismatched_from_state(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.transition_state(plan_id, from_state="draft", to_state="rejected")

    mismatched = runtime_tx_runner.run_db_tx(do_mismatched_from_state)
    assert mismatched is False

    fresh_unchanged = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_unchanged is not None
    assert fresh_unchanged.state == "validated"


def test_plan_immutable_fields_guard(
    owner_connection: psycopg.Connection[object],
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    user_id = uuid.UUID(create_user(runtime_connection, f"user_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "orig"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )

    def mutate_steps_runtime(uow: UnitOfWork):
        uow.session.execute(
            text("UPDATE plan SET steps = CAST(:payload AS jsonb) WHERE id = :id"),
            {"payload": '[{"seq": 99}]', "id": plan_id},
        )

    with pytest.raises(AuthSvcError) as exc_info_runtime:
        runtime_tx_runner.run_db_tx(mutate_steps_runtime)
    assert "42501" in str(exc_info_runtime.value)

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.steps == steps

    with (
        pytest.raises(psycopg.Error) as exc_info_owner,
        owner_connection.cursor() as cursor,
    ):
        cursor.execute(
            "UPDATE plan SET steps = %s::jsonb WHERE id = %s",
            ('[{"seq": 99}]', str(plan_id)),
        )
    assert exc_info_owner.value.sqlstate == "23514"
    assert "[G02-PLAN-WRITE-ONCE]" in str(exc_info_owner.value)

    fresh_plan_after_owner = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan_after_owner is not None
    assert fresh_plan_after_owner.steps == steps


def test_approve_plan_happy_path_and_readbacks(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "apply"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    approval_id = uuid.uuid4()
    snapshot = {"steps": steps, "template_version": "v1.0"}
    sha = "a" * 64
    fp = "fingerprint_test_1"
    decided_at = _now()

    def do_approve(uow: UnitOfWork):
        repo = ApprovalRepo(uow)
        return repo.approve_plan(
            approval_id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256=sha,
            state_fingerprint=fp,
            decided_at=decided_at,
        )

    approval_row = runtime_tx_runner.run_db_tx(do_approve)
    assert approval_row.id == approval_id
    assert approval_row.plan_id == plan_id
    assert approval_row.approver_id == approver_id
    assert approval_row.snapshot == snapshot
    assert approval_row.snapshot_sha256 == sha
    assert approval_row.state_fingerprint == fp
    assert approval_row.readback_invalidated_at is None

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.state == "approved"

    fresh_approval = runtime_tx_runner.run_db_tx(lambda uow: ApprovalRepo(uow).get(approval_id))
    assert fresh_approval is not None
    assert fresh_approval.id == approval_id
    assert fresh_approval.readback_invalidated_at is None

    unspent = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get_unspent_for_plan(plan_id)
    )
    assert unspent is not None
    assert unspent.id == approval_id


def test_approve_plan_wrong_state_refusal(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "draft_only"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )

    approval_id = uuid.uuid4()
    snapshot = {"steps": steps, "template_version": "v1.0"}

    def try_approve_draft(uow: UnitOfWork):
        repo = ApprovalRepo(uow)
        return repo.approve_plan(
            approval_id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256="b" * 64,
            state_fingerprint="fp",
            decided_at=_now(),
        )

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(try_approve_draft)
    assert "validated state to approve" in str(exc_info.value)

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.state == "draft"

    fresh_approval = runtime_tx_runner.run_db_tx(lambda uow: ApprovalRepo(uow).get(approval_id))
    assert fresh_approval is None


def test_duplicate_approval_unique_and_second_approval_refusal(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "step1"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    first_approval_id = uuid.uuid4()
    snapshot = {"steps": steps, "template_version": "v1.0"}
    runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).approve_plan(
            approval_id=first_approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256="c" * 64,
            state_fingerprint="fp1",
            decided_at=_now(),
        )
    )

    second_approval_id = uuid.uuid4()

    def try_second_approve(uow: UnitOfWork):
        repo = ApprovalRepo(uow)
        return repo.approve_plan(
            approval_id=second_approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256="d" * 64,
            state_fingerprint="fp2",
            decided_at=_now(),
        )

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(try_second_approve)
    assert "validated state to approve" in str(exc_info.value)

    def insert_second_raw(uow: UnitOfWork):
        uow.session.execute(
            text(
                "INSERT INTO approval (id, plan_id, approver_id, snapshot, snapshot_sha256, "
                "state_fingerprint, decided_at) "
                "VALUES (:id, :plan_id, :approver_id, "
                "CAST(:snapshot AS jsonb), :sha, :fp, :decided_at)"
            ),
            {
                "id": second_approval_id,
                "plan_id": plan_id,
                "approver_id": approver_id,
                "snapshot": '{"steps": []}',
                "sha": "e" * 64,
                "fp": "fp_raw",
                "decided_at": _now(),
            },
        )

    with pytest.raises(AuthSvcError) as exc_info_raw:
        runtime_tx_runner.run_db_tx(insert_second_raw)
    assert "23514" in str(exc_info_raw.value)

    fresh_second = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get(second_approval_id)
    )
    assert fresh_second is None

    original_unspent = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get_unspent_for_plan(plan_id)
    )
    assert original_unspent is not None
    assert original_unspent.id == first_approval_id


def test_atomic_rollback_on_callback_abort(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "abort_test"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    approval_id = uuid.uuid4()
    snapshot = {"steps": steps, "template_version": "v1.0"}

    def approve_then_explode(uow: UnitOfWork):
        repo = ApprovalRepo(uow)
        repo.approve_plan(
            approval_id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot=snapshot,
            snapshot_sha256="f" * 64,
            state_fingerprint="fp_abort",
            decided_at=_now(),
        )
        raise RuntimeError("Deliberate caller abort inside UoW")

    with pytest.raises(RuntimeError, match="Deliberate caller abort inside UoW"):
        runtime_tx_runner.run_db_tx(approve_then_explode)

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.state == "validated"

    fresh_approval = runtime_tx_runner.run_db_tx(lambda uow: ApprovalRepo(uow).get(approval_id))
    assert fresh_approval is None


def test_spend_write_once_and_currency_refusal(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "spend_test"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    approval_id = uuid.uuid4()
    decided_at = _now()
    runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).approve_plan(
            approval_id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot={"steps": steps},
            snapshot_sha256="1" * 64,
            state_fingerprint="fp_spend",
            decided_at=decided_at,
        )
    )

    def standalone_spend(uow: UnitOfWork):
        repo = ApprovalRepo(uow)
        return repo.spend_approvals_for_plan(plan_id, invalidated_at=_now())

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(standalone_spend)
    assert "23514" in str(exc_info.value)

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.state == "approved"

    fresh_approval = runtime_tx_runner.run_db_tx(lambda uow: ApprovalRepo(uow).get(approval_id))
    assert fresh_approval is not None
    assert fresh_approval.readback_invalidated_at is None


def test_lawful_demote_and_reapproval(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "demote_step"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    first_approval_id = uuid.uuid4()
    runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).approve_plan(
            approval_id=first_approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot={"steps": steps},
            snapshot_sha256="2" * 64,
            state_fingerprint="fp_demote",
            decided_at=_now(),
        )
    )

    spend_time = _now()

    def lawful_spend_and_demote(uow: UnitOfWork):
        app_repo = ApprovalRepo(uow)
        plan_repo = PlanRepo(uow)
        spent_count = app_repo.spend_approvals_for_plan(plan_id, invalidated_at=spend_time)
        demoted = plan_repo.transition_state(plan_id, from_state="approved", to_state="validated")
        return spent_count, demoted

    spent_count, demoted = runtime_tx_runner.run_db_tx(lawful_spend_and_demote)
    assert spent_count == 1
    assert demoted is True

    plan_demoted = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert plan_demoted is not None
    assert plan_demoted.state == "validated"

    first_app_spent = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get(first_approval_id)
    )
    assert first_app_spent is not None
    assert first_app_spent.readback_invalidated_at is not None

    no_unspent = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get_unspent_for_plan(plan_id)
    )
    assert no_unspent is None

    def overwrite_spend(uow: UnitOfWork):
        uow.session.execute(
            text(
                "UPDATE approval SET readback_invalidated_at = :t WHERE id = :id"
            ),
            {"t": _now() + timedelta(seconds=10), "id": first_approval_id},
        )

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(overwrite_spend)
    assert "23514" in str(exc_info.value)

    second_approval_id = uuid.uuid4()
    reapproved = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).approve_plan(
            approval_id=second_approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot={"steps": steps},
            snapshot_sha256="3" * 64,
            state_fingerprint="fp_reapproved",
            decided_at=_now(),
        )
    )
    assert reapproved.id == second_approval_id
    assert reapproved.readback_invalidated_at is None

    plan_reapproved = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert plan_reapproved is not None
    assert plan_reapproved.state == "approved"

    unspent_after_reapprove = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get_unspent_for_plan(plan_id)
    )
    assert unspent_after_reapprove is not None
    assert unspent_after_reapprove.id == second_approval_id


def test_mark_superseded_and_blocking_run_refusal(
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    author_id = uuid.UUID(create_user(runtime_connection, f"auth_{uuid.uuid4().hex[:8]}"))
    approver_id = uuid.UUID(create_user(runtime_connection, f"appr_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "supersede_step"}]
    now_time = _now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=author_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )
    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).transition_state(
            plan_id, from_state="draft", to_state="validated"
        )
    )

    approval_id = uuid.uuid4()
    sha = "4" * 64
    runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).approve_plan(
            approval_id=approval_id,
            plan_id=plan_id,
            approver_id=approver_id,
            snapshot={"steps": [{"seq": 0, "action": "supersede_step"}]},
            snapshot_sha256=sha,
            state_fingerprint="fp_super",
            decided_at=_now(),
        )
    )

    create_run(
        runtime_connection,
        plan_id=str(plan_id),
        approval_id=str(approval_id),
        environment_id=str(env_id),
        submitter_id=str(author_id),
        snapshot_sha256=sha,
    )

    def try_supersede_with_queued_run(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.mark_superseded(plan_id, invalidated_at=_now())

    with pytest.raises(AuthSvcError) as exc_info:
        runtime_tx_runner.run_db_tx(try_supersede_with_queued_run)
    assert "23514" in str(exc_info.value)

    fresh_plan = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_plan is not None
    assert fresh_plan.state == "approved"

    fresh_approval = runtime_tx_runner.run_db_tx(lambda uow: ApprovalRepo(uow).get(approval_id))
    assert fresh_approval is not None
    assert fresh_approval.readback_invalidated_at is None

    runtime_connection.cursor().execute(
        "UPDATE run SET state = 'finished', outcome = 'cancelled', finished_at = NOW() "
        "WHERE plan_id = %s",
        (str(plan_id),),
    )

    supersede_time = _now()
    success = runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).mark_superseded(plan_id, invalidated_at=supersede_time)
    )
    assert success is True

    plan_superseded = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert plan_superseded is not None
    assert plan_superseded.state == "superseded"

    approval_superseded = runtime_tx_runner.run_db_tx(
        lambda uow: ApprovalRepo(uow).get(approval_id)
    )
    assert approval_superseded is not None
    assert approval_superseded.readback_invalidated_at is not None

    def try_transition_superseded(uow: UnitOfWork):
        repo = PlanRepo(uow)
        return repo.transition_state(plan_id, from_state="superseded", to_state="validated")

    with pytest.raises(AuthSvcError) as term_exc:
        runtime_tx_runner.run_db_tx(try_transition_superseded)
    assert "23514" in str(term_exc.value)

    fresh_term = runtime_tx_runner.run_db_tx(lambda uow: PlanRepo(uow).get(plan_id))
    assert fresh_term is not None
    assert fresh_term.state == "superseded"


def test_lock_plan_no_key_update_allows_concurrent_key_share(
    database: DatabaseUnderTest,
    runtime_connection: psycopg.Connection[object],
    runtime_tx_runner: DatabaseTransactions,
) -> None:
    user_id = uuid.UUID(create_user(runtime_connection, f"user_{uuid.uuid4().hex[:8]}"))
    project_id = create_project(runtime_connection, f"proj_{uuid.uuid4().hex[:8]}")
    env_id = uuid.UUID(create_environment(runtime_connection, project_id))

    plan_id = uuid.uuid4()
    steps = [{"seq": 0, "action": "lock_test"}]
    now_time = now()

    runtime_tx_runner.run_db_tx(
        lambda uow: PlanRepo(uow).create_draft(
            plan_id=plan_id,
            environment_id=env_id,
            author_id=user_id,
            template_version="v1.0",
            steps=steps,
            created_at=now_time,
        )
    )

    def hold_and_probe_concurrent_lock(uow: UnitOfWork) -> bool:
        locked_row = PlanRepo(uow).lock_plan(plan_id)
        assert locked_row is not None

        with (
            database.connect_runtime() as probe_conn,
            probe_conn.cursor() as cursor,
        ):
            cursor.execute("SET lock_timeout = '2000ms'")
            cursor.execute(
                "SELECT id FROM plan WHERE id = %s FOR KEY SHARE",
                (str(plan_id),),
            )
            probed_id = cursor.fetchone()[0]
            assert str(probed_id) == str(plan_id)

        with (
            database.connect_runtime() as probe_conn,
            probe_conn.cursor() as cursor,
        ):
            cursor.execute("SET lock_timeout = '100ms'")
            with pytest.raises(psycopg.errors.LockNotAvailable) as exc_info:
                cursor.execute(
                    "UPDATE plan SET state = state WHERE id = %s",
                    (str(plan_id),),
                )
        assert exc_info.value.sqlstate == "55P03"
        return True

    success = runtime_tx_runner.run_db_tx(hold_and_probe_concurrent_lock)
    assert success is True
