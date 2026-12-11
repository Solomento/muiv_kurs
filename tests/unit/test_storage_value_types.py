"""Unit tests for storage-local ID providers and value enums."""

from __future__ import annotations

from uuid import UUID

import pytest

import authsvc.core
import authsvc.core.enums
import authsvc.storage
import authsvc.storage.enums
from authsvc.core.ids import new_env_id
from authsvc.storage import (
    AssignmentScope,
    EnvironmentState,
    PlanState,
    RunOutcome,
    RunState,
    SecretRefClass,
    SecretRefState,
    new_storage_id,
)
from authsvc.storage.enums import (
    AssignmentScope as DirectAssignmentScope,
)
from authsvc.storage.enums import (
    EnvironmentState as DirectEnvironmentState,
)
from authsvc.storage.enums import (
    PlanState as DirectPlanState,
)
from authsvc.storage.enums import (
    RunOutcome as DirectRunOutcome,
)
from authsvc.storage.enums import (
    RunState as DirectRunState,
)
from authsvc.storage.enums import (
    SecretRefClass as DirectSecretRefClass,
)
from authsvc.storage.enums import (
    SecretRefState as DirectSecretRefState,
)
from authsvc.storage.ids import new_storage_id as direct_new_storage_id


@pytest.mark.unit
def test_storage_id_generator_contract() -> None:
    """Each storage ID is a distinct version 4 UUID."""
    id1 = new_storage_id()
    id2 = direct_new_storage_id()

    assert isinstance(id1, UUID)
    assert isinstance(id2, UUID)
    assert id1.version == 4
    assert id2.version == 4
    assert id1 != id2


@pytest.mark.unit
def test_environment_and_storage_id_factory_values() -> None:
    """Verify environment and storage ID factories return distinct version 4 UUID values."""
    env_id = new_env_id()
    storage_id = new_storage_id()

    assert isinstance(env_id, UUID)
    assert isinstance(storage_id, UUID)
    assert env_id.version == 4
    assert storage_id.version == 4
    assert env_id != storage_id


@pytest.mark.unit
def test_plan_state_enum_values() -> None:
    """Verify PlanState literal set matches approved schema CHECK constraint."""
    expected = {"draft", "validated", "approved", "rejected", "completed", "superseded"}
    actual = {state.value for state in PlanState}

    assert actual == expected
    assert all(isinstance(state, str) for state in PlanState)
    assert PlanState is DirectPlanState


@pytest.mark.unit
def test_run_outcome_enum_values() -> None:
    """Verify RunOutcome literal set matches approved schema CHECK constraint."""
    expected = {"succeeded", "failed", "cancelled", "interrupted", "partially_applied"}
    actual = {outcome.value for outcome in RunOutcome}

    assert actual == expected
    assert all(isinstance(outcome, str) for outcome in RunOutcome)
    assert RunOutcome is DirectRunOutcome


@pytest.mark.unit
def test_run_state_enum_values() -> None:
    """Verify RunState literal set matches approved schema CHECK constraint."""
    expected = {"queued", "running", "reconciling", "finished"}
    actual = {state.value for state in RunState}

    assert actual == expected
    assert all(isinstance(state, str) for state in RunState)
    assert RunState is DirectRunState


@pytest.mark.unit
def test_environment_state_enum_values() -> None:
    """Verify EnvironmentState literal set matches approved schema CHECK constraint."""
    expected = {"ready", "unknown"}
    actual = {state.value for state in EnvironmentState}

    assert actual == expected
    assert all(isinstance(state, str) for state in EnvironmentState)
    assert EnvironmentState is DirectEnvironmentState


@pytest.mark.unit
def test_assignment_scope_enum_values() -> None:
    """Verify AssignmentScope literal set matches approved schema CHECK constraint."""
    expected = {"all", "project", "environment"}
    actual = {scope.value for scope in AssignmentScope}

    assert actual == expected
    assert all(isinstance(scope, str) for scope in AssignmentScope)
    assert AssignmentScope is DirectAssignmentScope


@pytest.mark.unit
def test_secret_ref_class_enum_values() -> None:
    """Verify SecretRefClass literal set matches approved schema CHECK constraint."""
    expected = {"init_only", "runtime"}
    actual = {cls.value for cls in SecretRefClass}

    assert actual == expected
    assert all(isinstance(cls, str) for cls in SecretRefClass)
    assert SecretRefClass is DirectSecretRefClass


@pytest.mark.unit
def test_secret_ref_state_enum_values() -> None:
    """Verify SecretRefState literal set matches approved schema CHECK constraint."""
    expected = {"staged", "active"}
    actual = {state.value for state in SecretRefState}

    assert actual == expected
    assert all(isinstance(state, str) for state in SecretRefState)
    assert SecretRefState is DirectSecretRefState


@pytest.mark.unit
def test_run_state_location_contract() -> None:
    """Verify RunState is present in storage but absent from core."""
    assert hasattr(authsvc.storage, "RunState")
    assert hasattr(authsvc.storage.enums, "RunState")
    assert not hasattr(authsvc.core, "RunState")
    assert not hasattr(authsvc.core.enums, "RunState")
    assert not hasattr(authsvc.core, "RunOutcome")
    assert not hasattr(authsvc.core.enums, "RunOutcome")
