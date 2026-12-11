from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import PermissionDenied
from authsvc.storage.repo_assignments import AssignmentRow

pytestmark = pytest.mark.unit

EXPECTED = [
    ("Y", "Y", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y-explicit"),
    ("N", "N", "N"),
    ("Y-accessible", "Y-assigned", "Y"),
    ("N", "N", "Y"),
    ("N", "Y-assigned", "Y"),
    ("N", "N", "Y-write-only"),
    ("N", "Y-own-assigned", "Y"),
    ("N", "Y-assigned-no-side-effects", "Y"),
    ("N", "N", "Y"),
]


def principal(role, project=None, environment=None):
    user_id = uuid4()
    scope_type = "environment" if environment else "project" if project else "all"
    row = AssignmentRow(
        uuid4(),
        user_id,
        {"administrator": 1, "operator": 2, "observer": 3}[role],
        role,
        scope_type,
        project,
        environment,
        datetime(2026, 11, 5, tzinfo=UTC),
    )
    return SimpleNamespace(user_id=user_id, assignments=(row,))


@pytest.mark.parametrize(("index", "cells"), list(enumerate(EXPECTED, 1)))
@pytest.mark.parametrize(
    ("role", "column"), [("observer", 0), ("operator", 1), ("administrator", 2)]
)
def test_exact_parent_39_cells(index, cells, role, column):
    from authsvc.auth.permissions import AccessScope, PermissionService

    who = principal(role)
    scope = AccessScope(uuid4(), uuid4(), who.user_id, explicit=True)
    assert PermissionService().allows(who, f"RA-{index:02}", scope) == (cells[column] != "N")


@pytest.mark.parametrize("action", ["RA-02", "RA-04", "RA-07", "RA-09", "RA-11", "RA-12"])
def test_operator_cannot_cross_project_or_environment(action):
    from authsvc.auth.permissions import AccessScope, PermissionService

    project_id, environment_id = uuid4(), uuid4()
    who = principal("operator", project_id, environment_id)
    service = PermissionService()
    assert service.allows(who, action, AccessScope(project_id, environment_id, who.user_id))
    assert not service.allows(who, action, AccessScope(uuid4(), environment_id, who.user_id))
    assert not service.allows(who, action, AccessScope(project_id, uuid4(), who.user_id))


def test_own_cancel_scope_pair_and_default_deny():
    from authsvc.auth.permissions import AccessScope, PermissionService

    project_id, environment_id = uuid4(), uuid4()
    who = principal("operator", project_id, environment_id)
    service = PermissionService()
    assert not service.allows(who, "RA-11", AccessScope(project_id, environment_id, uuid4()))
    assert not service.allows(who, "new.action", AccessScope(project_id, environment_id))
    assert not service.allows(who, "RA-01", AccessScope())
    assert not service.allows(who, "RA-01", AccessScope(environment_id=environment_id))
    with pytest.raises(PermissionDenied):
        service.require(who, "RA-06", AccessScope(project_id, environment_id))


def test_observer_audit_scope_admin_explicit_and_spoofed_role_id():
    from authsvc.auth.permissions import AccessScope, PermissionService

    project_id = uuid4()
    service = PermissionService()
    who = principal("observer", project_id)
    assert service.allows(who, "RA-07", AccessScope(project_id))
    assert not service.allows(who, "RA-07", AccessScope(uuid4()))
    admin = principal("administrator")
    assert not service.allows(admin, "RA-05", AccessScope(project_id, uuid4()))
    admin.assignments = (replace(admin.assignments[0], role_id=2),)
    assert not service.allows(admin, "RA-03", AccessScope())
