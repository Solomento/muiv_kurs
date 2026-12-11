"""Server-side matrix and assignment containment; client role claims are never inputs."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from authsvc.auth.matrix import ROLE_IDS, load_matrix
from authsvc.core.errors import PermissionDenied


@dataclass(frozen=True, slots=True)
class AccessScope:
    project_id: UUID | None = None
    environment_id: UUID | None = None
    owner_user_id: UUID | None = None
    explicit: bool = False


class PermissionService:
    def __init__(self, matrix=None) -> None:
        self.matrix = load_matrix() if matrix is None else matrix

    @staticmethod
    def _contains(assignment, scope: AccessScope) -> bool:
        if assignment.scope_type == "all":
            return assignment.project_id is None and assignment.environment_id is None
        if scope.project_id is None or assignment.project_id != scope.project_id:
            return False
        if assignment.scope_type == "project":
            return assignment.environment_id is None
        if assignment.scope_type == "environment":
            return (
                scope.environment_id is not None
                and assignment.environment_id == scope.environment_id
            )
        return False

    def allows(self, principal, action_id: str, scope: AccessScope) -> bool:
        if not isinstance(scope, AccessScope):
            return False
        if scope.environment_id is not None and scope.project_id is None:
            return False
        row = self.matrix.get(action_id)
        if row is None:
            return False
        for assignment in principal.assignments:
            role = assignment.role_code
            if ROLE_IDS.get(role) != assignment.role_id or assignment.user_id != principal.user_id:
                continue
            cell = row.get(role, "N")
            if cell == "N" or not self._contains(assignment, scope):
                continue
            if cell == "Y-own-assigned" and scope.owner_user_id != principal.user_id:
                continue
            if cell == "Y-explicit" and not scope.explicit:
                continue
            return True
        return False

    def require(self, principal, action_id: str, scope: AccessScope) -> None:
        if not self.allows(principal, action_id, scope):
            raise PermissionDenied("Operation is not permitted for this account and scope.")

    require_permission = require


def require_permission(principal, action_id: str, scope: AccessScope) -> None:
    PermissionService().require(principal, action_id, scope)
