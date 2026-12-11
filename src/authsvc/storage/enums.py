"""Storage layer enumeration types matching database schema check constraints.

Single responsibility: declare storage-local enumerations corresponding to database CHECK
literal sets for storage models.
"""

from __future__ import annotations

from enum import StrEnum

__all__ = [
    "AssignmentScope",
    "EnvironmentState",
    "PlanState",
    "RunOutcome",
    "RunState",
    "SecretRefClass",
    "SecretRefState",
]


class PlanState(StrEnum):
    """Execution plan lifecycle states."""

    DRAFT = "draft"
    VALIDATED = "validated"
    APPROVED = "approved"
    REJECTED = "rejected"
    COMPLETED = "completed"
    SUPERSEDED = "superseded"


class RunOutcome(StrEnum):
    """Terminal outcome classifications for an execution run."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"
    PARTIALLY_APPLIED = "partially_applied"


class RunState(StrEnum):
    """Execution run lifecycle states."""

    QUEUED = "queued"
    RUNNING = "running"
    RECONCILING = "reconciling"
    FINISHED = "finished"


class EnvironmentState(StrEnum):
    """Health and readiness states of an environment."""

    READY = "ready"
    UNKNOWN = "unknown"


class AssignmentScope(StrEnum):
    """Scope levels for role assignments."""

    ALL = "all"
    PROJECT = "project"
    ENVIRONMENT = "environment"


class SecretRefClass(StrEnum):
    """Classification of secret reference lifecycle use."""

    INIT_ONLY = "init_only"
    RUNTIME = "runtime"


class SecretRefState(StrEnum):
    """Activation state of a secret reference."""

    STAGED = "staged"
    ACTIVE = "active"
