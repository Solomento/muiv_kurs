"""Transaction-scoped serialization shared by approvals and secret activation.

Acquire after authentication user/session locks and before workflow row locks.
It covers an environment even when no approved plan exists yet, closing the
phantom gap between candidate-plan enumeration and a concurrent new approval.
"""

from __future__ import annotations

import hashlib
from uuid import UUID

from sqlalchemy import func, select


def environment_lock_key(environment_id: UUID) -> int:
    if not isinstance(environment_id, UUID):
        raise TypeError("Environment lock requires a UUID.")
    digest = hashlib.sha256(b"authsvc:environment-workflow:" + environment_id.bytes).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def lock_environment_workflow(uow, environment_id: UUID) -> None:
    uow.session.execute(select(func.pg_advisory_xact_lock(environment_lock_key(environment_id))))
