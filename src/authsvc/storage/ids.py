"""UUIDs for local storage records.

Single responsibility: create identifiers for storage records other than environment records.
`environment.id` records must use `authsvc.core.ids.new_env_id`.
"""

from __future__ import annotations

from uuid import UUID, uuid4

__all__ = ["new_storage_id"]


def new_storage_id() -> UUID:
    """Return a fresh storage record identifier."""
    return uuid4()
