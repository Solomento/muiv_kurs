from uuid import UUID

import pytest

from authsvc.core.errors import AuthSvcError
from authsvc.storage.backup_export import order_runs_for_restore


def test_resumed_run_is_after_its_parent_even_when_uuid_sorts_first():
    parent = (UUID(int=9), None, None, False, None)
    child = (UUID(int=1), None, None, True, parent[0])
    assert order_runs_for_restore([child, parent]) == [parent, child]


def test_resume_dependency_cycle_fails_before_emitting_export():
    a = (UUID(int=1), None, None, True, UUID(int=2))
    b = (UUID(int=2), None, None, True, UUID(int=1))
    with pytest.raises(AuthSvcError, match="resume dependency"):
        order_runs_for_restore([a, b])
