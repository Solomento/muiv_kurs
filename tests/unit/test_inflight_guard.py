from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

pytestmark = pytest.mark.unit


def test_inflight_fence_poll_does_not_reconcile_own_changing_docker_resources(monkeypatch):
    import authsvc.runsvc.executor as module

    executor = module.Executor.__new__(module.Executor)
    executor.clock = SimpleNamespace(now=lambda: datetime(2026, 11, 5, tzinfo=UTC))
    run = SimpleNamespace(cancellation_requested=False)
    env = SimpleNamespace(id=uuid4())
    executor._checked = lambda *args: (run, None, None, env)
    executor._tx = lambda callback: callback(object())

    class Ownership:
        def __init__(self, uow):
            pass

        def get_latest(self, env_id):
            return None

    monkeypatch.setattr(module, "OwnershipManifestRepo", Ownership)
    probes = []
    executor.deployment = SimpleNamespace(
        probe_state=lambda environment: (
            probes.append("inflight-partial") or {"state": "unknown", "consistent": False}
        )
    )
    assert executor._authority(uuid4(), 1) is False
    assert probes == []


def test_step_boundary_still_rejects_unrecognized_resource_origin(monkeypatch):
    import authsvc.runsvc.executor as module
    from authsvc.core.errors import OwnershipError

    executor = module.Executor.__new__(module.Executor)
    executor.clock = SimpleNamespace(now=lambda: datetime(2026, 11, 5, tzinfo=UTC))
    env = SimpleNamespace(id=uuid4())
    executor._checked = lambda *args: (
        SimpleNamespace(cancellation_requested=False),
        None,
        None,
        env,
    )
    executor._tx = lambda callback: callback(object())

    class Ownership:
        def __init__(self, uow):
            pass

        def get_latest(self, env_id):
            return None

    monkeypatch.setattr(module, "OwnershipManifestRepo", Ownership)
    executor.deployment = SimpleNamespace(
        probe_state=lambda environment: {"state": "running", "consistent": True}
    )
    with pytest.raises(OwnershipError):
        executor._verify_resource_checkpoint(uuid4(), 1)
