from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import ConfigError
from authsvc.planner.fingerprint import snapshot_sha256

pytestmark = pytest.mark.unit


def test_snapshot_integrity_rejects_changed_plan_before_effect():
    from authsvc.runsvc.executor import verify_execution_bundle

    env = SimpleNamespace(id=uuid4(), installation_id=uuid4(), iam_digest="a", pg_digest="b")
    steps = [{"seq": 1, "adapter_action": "stand.stop", "args": {}}]
    snapshot = {
        "steps": steps,
        "environment_id": str(env.id),
        "installation_id": str(env.installation_id),
        "image_digests": {"iam": "a", "postgres": "b"},
        "secret_refs": [],
    }
    approval = SimpleNamespace(
        id=uuid4(),
        plan_id=uuid4(),
        snapshot=snapshot,
        snapshot_sha256=snapshot_sha256(snapshot),
        readback_invalidated_at=None,
    )
    run = SimpleNamespace(
        approval_id=approval.id, plan_id=approval.plan_id, snapshot_sha256=approval.snapshot_sha256
    )
    plan = SimpleNamespace(id=approval.plan_id, state="approved", steps=steps)
    verify_execution_bundle(run, plan, approval, env, [])
    plan.steps = [{"seq": 1, "adapter_action": "stand.destroy", "args": {}}]
    with pytest.raises(ConfigError):
        verify_execution_bundle(run, plan, approval, env, [])

    # The configuration of a step is applied to the stand, so it must equal the
    # saved settings: a plan with other ports or container variables is refused.
    def bundle(config, action="stand.stop"):
        steps = [{"seq": 1, "adapter_action": action, "args": {"config": config}}]
        frozen = dict(snapshot, steps=steps)
        signed = SimpleNamespace(
            id=approval.id,
            plan_id=approval.plan_id,
            snapshot=frozen,
            snapshot_sha256=snapshot_sha256(frozen),
            readback_invalidated_at=None,
        )
        return (
            SimpleNamespace(
                approval_id=signed.id,
                plan_id=signed.plan_id,
                snapshot_sha256=signed.snapshot_sha256,
            ),
            SimpleNamespace(id=signed.plan_id, state="approved", steps=steps),
            signed,
        )

    def binding(port):
        return {"host": "127.0.0.1", "port": port}

    env.ports, env.container_env = {"keycloak_http": 18080, "postgres": 15432}, {}
    saved = {"ports": {"keycloak_http": binding(18080), "postgres": binding(15432)}}
    saved["container_env"] = {}
    assert verify_execution_bundle(*bundle(saved), env, [])
    for changed in (
        dict(saved, ports={"keycloak_http": binding(18090), "postgres": binding(15432)}),
        dict(saved, container_env={"PG_MAX_CONNECTIONS": 50}),
    ):
        with pytest.raises(ConfigError, match="saved environment settings"):
            verify_execution_bundle(*bundle(changed), env, [])
    assert verify_execution_bundle(*bundle(saved, "stand.create"), env, [])
    # A plan approved under an earlier policy may carry an HTTPS port or a
    # connection limit PostgreSQL does not start with. It still stops or removes
    # the stand, but it neither creates nor starts one, with or without a step
    # configuration of its own.
    for legacy_ports, legacy_env in (
        ({"keycloak_http": 18080, "postgres": 15432, "keycloak_https": 18443}, {}),
        ({"keycloak_http": 18080, "postgres": 15432}, {"PG_MAX_CONNECTIONS": 3}),
    ):
        env.ports, env.container_env = legacy_ports, legacy_env
        legacy = {
            "ports": {name: binding(port) for name, port in legacy_ports.items()},
            "container_env": legacy_env,
        }
        for action in ("stand.stop", "stand.destroy"):
            assert verify_execution_bundle(*bundle(legacy, action), env, [])
        for config in (legacy, None):
            for action in ("stand.create", "stand.start"):
                with pytest.raises(ConfigError, match="stand policy"):
                    verify_execution_bundle(*bundle(config, action), env, [])


def test_heartbeat_stops_if_the_separate_transaction_loses_fence():
    from authsvc.runsvc.heartbeat import Heartbeat

    calls = []

    def beat():
        calls.append("separate-db-tx")
        return False

    heartbeat = Heartbeat(beat, interval_s=0.01)
    heartbeat.start()
    assert heartbeat.lost.wait(1)
    heartbeat.stop()
    assert calls == ["separate-db-tx"]


def test_restored_sql_manifest_cannot_adopt_new_resource_ids(monkeypatch):
    from authsvc.core.errors import OwnershipError
    from authsvc.runsvc.executor import verify_sql_ownership

    actual = {
        "state": "running",
        "consistent": True,
        "origin": "new-origin",
        "resources": {
            "container": [{"id": "new-container", "name": "same", "created": "today"}],
            "network": [],
            "volume": [],
        },
    }
    stored = SimpleNamespace(
        resources={
            "origin": "old-origin",
            "resources": {
                "container": [{"id": "old-container", "name": "same", "created": "yesterday"}],
                "network": [],
                "volume": [],
            },
        }
    )
    with pytest.raises(OwnershipError):
        verify_sql_ownership(stored, actual)
    with pytest.raises(OwnershipError):
        verify_sql_ownership(None, actual)
    assert verify_sql_ownership(None, {"state": "absent", "consistent": True}) is True

    # Releasing a quarantine reopens the environment, and without a recorded
    # stand its settings: resources that the SQL checkpoint does not describe
    # keep the quarantine, and a recorded removal ends with the environment
    # marked removed once the quarantine is cleared.
    box = _white_box(monkeypatch, lambda cancel: None, action="stand.destroy")
    executor, store, env = box.executor, box.store, box.env
    created = store.checkpoint
    env.quarantined, store.checkpoint = True, None
    with pytest.raises(OwnershipError):
        executor.release_quarantine(env.id)
    assert env.quarantined
    assert env.removed_at is None
    store.checkpoint = created
    assert executor.release_quarantine(env.id)["removed"] is False
    assert (env.quarantined, env.state, env.removed_at) == (False, "ready", None)
    env.quarantined = True
    kept = {"container": [], "network": [], "volume": created.resources["resources"]["volume"]}
    store.tombstone = SimpleNamespace(
        environment_id=env.id,
        created_at="removal-time",
        resources=created.resources["resources"],
        volumes_kept={"volume": kept["volume"]},
        origin={"origin": "origin", "daemon": "daemon"},
    )
    # A recorded removal must describe what is left: not a running or stopped
    # stand, not a removed stand of another origin or daemon, not a replaced retained volume
    # or a container left behind, and not a tombstone of another environment.
    removed = {
        "state": "removed",
        "consistent": True,
        "origin": "origin",
        "daemon": "daemon",
        "resources": kept,
    }
    replaced = [{"id": "v2", "name": "pgdata", "created": "t2"}]
    left = [{"id": "c9", "name": "keycloak", "created": "t9"}]
    for actual in (
        store.actual,
        dict(removed, state="stopped"),
        dict(removed, origin="other-origin"),
        dict(removed, daemon="other-daemon"),
        dict(removed, resources=dict(kept, volume=replaced)),
        dict(removed, resources=dict(kept, container=left)),
    ):
        store.actual = actual
        with pytest.raises(OwnershipError):
            executor.release_quarantine(env.id)
        assert env.quarantined
        assert env.removed_at is None
    store.actual = removed
    store.tombstone.environment_id = uuid4()
    with pytest.raises(OwnershipError):
        executor.release_quarantine(env.id)
    store.tombstone.environment_id = env.id
    assert executor.release_quarantine(env.id)["removed"] is True
    assert (env.quarantined, env.state, env.removed_at) == (False, "ready", "removal-time")
    # Nothing left at all also matches the recorded removal.
    env.quarantined, env.removed_at = True, None
    store.actual = {"state": "absent", "consistent": True}
    assert executor.release_quarantine(env.id)["removed"] is True
    assert (env.quarantined, env.removed_at) == (False, "removal-time")


def _white_box(monkeypatch, effect, action="stand.create"):
    """One queued run of one stand step of a real executor over in-memory storage.

    ``effect(cancel)`` stands for the adapter's own work inside the step. A
    stand.destroy run starts from a created stand with its SQL checkpoint.
    """
    import authsvc.runsvc.executor as module
    from authsvc.core.clock import SystemClock
    from authsvc.runsvc.lease import OwnerIdentity

    created = {
        "container": [{"id": "c1", "name": "keycloak", "created": "t1"}],
        "network": [],
        "volume": [{"id": "v1", "name": "pgdata", "created": "t1"}],
    }
    initial = (
        {"state": "absent", "consistent": True}
        if action == "stand.create"
        else {"state": "running", "consistent": True, "origin": "origin", "resources": created}
    )
    env = SimpleNamespace(
        id=uuid4(),
        installation_id=uuid4(),
        project_id=uuid4(),
        iam_digest="a",
        pg_digest="b",
        state="ready",
        quarantined=False,
        fencing_generation=0,
        active_run_id=None,
        removed_at=None,
        ports={"keycloak_http": 18080, "postgres": 15432},
        container_env={},
        compose_project_name="authsvc_test",
        daemon_id="daemon",
        daemon_root_dir="/native/docker",
        docker_context="owned",
        daemon_rootless=True,
    )
    step_spec = {"seq": 1, "adapter_action": action, "args": {}}
    plan = SimpleNamespace(id=uuid4(), state="approved", steps=[step_spec])
    snapshot = {
        "steps": plan.steps,
        "environment_id": str(env.id),
        "installation_id": str(env.installation_id),
        "image_digests": {"iam": "a", "postgres": "b"},
        "secret_refs": [],
    }
    approval = SimpleNamespace(
        id=uuid4(),
        plan_id=plan.id,
        snapshot=snapshot,
        snapshot_sha256=snapshot_sha256(snapshot),
        readback_invalidated_at=None,
        state_fingerprint=snapshot_sha256(initial),
    )
    run = SimpleNamespace(
        id=uuid4(),
        approval_id=approval.id,
        plan_id=plan.id,
        snapshot_sha256=approval.snapshot_sha256,
        environment_id=env.id,
        state="queued",
        cancellation_requested=False,
        fencing_generation=0,
        is_resume=False,
    )

    class Store:
        inside = False

        def __init__(self):
            self.steps = []
            self.events = []

        checkpoint = None
        tombstone = None
        actual = initial

        def run_db_tx(self, callback):
            assert not self.inside
            self.inside = True
            try:
                # A unit of work whose SQL queries find no rows.
                result = callback(
                    SimpleNamespace(
                        session=SimpleNamespace(
                            execute=lambda _statement: SimpleNamespace(
                                scalar_one_or_none=lambda: None
                            )
                        )
                    )
                )
            finally:
                self.inside = False
            self.events.append("commit")
            return result

    store = Store()
    if action != "stand.create":
        store.checkpoint = SimpleNamespace(resources={"origin": "origin", "resources": created})

    class Runs:
        def __init__(self, uow):
            pass

        def get(self, rid):
            return run

        def lock_run(self, rid):
            return run

        def list_queued(self, limit):
            return (run,) if run.state == "queued" else ()

        def start(self, rid, **kwargs):
            run.state = "running"
            run.fencing_generation = 1
            run.lease_expires_at = kwargs["lease_expires_at"]
            env.active_run_id = run.id
            env.fencing_generation = 1
            return 1

        def finish(self, rid, **kwargs):
            run.state = "finished"
            run.outcome = kwargs["outcome"]
            env.active_run_id = None
            store.events.append("finish")

    class Plans:
        def __init__(self, uow):
            pass

        def get(self, pid):
            return plan

    class Approvals:
        def __init__(self, uow):
            pass

        def get(self, aid):
            return approval

    class Environments:
        def __init__(self, uow):
            pass

        def get(self, eid):
            return env

        def update_state(self, eid, *, state):
            env.state = state

        def quarantine(self, eid, **kwargs):
            env.quarantined = True
            store.events.append("quarantine")

        def lock_environment(self, eid):
            return env

        def clear_quarantine(self, eid, **kwargs):
            env.quarantined = False
            env.state = "unknown"
            env.fencing_generation += 1

        def mark_removed(self, eid, *, removed_at):
            # The removal guard G26 of the database.
            assert env.active_run_id is None
            assert not env.quarantined
            assert env.state != "unknown"
            assert env.removed_at is None
            env.removed_at = removed_at
            store.events.append("removed")

    class Tombstones:
        def __init__(self, uow):
            pass

        def get_by_installation(self, installation_id):
            return store.tombstone

        def record(self, **kwargs):
            store.events.append("tombstone")
            store.tombstone = SimpleNamespace(**kwargs)

    class Steps:
        def __init__(self, uow):
            pass

        def list_for_run(self, rid):
            return tuple(store.steps)

        def create_steps(self, rid, steps):
            store.steps = [
                SimpleNamespace(
                    id=uuid4(), seq=seq, adapter_action=action, args_frozen=args, state="PENDING"
                )
                for seq, action, args in steps
            ]

        def update_step(self, sid, *, patch, **kwargs):
            row = next(s for s in store.steps if s.id == sid)
            # The transitions the database trigger allows.
            allowed = {
                "PENDING": {"RUNNING", "SKIPPED", "FAILED", "CANCELLED"},
                "RUNNING": {"SUCCEEDED", "FAILED", "CANCELLED"},
            }
            assert patch.target_state in allowed.get(row.state, set())
            store.events.append("step:" + patch.target_state)
            row.state = patch.target_state
            row.result = patch.result
            return True

    class Ownership:
        def __init__(self, uow):
            pass

        def get_latest(self, eid):
            return store.checkpoint

        def record(self, **kwargs):
            store.events.append("checkpoint")
            store.checkpoint = SimpleNamespace(resources=kwargs["resources"])

    class Audit:
        def __init__(self, uow):
            pass

        def append(self, **kwargs):
            pass

    for name, value in [
        ("RunRepo", Runs),
        ("PlanRepo", Plans),
        ("ApprovalRepo", Approvals),
        ("EnvironmentRepo", Environments),
        ("StepRepo", Steps),
        ("OwnershipManifestRepo", Ownership),
        ("AuditRepo", Audit),
        ("TombstoneRepo", Tombstones),
    ]:
        monkeypatch.setattr(module, name, value)
    monkeypatch.setattr(module, "lock_environment_workflow", lambda *args: None)

    class Deployment:
        def probe_state(self, environment):
            assert store.inside is False
            return store.actual

        def apply_step(self, action, environment, args, cancel):
            assert store.inside is False
            effect(cancel)
            store.events.append("effect")
            if action == "stand.destroy":
                kept = {"container": [], "network": [], "volume": created["volume"]}
                store.actual = {
                    "state": "removed",
                    "consistent": True,
                    "origin": "origin",
                    "daemon": "daemon",
                    "resources": kept,
                }
                return {"action": action, "state": "removed"}
            store.actual = {
                "state": "running",
                "consistent": True,
                "origin": "origin",
                "resources": {"container": [], "network": [], "volume": []},
            }
            return {"action": action, "state": "running"}

        def capture_ownership(self, environment):
            assert store.inside is False
            return {
                "origin": "origin",
                "daemon": "daemon",
                "resources": store.actual["resources"],
            }

    executor = module.Executor(
        store,
        Deployment(),
        None,
        None,
        SystemClock(),
        identity=OwnerIdentity("host", 123, 456, uuid4()),
    )
    monkeypatch.setattr(executor, "recover_interrupted", lambda: ())
    return SimpleNamespace(executor=executor, store=store, run=run, env=env)


def test_process_next_commits_db_steps_around_external_effects(monkeypatch):
    box = _white_box(monkeypatch, lambda cancel: cancel.before_effect())
    executor, store, run = box.executor, box.store, box.run
    assert executor.process_next() == run.id
    assert run.outcome == "succeeded"
    assert store.steps[0].state == "SUCCEEDED"
    assert store.checkpoint.resources["origin"] == "origin"
    # RUNNING is committed before the external effect; the ownership checkpoint
    # and SUCCEEDED are committed after it, each in its own transaction.
    expected = ["step:RUNNING", "commit", "effect", "checkpoint", "commit"]
    expected += ["step:SUCCEEDED", "commit"]
    position = 0
    for event in store.events:
        if position < len(expected) and event == expected[position]:
            position += 1
    assert position == len(expected), store.events
    assert store.events.count("effect") == 1

    # A removal records its tombstone while the run holds the slot and marks the
    # environment removed only after the run has released it, as the removal
    # guard of the database requires.
    box = _white_box(monkeypatch, lambda cancel: cancel.before_effect(), action="stand.destroy")
    assert box.executor.process_next() == box.run.id
    assert box.run.outcome == "succeeded"
    assert not box.env.quarantined
    events = [e for e in box.store.events if e in ("tombstone", "finish", "removed")]
    assert events == ["tombstone", "finish", "removed"]
    assert box.env.removed_at == box.store.tombstone.created_at


@pytest.mark.parametrize("when", ["step_start", "adapter_probes", "after_a_change"])
def test_cancellation_seen_before_a_step_changes_anything_ends_the_run_cancelled(monkeypatch, when):
    def effect(cancel):
        if when == "after_a_change":
            cancel.effect_started()
        # Cancellation is committed while the adapter is still probing the stand.
        box.run.cancellation_requested = True
        cancel.before_effect()

    box = _white_box(monkeypatch, effect)
    executor, store, run, env = box.executor, box.store, box.run, box.env
    if when == "step_start":
        # Committed between the loop's check and the fresh one before RUNNING.
        checks = []
        authority = executor._authority

        def committed_on_second_check(run_id, generation):
            checks.append(run_id)
            if len(checks) == 2:
                run.cancellation_requested = True
            return authority(run_id, generation)

        monkeypatch.setattr(executor, "_authority", committed_on_second_check)
    assert executor.process_next() == run.id
    assert "effect" not in store.events
    if when == "after_a_change":
        # A change was already started, so its result needs readback in quarantine.
        assert store.steps[0].state == "FAILED"
        assert env.quarantined is True
        assert run.state == "running"
    else:
        assert store.steps[0].state == "CANCELLED"
        assert run.outcome == "cancelled"
        assert env.quarantined is False
        assert env.active_run_id is None


def test_worker_recovery_keeps_quarantine_after_separate_fenced_finish(monkeypatch):
    from datetime import UTC, datetime, timedelta

    import authsvc.runsvc.reconcile as module

    events = []
    now = datetime(2026, 11, 5, 12, tzinfo=UTC)
    run = SimpleNamespace(
        id=uuid4(),
        environment_id=uuid4(),
        fencing_generation=7,
        lease_expires_at=now - timedelta(seconds=1),
    )
    env = SimpleNamespace(
        id=run.environment_id, quarantined=False, active_run_id=run.id, fencing_generation=7
    )

    class Runs:
        def __init__(self, uow):
            pass

        def get(self, rid):
            return run

        def finish_fenced_interrupted(self, rid, **kwargs):
            assert env.quarantined
            assert env.fencing_generation == 8
            assert kwargs["expected_fencing_generation"] == 7
            events.append("fenced-finish-write")
            env.active_run_id = None

    class Environments:
        def __init__(self, uow):
            pass

        def get(self, eid):
            return env

    monkeypatch.setattr(module, "RunRepo", Runs)
    monkeypatch.setattr(module, "EnvironmentRepo", Environments)
    monkeypatch.setattr(module, "lock_environment_workflow", lambda *args: None)
    monkeypatch.setattr(module, "owner_status", lambda *args: "dead")
    result = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [run.id]))
    uow = SimpleNamespace(session=SimpleNamespace(execute=lambda statement: result))

    def tx(fn):
        result = fn(uow)
        events.append("commit")
        return result

    def quarantine(*args, **kwargs):
        assert kwargs == {"expired_only": True}
        env.quarantined = True
        env.fencing_generation = 8
        events.append("quarantine-commit")
        return True

    def readback(*args):
        assert events[-1] == "quarantine-commit"
        events.append("actual-readback")
        return {"consistent": True}

    executor = SimpleNamespace(
        clock=SimpleNamespace(now=lambda: now),
        _tx=tx,
        _quarantine=quarantine,
        identity=object(),
        deployment=SimpleNamespace(probe_state=readback),
    )
    assert module.recover_interrupted(executor) == (run.id,)
    assert events.index("quarantine-commit") < events.index("fenced-finish-write")
    assert events[-1] == "commit"
    assert env.quarantined is True
    assert env.active_run_id is None


def test_lease_is_checked_after_the_lock_wait_and_never_renewed_when_expired(monkeypatch):
    from datetime import UTC, datetime, timedelta

    import authsvc.runsvc.executor as module
    from authsvc.core.errors import LeaseLost
    from authsvc.runsvc.lease import OwnerIdentity

    start = datetime(2026, 11, 5, 12, tzinfo=UTC)
    times = [start]
    env = SimpleNamespace(
        id=uuid4(), quarantined=False, state="ready", fencing_generation=3, active_run_id=None
    )
    run = SimpleNamespace(
        id=uuid4(),
        environment_id=env.id,
        state="running",
        fencing_generation=3,
        lease_expires_at=start + timedelta(seconds=60),
    )
    env.active_run_id = run.id
    renewed = []
    lock_wait = [timedelta(0)]

    class Runs:
        def __init__(self, uow):
            pass

        def get(self, rid):
            return run

        def heartbeat(self, rid, **kwargs):
            # As the repository does: the time is read after the row locks.
            renewed.append(kwargs["clock"]() + kwargs["lease_ttl"])
            return True

    def lock(uow, env_id):
        times.append(times[-1] + lock_wait[0])

    monkeypatch.setattr(module, "RunRepo", Runs)
    monkeypatch.setattr(module, "lock_environment_workflow", lock)
    monkeypatch.setattr(module, "verify_execution_bundle", lambda *args: None)
    executor = module.Executor(
        SimpleNamespace(run_db_tx=lambda fn: fn(object())),
        None,
        None,
        None,
        SimpleNamespace(now=lambda: times[-1]),
        identity=OwnerIdentity("host", 123, 456, uuid4()),
    )
    monkeypatch.setattr(executor, "_bundle", lambda uow, rid, locked=False: (run, 0, 0, env, []))

    executor._beat(run.id, 3)
    assert renewed[-1] == start + timedelta(seconds=executor.lease_ttl_s)

    run.lease_expires_at = times[-1] + timedelta(seconds=60)
    lock_wait[0] = timedelta(seconds=120)
    with pytest.raises(LeaseLost):
        executor._beat(run.id, 3)
    assert len(renewed) == 1


def test_expired_lease_quarantine_is_skipped_once_the_lease_was_renewed(monkeypatch):
    from datetime import UTC, datetime, timedelta

    import authsvc.runsvc.executor as module
    import authsvc.runsvc.reconcile as recovery
    from authsvc.runsvc.lease import OwnerIdentity

    now = datetime(2026, 11, 5, 12, tzinfo=UTC)
    env = SimpleNamespace(
        id=uuid4(), project_id=uuid4(), quarantined=False, fencing_generation=4, active_run_id=None
    )
    # The row read before the quarantine transaction still shows the old deadline;
    # the stored row, read under the workflow lock, has been renewed by a heartbeat.
    seen = SimpleNamespace(
        id=uuid4(),
        environment_id=env.id,
        state="running",
        fencing_generation=4,
        lease_expires_at=now - timedelta(seconds=1),
    )
    stored = SimpleNamespace(**{**vars(seen), "lease_expires_at": now + timedelta(seconds=50)})
    env.active_run_id = seen.id
    calls = []

    class Runs:
        def __init__(self, uow):
            pass

        def get(self, rid):
            return seen

        def lock_run(self, rid):
            return stored

    class Environments:
        def __init__(self, uow):
            pass

        def get(self, eid):
            return env

        def lock_environment(self, eid):
            return env

        def update_state(self, eid, state):
            calls.append(("state", state))

        def quarantine(self, eid, **kwargs):
            calls.append(("quarantine", kwargs["detail"]["reason"]))

    candidates = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [seen.id]))
    uow = SimpleNamespace(session=SimpleNamespace(execute=lambda statement: candidates))
    for target in (module, recovery):
        monkeypatch.setattr(target, "RunRepo", Runs)
        monkeypatch.setattr(target, "EnvironmentRepo", Environments)
        monkeypatch.setattr(target, "lock_environment_workflow", lambda *args: None)
    monkeypatch.setattr(module, "AuditRepo", lambda uow: SimpleNamespace(append=lambda **kw: None))
    executor = module.Executor(
        SimpleNamespace(run_db_tx=lambda fn: fn(uow)),
        SimpleNamespace(probe_state=lambda environment: {"consistent": True}),
        None,
        None,
        SimpleNamespace(now=lambda: now),
        identity=OwnerIdentity("host", 123, 456, uuid4()),
    )

    result = executor.reconcile(env.id)
    assert result["quarantined"] is False
    assert recovery.recover_interrupted(executor) == ()
    assert not any(name == "quarantine" for name, _ in calls)

    # Still expired under the workflow lock: the quarantine goes ahead.
    stored.lease_expires_at = now - timedelta(seconds=1)
    assert executor._quarantine(
        seen.id, "EXPIRED_LEASE_DOES_NOT_AUTHORIZE_TAKEOVER", expired_only=True
    )
    assert ("quarantine", "EXPIRED_LEASE_DOES_NOT_AUTHORIZE_TAKEOVER") in calls
