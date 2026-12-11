from types import SimpleNamespace
from uuid import uuid4

import pytest

from authsvc.core.errors import ConfigError, LeaseLost, OwnershipError

pytestmark = pytest.mark.unit


def test_template_rejects_unaccepted_digest_and_command():
    from authsvc.adapters.deployment.template import render_compose

    env = SimpleNamespace(
        iam_version="26.8.0",
        pg_major=18,
        iam_digest="sha256:" + "a" * 64,
        pg_digest="sha256:" + "b" * 64,
        ports={},
        container_env={},
    )
    with pytest.raises(ConfigError):
        render_compose(env, {}, {}, {})


def test_fixed_template_only_binds_loopback_and_contains_no_secret_values():
    from authsvc.adapters.deployment.template import FIXED_COMMAND, render_compose

    env = SimpleNamespace(
        id=uuid4(),
        installation_id=uuid4(),
        iam_version="26.8.0",
        pg_major=18,
        iam_digest="sha256:" + "a" * 64,
        pg_digest="sha256:" + "b" * 64,
        ports={
            "iam": {"host": "127.0.0.1", "host_port": 18080, "container_port": 8080},
            "management": {"host": "127.0.0.1", "host_port": 19000, "container_port": 9000},
        },
        container_env={},
    )
    pins = {
        "iam": {
            "26.8.0": {
                "repository": "quay.io/keycloak/keycloak",
                "index_digest": env.iam_digest,
                "linux_amd64_manifest_digest": "sha256:" + "c" * 64,
            }
        },
        "postgres": {
            "18": {
                "repository": "docker.io/library/postgres",
                "index_digest": env.pg_digest,
                "linux_amd64_manifest_digest": "sha256:" + "d" * 64,
            }
        },
    }
    doc = render_compose(
        env,
        pins,
        {"authsvc.environment": str(env.id)},
        {
            "pg_password": "/run/user/1000/secret-pg",
            "bootstrap_password": "/run/user/1000/secret-iam",
        },
    )
    assert doc["services"]["keycloak"]["command"] == list(FIXED_COMMAND)
    assert all(p["host_ip"] == "127.0.0.1" for p in doc["services"]["keycloak"]["ports"])
    assert "secret-iam" not in str(doc["services"]["keycloak"]["environment"])
    assert not doc["services"]["postgres"].get("ports")
    assert "command" not in doc["services"]["postgres"]
    # Every accepted container variable takes effect: the connection limit is
    # passed to the PostgreSQL server the image starts.
    env.container_env = {"PG_MAX_CONNECTIONS": 500}
    doc = render_compose(
        env,
        pins,
        {"authsvc.environment": str(env.id)},
        {"pg_password": "/run/user/1000/a", "bootstrap_password": "/run/user/1000/b"},
    )
    assert doc["services"]["postgres"]["command"] == ["postgres", "-c", "max_connections=500"]
    # The template serves Keycloak over HTTP only: an HTTPS port saved under an
    # earlier policy is refused by the template and, before any image is pulled,
    # by the port check of stand creation, instead of being left unpublished.
    from authsvc.adapters.deployment.compose_adapter import DeploymentAdapter

    env.ports = dict(env.ports, keycloak_https={"host": "127.0.0.1", "port": 18443})
    with pytest.raises(ConfigError, match="HTTP only"):
        render_compose(
            env,
            pins,
            {"authsvc.environment": str(env.id)},
            {"pg_password": "/run/user/1000/a", "bootstrap_password": "/run/user/1000/b"},
        )
    with pytest.raises(ConfigError, match="HTTP only"):
        DeploymentAdapter._ports_available(None, env)
    # A connection limit PostgreSQL does not start with is refused at the same two
    # points when the adapter is called directly; 4 is the smallest working limit.
    del env.ports["keycloak_https"]
    files = {"pg_password": "/run/user/1000/a", "bootstrap_password": "/run/user/1000/b"}
    env.container_env = {"PG_MAX_CONNECTIONS": 3}
    with pytest.raises(ConfigError, match="below 4"):
        render_compose(env, pins, {"authsvc.environment": str(env.id)}, files)
    with pytest.raises(ConfigError, match="below 4"):
        DeploymentAdapter._ports_available(None, env)
    env.container_env = {"PG_MAX_CONNECTIONS": 4}
    doc = render_compose(env, pins, {"authsvc.environment": str(env.id)}, files)
    assert doc["services"]["postgres"]["command"] == ["postgres", "-c", "max_connections=4"]


def test_stat_parser_uses_last_parenthesis():
    from authsvc.runsvc.lease import parse_proc_stat_start_ticks

    text = "999 (worker ) strange) S " + " ".join(str(i) for i in range(4, 53))
    assert parse_proc_stat_start_ticks(text) == 22


def test_fence_requires_live_matching_generation_slot_and_lease():
    from datetime import UTC, datetime, timedelta

    from authsvc.runsvc.fencing import require_fence

    now = datetime(2026, 11, 5, tzinfo=UTC)
    rid = uuid4()
    run = SimpleNamespace(
        id=rid,
        state="running",
        fencing_generation=3,
        lease_expires_at=now + timedelta(seconds=10),
        cancellation_requested=False,
    )
    env = SimpleNamespace(quarantined=False, state="ready", active_run_id=rid, fencing_generation=3)
    require_fence(run, env, 3, now)
    env.fencing_generation = 4
    with pytest.raises(LeaseLost):
        require_fence(run, env, 3, now)


def test_resume_requires_complete_ordered_not_applied_tail():
    from authsvc.runsvc.reconcile import validate_resume_tail

    steps = [{"seq": 0}, {"seq": 1}, {"seq": 2}]
    assert validate_resume_tail(
        steps, {0: "applied", 1: "not_applied", 2: "not_applied"}, [1, 2]
    ) == [1, 2]
    for subset in ([2], [2, 1], [0, 1, 2]):
        with pytest.raises(ConfigError):
            validate_resume_tail(steps, {0: "applied", 1: "not_applied", 2: "not_applied"}, subset)
    with pytest.raises(ConfigError):
        validate_resume_tail(steps, {0: "applied", 1: "indeterminate", 2: "not_applied"}, [1, 2])


def test_manifest_labels_do_not_adopt_replaced_resources(tmp_path):
    from authsvc.adapters.deployment.ownership import verify_resources

    manifest = {"resources": {"container": [{"id": "original", "name": "x"}]}}
    with pytest.raises(OwnershipError):
        verify_resources(manifest, {"container": [{"id": "replacement", "name": "x"}]})


def test_rootful_daemon_and_identity_switch_fail_closed(tmp_path, monkeypatch):
    import json

    from authsvc.adapters.deployment.compose_adapter import DeploymentAdapter

    monkeypatch.setattr(
        "authsvc.adapters.deployment.compose_adapter.resolve_allowed_path",
        lambda base, candidate: candidate.resolve(),
    )
    calls = []
    info = {
        "ID": "owned",
        "DockerRootDir": "/home/test/docker",
        "SecurityOptions": ["name=rootless"],
    }

    def runner(argv, **kwargs):
        calls.append((argv, kwargs["env"]))
        if "context" in argv:
            return json.dumps(
                [
                    {
                        "Name": "authsvc-owned",
                        "Endpoints": {"docker": {"Host": "unix:///run/user/1000/docker.sock"}},
                    }
                ]
            )
        if "info" in argv:
            return json.dumps(info)
        return ""

    adapter = DeploymentAdapter(
        context="authsvc-owned",
        stand_root=tmp_path,
        secret_backend=object(),
        accepted_pins={"iam": {}, "postgres": {}},
        runner=runner,
        docker_config_dir=tmp_path / "docker-config",
    )
    env = SimpleNamespace(
        id=uuid4(),
        installation_id=uuid4(),
        stand_dir=str(tmp_path / "stand"),
        compose_project_name=None,
        daemon_id="owned",
        daemon_root_dir="/home/test/docker",
        daemon_rootless=True,
        docker_context="authsvc-owned",
    )
    env.compose_project_name = "authsvc_" + env.id.hex
    assert adapter.probe_state(env)["state"] == "absent"
    info["ID"] = "other"
    assert adapter.probe_state(env)["state"] == "unknown"
    with pytest.raises(OwnershipError):
        adapter._before(env, creating=True)
    info["ID"] = "owned"
    info["SecurityOptions"] = ["name=seccomp"]
    with pytest.raises(OwnershipError):
        adapter.daemon_identity()
    assert all(
        argv[1:5] == ["--config", str(tmp_path / "docker-config"), "--context", "authsvc-owned"]
        for argv, _ in calls
    )
    assert all(
        set(environ) == {"PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_CONTEXT"}
        for _, environ in calls
    )


def _probing_adapter(tmp_path, monkeypatch, on_info):
    import json

    from authsvc.adapters.deployment import compose_adapter as mod

    monkeypatch.setattr(mod, "resolve_allowed_path", lambda base, candidate: candidate.resolve())
    monkeypatch.setattr(mod, "checked_pin", lambda env, pins, which: "repo/" + which + "@sha256:1")
    calls = []

    def runner(argv, **kwargs):
        calls.append(argv)
        if "context" in argv:
            return json.dumps(
                [
                    {
                        "Name": "authsvc-owned",
                        "Endpoints": {"docker": {"Host": "unix:///run/user/1000/docker.sock"}},
                    }
                ]
            )
        if "info" in argv:
            on_info()
            return json.dumps(
                {
                    "ID": "owned",
                    "DockerRootDir": "/home/test/docker",
                    "SecurityOptions": ["name=rootless"],
                }
            )
        return ""

    adapter = mod.DeploymentAdapter(
        context="authsvc-owned",
        stand_root=tmp_path,
        secret_backend=object(),
        accepted_pins={"iam": {}, "postgres": {}},
        runner=runner,
    )
    env = SimpleNamespace(
        id=uuid4(),
        installation_id=uuid4(),
        stand_dir=str(tmp_path / "stand"),
        daemon_id="owned",
        daemon_root_dir="/home/test/docker",
        daemon_rootless=True,
        docker_context="authsvc-owned",
    )
    env.compose_project_name = "authsvc_" + env.id.hex
    return adapter, env, calls


@pytest.mark.parametrize("kind", ["cancelled", "lease_lost", "event"])
def test_authority_lost_during_ownership_probes_starts_no_docker_change(
    tmp_path, monkeypatch, kind
):
    import threading

    from authsvc.core.errors import AuthSvcError
    from authsvc.runsvc.cancel import ExecutionGuard

    cancelled = threading.Event()
    heartbeat = SimpleNamespace(lost=threading.Event())
    guard = cancelled if kind == "event" else ExecutionGuard(cancelled.is_set, heartbeat)
    # The run is cancelled, or its lease is lost, while the daemon is probed.
    arm = heartbeat.lost.set if kind == "lease_lost" else cancelled.set
    adapter, env, calls = _probing_adapter(tmp_path, monkeypatch, arm)
    with pytest.raises(AuthSvcError) as caught:
        adapter._pull_verify(env, guard)
    assert isinstance(caught.value, LeaseLost) is (kind == "lease_lost")
    assert any("info" in argv for argv in calls)
    assert not any("pull" in argv for argv in calls)


def test_docker_change_checks_authority_right_before_its_client_starts(tmp_path, monkeypatch):
    import threading

    from authsvc.runsvc.cancel import ExecutionGuard

    heartbeat = SimpleNamespace(lost=threading.Event())
    guard = ExecutionGuard(lambda: False, heartbeat)
    adapter, _env, calls = _probing_adapter(tmp_path, monkeypatch, lambda: None)
    adapter._run(["ps", "--all"])
    adapter._run(["stop", "--time", "30", "c0"], cancel=guard, effect=True)
    # Only a command that changes the stand counts as a started change.
    assert (guard.started, adapter.launched) == (1, 1)
    heartbeat.lost.set()
    adapter._run(["ps", "--all"])
    with pytest.raises(LeaseLost):
        adapter._run(["stop", "--time", "30", "c1"], cancel=guard, effect=True)
    assert (guard.started, adapter.launched) == (1, 1)
    assert [argv[-2:] for argv in calls] == [["ps", "--all"], ["30", "c0"], ["ps", "--all"]]


def test_iam_admin_change_is_counted_only_after_its_fresh_check():
    import threading

    from authsvc.adapters.iam.admin_client import AdminClient, HTTPResult
    from authsvc.runsvc.cancel import ExecutionGuard, RunCancelledError

    cancelled = threading.Event()
    guard = ExecutionGuard(cancelled.is_set, SimpleNamespace(lost=threading.Event()))
    sent = []

    class Transport:
        def request(self, method, url, headers=None, json_body=None, form=None):
            sent.append(method)
            return HTTPResult(204, {}, b"")

    client = AdminClient("http://127.0.0.1:8080", "token", Transport(), guard)
    client.request("GET", "/admin/realms/demo")
    client.request("PUT", "/admin/realms/demo", {})
    assert guard.started == 1
    cancelled.set()
    with pytest.raises(RunCancelledError):
        client.request("POST", "/admin/realms/demo/users", {})
    assert sent == ["GET", "PUT"]
    assert guard.started == 1


@pytest.mark.parametrize("kind", ["cancelled", "lease_lost"])
def test_create_refused_before_compose_starts_leaves_the_stand_absent(tmp_path, monkeypatch, kind):
    import threading
    from contextlib import contextmanager

    from authsvc.adapters.deployment import compose_adapter as mod
    from authsvc.core.errors import AuthSvcError
    from authsvc.runsvc.cancel import ExecutionGuard, RunCancelledError

    cancelled = threading.Event()
    heartbeat = SimpleNamespace(lost=threading.Event())
    guard = ExecutionGuard(cancelled.is_set, heartbeat)
    adapter, env, calls = _probing_adapter(tmp_path, monkeypatch, lambda: None)
    monkeypatch.setattr(adapter, "_ports_available", lambda environment: None)
    monkeypatch.setattr(adapter, "_pull_verify", lambda environment, cancel: None)

    @contextmanager
    def document(environment, args, labels, *, bootstrap=True):
        yield "{}"

    monkeypatch.setattr(adapter, "_compose_document", document)
    docker = {"available": True}
    probe = adapter.runner

    def runner(argv, **kwargs):
        if not docker["available"]:
            raise AuthSvcError("Docker daemon is unavailable.")
        return probe(argv, **kwargs)

    adapter.runner = runner
    write = mod.write_manifest

    def write_and_lose_authority(path, manifest):
        write(path, manifest)
        # The run is cancelled, or its lease is lost, while the manifest is written,
        # and the daemon stops answering for a while.
        (heartbeat.lost if kind == "lease_lost" else cancelled).set()
        docker["available"] = False

    monkeypatch.setattr(mod, "write_manifest", write_and_lose_authority)
    with pytest.raises(LeaseLost if kind == "lease_lost" else RunCancelledError):
        adapter.apply_step("stand.create", env, {}, cancel=guard)
    assert not any("compose" in argv for argv in calls)
    # Nothing was created, so no manifest makes the stand look present.
    assert not (tmp_path / "stand" / "ownership.json").exists()
    docker["available"] = True
    assert adapter.probe_state(env)["state"] == "absent"
    assert guard.started == 0


@pytest.mark.parametrize("kind", ["cancelled", "lease_lost"])
def test_pull_stopped_by_cancellation_is_not_an_uncertain_change(tmp_path, monkeypatch, kind):
    import threading

    from authsvc.adapters.deployment import compose_adapter as mod
    from authsvc.runsvc.cancel import ExecutionGuard, RunCancelledError

    cancelled = threading.Event()
    heartbeat = SimpleNamespace(lost=threading.Event())
    guard = ExecutionGuard(cancelled.is_set, heartbeat)
    adapter, env, calls = _probing_adapter(tmp_path, monkeypatch, lambda: None)
    monkeypatch.setattr(adapter, "_ports_available", lambda environment: None)
    probe = adapter.runner

    def runner(argv, **kwargs):
        if "pull" not in argv:
            return probe(argv, **kwargs)
        calls.append(argv)
        # Cancellation, or the loss of the lease, arrives while the image downloads,
        # and the client is stopped the way _subprocess_runner stops it.
        (heartbeat.lost if kind == "lease_lost" else cancelled).set()
        raise mod.ExternalEffectUncertainError("Cancellation stopped the Docker client.")

    adapter.runner = runner
    # A pull does not change the stand, so the executor may end the run as cancelled
    # (test_step_executor covers that ending for an adapter that raises RunCancelledError).
    with pytest.raises(LeaseLost if kind == "lease_lost" else RunCancelledError):
        adapter.apply_step("stand.create", env, {}, cancel=guard)
    assert any("pull" in argv for argv in calls)
    assert not any("compose" in argv for argv in calls)
    assert not (tmp_path / "stand" / "ownership.json").exists()
    assert adapter.probe_state(env)["state"] == "absent"
    assert guard.started == 0


@pytest.mark.parametrize("kind", ["cancelled", "lease_lost"])
def test_start_refused_before_compose_starts_keeps_the_manifest_and_the_error(
    tmp_path, monkeypatch, kind
):
    import threading
    from contextlib import contextmanager

    from authsvc.core.errors import AuthSvcError
    from authsvc.runsvc.cancel import ExecutionGuard, RunCancelledError

    adapter, env, calls = _probing_adapter(tmp_path, monkeypatch, lambda: None)
    monkeypatch.setattr(adapter, "_ports_available", lambda environment: None)
    monkeypatch.setattr(adapter, "_pull_verify", lambda environment, cancel: None)

    @contextmanager
    def document(environment, args, labels, *, bootstrap=True):
        yield "{}"

    monkeypatch.setattr(adapter, "_compose_document", document)
    adapter.apply_step("stand.create", env, {})
    manifest = (tmp_path / "stand" / "ownership.json").read_bytes()
    state = adapter.probe_state(env)["state"]
    calls.clear()

    cancelled = threading.Event()
    heartbeat = SimpleNamespace(lost=threading.Event())
    guard = ExecutionGuard(cancelled.is_set, heartbeat)
    docker = {"available": True}
    probe = adapter.runner

    def runner(argv, **kwargs):
        if not docker["available"]:
            raise AuthSvcError("Docker daemon is unavailable.")
        return probe(argv, **kwargs)

    adapter.runner = runner
    before = adapter._before
    checks = []

    def before_and_lose_authority(environment, cancel=None, *, creating=False):
        before(environment, cancel, creating=creating)
        checks.append(cancel)
        if len(checks) == 2:
            # The run is cancelled, or its lease is lost, during the last probes
            # before compose, and the daemon stops answering for a while.
            (heartbeat.lost if kind == "lease_lost" else cancelled).set()
            docker["available"] = False

    monkeypatch.setattr(adapter, "_before", before_and_lose_authority)
    with pytest.raises(LeaseLost if kind == "lease_lost" else RunCancelledError):
        adapter.apply_step("stand.start", env, {}, cancel=guard)
    assert len(checks) == 2
    assert not any("compose" in argv for argv in calls)
    # Nothing was started, so the manifest and the stand are as they were.
    assert (tmp_path / "stand" / "ownership.json").read_bytes() == manifest
    docker["available"] = True
    assert adapter.probe_state(env)["state"] == state
    assert guard.started == 0


@pytest.mark.parametrize("action", ["stand.create", "stand.start"])
def test_compose_client_that_never_started_changes_nothing(tmp_path, monkeypatch, action):
    import errno
    import subprocess
    import threading
    from contextlib import contextmanager

    from authsvc.adapters.deployment import compose_adapter as mod
    from authsvc.runsvc.cancel import ExecutionGuard

    adapter, env, calls = _probing_adapter(tmp_path, monkeypatch, lambda: None)
    monkeypatch.setattr(adapter, "_ports_available", lambda environment: None)
    monkeypatch.setattr(adapter, "_pull_verify", lambda environment, cancel: None)

    @contextmanager
    def document(environment, args, labels, *, bootstrap=True):
        yield "{}"

    monkeypatch.setattr(adapter, "_compose_document", document)
    path = tmp_path / "stand" / "ownership.json"
    if action == "stand.start":
        adapter.apply_step("stand.create", env, {})
    manifest = path.read_bytes() if path.exists() else None
    state = adapter.probe_state(env)["state"]
    launched = adapter.launched

    def popen(*args, **kwargs):
        raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

    # The real runner is used for compose, and its process cannot be created this time.
    monkeypatch.setattr(
        mod,
        "subprocess",
        SimpleNamespace(
            Popen=popen,
            PIPE=subprocess.PIPE,
            DEVNULL=subprocess.DEVNULL,
            TimeoutExpired=subprocess.TimeoutExpired,
        ),
    )
    probe = adapter.runner

    def runner(argv, **kwargs):
        if "compose" not in argv:
            return probe(argv, **kwargs)
        calls.append(argv)
        return mod._subprocess_runner(argv, **kwargs)

    adapter.runner = runner
    guard = ExecutionGuard(lambda: False, SimpleNamespace(lost=threading.Event()))
    with pytest.raises(mod.DockerClientNotStartedError):
        adapter.apply_step(action, env, {}, cancel=guard)
    assert any("compose" in argv for argv in calls)
    # No client ran, so no change is counted and the stand is exactly as it was.
    assert (guard.started, adapter.launched) == (0, launched)
    assert (path.read_bytes() if path.exists() else None) == manifest
    assert adapter.probe_state(env)["state"] == state


def test_lease_lost_during_the_cancellation_query_is_reported_as_lease_lost():
    import threading

    from authsvc.runsvc.cancel import ExecutionGuard

    heartbeat = SimpleNamespace(lost=threading.Event())

    def check():
        # The heartbeat gives up while the cancellation query is running.
        heartbeat.lost.set()
        return False

    with pytest.raises(LeaseLost):
        ExecutionGuard(check, heartbeat).before_effect()


def test_management_port_collision_rejected():
    from authsvc.adapters.deployment.template import render_compose

    env = SimpleNamespace(
        id=uuid4(),
        installation_id=uuid4(),
        iam_version="26.8.0",
        pg_major=18,
        iam_digest="sha256:" + "a" * 64,
        pg_digest="sha256:" + "b" * 64,
        container_env={},
        ports={"keycloak_http": 18080, "postgres": 18081},
    )
    pins = {
        "iam": {
            "26.8.0": {
                "repository": "quay.io/keycloak/keycloak",
                "index_digest": env.iam_digest,
                "linux_amd64_manifest_digest": "sha256:" + "c" * 64,
            }
        },
        "postgres": {
            "18": {
                "repository": "docker.io/library/postgres",
                "index_digest": env.pg_digest,
                "linux_amd64_manifest_digest": "sha256:" + "d" * 64,
            }
        },
    }
    with pytest.raises(ConfigError):
        render_compose(env, pins, {}, {"pg_password": "/tmp/a", "bootstrap_password": "/tmp/b"})
