import argparse
import io
import json
import os
from pathlib import Path

import pytest

from authsvc.launcher import supervisor

#: A process group number that no test ever signals for real.
_SESSION = 424242


def _fake_popen(calls, signals, leader):
    class Child:
        pid = _SESSION

        def __init__(self, command, **kwargs):
            calls.append((command, kwargs))
            self.stdin = io.BytesIO()
            leader["reaped"] = False

        def wait(self, **_kwargs):
            signals.append(("reaped", self.pid))
            leader["reaped"] = True
            return 0

        def poll(self):
            return 0

    return Child


def _fake_waitid(leader):
    def waitid(_idtype, pid, options):
        # The fake session leader has exited; os.WNOWAIT leaves it waitable.
        assert options & supervisor.os.WNOWAIT
        if pid != _SESSION or leader["reaped"]:
            raise ChildProcessError
        return object()

    return waitid


def _fake_pidfd(monkeypatch, signals):
    opened = {}

    def pidfd_open(pid):
        descriptor = os.open(os.devnull, os.O_RDONLY)
        opened[descriptor] = pid
        return descriptor

    monkeypatch.setattr(supervisor.os, "pidfd_open", pidfd_open)
    monkeypatch.setattr(
        supervisor.signal,
        "pidfd_send_signal",
        lambda descriptor, sig: signals.append(("process", opened[descriptor])),
    )


@pytest.mark.parametrize("explicit", [False, True])
def test_launcher_paths_and_private_session(monkeypatch, tmp_path, explicit):
    calls = []
    signals = []
    leader = {"reaped": False}
    handlers = {}
    monkeypatch.setattr(supervisor.subprocess, "Popen", _fake_popen(calls, signals, leader))
    monkeypatch.setattr(supervisor.os, "waitid", _fake_waitid(leader))
    monkeypatch.setattr(supervisor.os, "killpg", lambda pid, sig: signals.append(("group", pid)))
    monkeypatch.setattr(supervisor.os, "kill", lambda *_args: pytest.fail("signal by a bare PID"))
    _fake_pidfd(monkeypatch, signals)
    monkeypatch.setattr(supervisor.getpass, "getpass", lambda _prompt: "synthetic-unlock-only")
    monkeypatch.setattr(supervisor.signal, "signal", handlers.__setitem__)
    # The signed-in user's own keyring daemon must stay out of the private session.
    monkeypatch.setenv("GNOME_KEYRING_CONTROL", "/run/user/0/keyring")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/0")
    monkeypatch.setenv("XDG_DATA_HOME", "/home/someone/.local/share")
    args = ["--runtime-root", str(tmp_path)]
    expected = tmp_path / ("dedicated" if explicit else "docker-config")
    if explicit:
        args += ["--docker-config", str(expected)]
    assert supervisor.main(args) == 0
    command, kwargs = calls[0]
    assert command[command.index("--docker-config") + 1] == str(expected)
    # After the session has ended, a service that outlived the bus is stopped too,
    # before the session leader is reaped and its group number can be reused.
    assert signals == [("group", _SESSION), ("reaped", _SESSION)]

    # dbus-daemon passes its environment to services started on demand.
    assert command[:2] == ["dbus-run-session", "--"]
    environment = kwargs["env"]
    assert "GNOME_KEYRING_CONTROL" not in environment
    assert environment["XDG_RUNTIME_DIR"] == str(tmp_path / "bus-runtime")
    assert environment["XDG_DATA_HOME"] == str(tmp_path / "secret-data")
    for name in ("bus-runtime", "secret-data"):
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o700
    assert os.environ["GNOME_KEYRING_CONTROL"] == "/run/user/0/keyring"

    # Inside the session the keyring is unlocked with the same private folders.
    seen = {}

    class StopAfterUnlockError(Exception):
        pass

    def unlock(_value):
        for name in ("GNOME_KEYRING_CONTROL", "XDG_RUNTIME_DIR", "XDG_DATA_HOME"):
            seen[name] = os.environ.get(name)
        raise StopAfterUnlockError

    monkeypatch.setattr(supervisor, "unlock_keyring", unlock)
    inside = argparse.Namespace(
        runtime_root=str(tmp_path), config=None, docker_config=str(expected)
    )
    with pytest.raises(StopAfterUnlockError):
        supervisor.supervise(inside, {"unlock": "synthetic-unlock-only"})
    assert seen == {
        "GNOME_KEYRING_CONTROL": None,
        "XDG_RUNTIME_DIR": str(tmp_path / "bus-runtime"),
        "XDG_DATA_HOME": str(tmp_path / "secret-data"),
    }

    # A normal stop goes to the supervisor inside the session, which drains the
    # worker while D-Bus and the database still serve it; without its receipt,
    # outside the session or on a repeated request the whole session is stopped.
    class Session:
        pid = _SESSION

    signals.clear()
    leader["reaped"] = False
    supervisor.stop_private_session(Session(), tmp_path)
    receipt = tmp_path / "running.json"
    receipt.write_text(json.dumps({"supervisor_pid": 31337}), encoding="utf-8")
    groups = {31337: _SESSION}
    monkeypatch.setattr(supervisor.os, "getpgid", lambda pid: groups[pid])
    supervisor.stop_private_session(Session(), tmp_path)
    supervisor.stop_private_session(Session(), tmp_path, force=True)
    groups[31337] = 1
    supervisor.stop_private_session(Session(), tmp_path)
    # Once the leader is reaped, its group number may belong to another process.
    leader["reaped"] = True
    supervisor.stop_private_session(Session(), tmp_path, force=True)
    assert signals == [
        ("group", _SESSION),
        ("process", 31337),
        ("group", _SESSION),
        ("group", _SESSION),
    ]
    receipt.unlink()

    # A restart with --config alone uses the runtime root written in it, so the
    # keyring, the lock and the database come from one installation.
    installation = tmp_path / "i"
    installation.mkdir(mode=0o700)
    config = installation / "server.json"
    config.write_text(json.dumps({"runtime_root": str(installation)}), encoding="utf-8")
    config.chmod(0o600)
    calls.clear()
    assert supervisor.main(["--config", str(config)]) == 0
    command, kwargs = calls[0]
    assert command[command.index("--runtime-root") + 1] == str(installation)
    assert kwargs["env"]["XDG_RUNTIME_DIR"] == str(installation / "bus-runtime")
    with pytest.raises(ValueError, match="differs"):
        supervisor.main(["--config", str(config), "--runtime-root", str(tmp_path)])

    # A root whose local socket paths cannot fit is refused before any prompt,
    # including a root that fits the keyring socket but not the database socket.
    calls.clear()
    prompts = []
    monkeypatch.setattr(supervisor.getpass, "getpass", lambda prompt: prompts.append(prompt))
    boundary = Path("/" + "b" * 74)
    assert len(os.fsencode(boundary / "bus-runtime" / "keyring" / "control")) <= 107
    for too_long in (tmp_path / ("n" * 120), boundary):
        with pytest.raises(ValueError, match="too long"):
            supervisor.main(["--runtime-root", str(too_long)])
        assert not too_long.exists()
    assert calls == []
    assert prompts == []

    # The supervisor writes its receipt before it starts any work, and a stop
    # requested while the server is starting starts neither the worker nor the API.
    started = []
    root = tmp_path / "s"
    root.mkdir(mode=0o700)

    class Database:
        def __init__(self, config, backend):
            pass

        def initialize(self):
            receipt = json.loads((root / "running.json").read_text(encoding="utf-8"))
            started.append(("receipt", receipt["supervisor_pid"]))

        def start(self):
            started.append("start")

        def migrate(self):
            handlers[supervisor.signal.SIGTERM]()

        def stop(self):
            started.append("stop")

    monkeypatch.setattr(supervisor, "unlock_keyring", lambda _value: None)
    monkeypatch.setattr(supervisor, "LibsecretBackend", lambda: None)
    monkeypatch.setattr(supervisor, "LocalDatabase", Database)
    monkeypatch.setattr(
        supervisor, "initial_config", lambda *_args, **_kwargs: {"api": {"port": 8765}}
    )
    inside = argparse.Namespace(runtime_root=str(root), config=None, docker_config=str(root))
    assert supervisor.supervise(inside, {"unlock": "synthetic-unlock-only"}) == 0
    assert started == [("receipt", os.getpid()), "start", "stop"]
    assert calls == []
    assert not (root / "running.json").exists()

    # A stop requested while a child is being started starts no further child,
    # and no child begins its work: the start byte goes to the children only when
    # no stop was requested before the start decision, which is taken with the
    # stop signals blocked.
    class Pipe(io.BytesIO):
        sent = None

        def close(self):
            if not self.closed:
                self.sent = self.getvalue()
            super().close()

    spawned, trigger = [], {}

    class Server:
        def __init__(self, command, **kwargs):
            assert kwargs["stdin"] is supervisor.subprocess.PIPE
            self.role = command[command.index("--child") + 1]
            self.pid = 50000 + len(spawned)
            self.stdin = Pipe()
            self.running = True
            spawned.append(self)
            if trigger.get("spawn") == self.role:
                handlers[supervisor.signal.SIGTERM]()

        def poll(self):
            return None if self.running else 0

        def terminate(self):
            self.running = False

        def wait(self, **_kwargs):
            self.running = False
            return 0

    class Quiet(Database):
        def migrate(self):
            pass

    monkeypatch.setattr(supervisor.subprocess, "Popen", Server)
    monkeypatch.setattr(supervisor, "LocalDatabase", Quiet)
    monkeypatch.setattr(supervisor.time, "sleep", lambda _s: handlers[supervisor.signal.SIGTERM]())
    for spawn, pending, roles, sent in (
        ("worker", set(), ["worker"], [b""]),
        ("api", set(), ["worker", "api"], [b"", b""]),
        (None, {supervisor.signal.SIGTERM}, ["worker", "api"], [b"", b""]),
        (None, set(), ["worker", "api"], [b"1", b"1"]),
    ):
        spawned.clear()
        trigger["spawn"] = spawn
        monkeypatch.setattr(supervisor.signal, "sigpending", lambda pending=pending: set(pending))
        assert supervisor.supervise(inside, {"unlock": "synthetic-unlock-only"}) == 0
        assert [child.role for child in spawned] == roles
        assert [child.stdin.sent for child in spawned] == sent
        assert not any(child.running for child in spawned)
        assert not (root / "running.json").exists()

    # A child ends without work when its pipe closes before the start byte.
    worked = []
    monkeypatch.setattr(supervisor, "read_config", lambda _path: {"api": {}})
    monkeypatch.setattr(
        "authsvc.launcher.runtime.build_runtime",
        lambda _config: argparse.Namespace(
            worker=argparse.Namespace(run=lambda: worked.append("worker")),
            engine=argparse.Namespace(dispose=lambda: worked.append("disposed")),
        ),
    )
    supervisor.child(root / "server.json", "worker", io.BytesIO(b""))
    assert worked == ["disposed"]
    supervisor.child(root / "server.json", "worker", io.BytesIO(b"1"))
    assert worked == ["disposed", "worker", "disposed"]
