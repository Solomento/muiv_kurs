"""Start API and exactly one worker in the same private D-Bus session."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import getpass
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from authsvc.launcher.local_database import (
    LocalDatabase,
    initial_config,
    read_config,
    validate_private_root,
    write_config,
)
from authsvc.secrets.libsecret_backend import LibsecretBackend


def unlock_keyring(unlock: str) -> None:
    if not unlock or "\n" in unlock or "\r" in unlock:
        raise ValueError("A nonempty one-line keyring password is required")
    result = subprocess.run(
        ["gnome-keyring-daemon", "--unlock", "--components=secrets"],
        input=(unlock + "\n").encode(),
        capture_output=True,
        timeout=20,
    )
    if result.returncode:
        raise RuntimeError("Secret Service could not be unlocked")
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("GNOME_KEYRING_CONTROL="):
            os.environ["GNOME_KEYRING_CONTROL"] = line.partition("=")[2].rstrip(";")
    backend = LibsecretBackend()
    if not backend.probe().available:
        raise RuntimeError("Secret Service write/read probe failed")


#: Byte the supervisor writes to a child once no stop was requested during startup.
_START = b"1"


def child(config_path: Path, role: str, start=None) -> None:
    from authsvc.launcher.runtime import build_runtime

    config = read_config(config_path)
    runtime = build_runtime(config)
    try:
        # The worker takes no queued run and the API accepts no request before the
        # supervisor confirms the start; a stop requested meanwhile closes the
        # pipe instead, and the child ends without having done any work.
        if (start or sys.stdin.buffer).read(1) != _START:
            return
        if role == "worker":
            runtime.worker.run()
        else:
            from authsvc.api.server import create_server

            server = create_server(
                runtime.api, host=config["api"]["host"], port=config["api"]["port"]
            )
            try:
                server.serve_forever(poll_interval=0.25)
            finally:
                server.server_close()
    finally:
        runtime.engine.dispose()


#: Linux limits a local socket path to 108 bytes including the terminating zero.
_SOCKET_PATH_MAX = 107

#: Local sockets of one installation relative to its runtime root: the control
#: socket of the private keyring and the socket of the controller database with
#: the longest, five-digit port suffix.
_INSTALLATION_SOCKETS = (
    Path("bus-runtime/keyring/control"),
    Path("controller-db/sockets/.s.PGSQL.65535"),
)


def private_session_environment(runtime_root) -> dict:
    """Environment for the private D-Bus session of one installation.

    dbus-daemon hands its own environment to the services it starts on demand. The
    session therefore starts with this installation's runtime and data folders, so a
    Secret Service started by D-Bus activation reaches only this installation's
    keyring and never the keyring daemon of the signed-in user.
    """
    root = Path(runtime_root).absolute()
    if any(len(os.fsencode(root / name)) > _SOCKET_PATH_MAX for name in _INSTALLATION_SOCKETS):
        raise ValueError("The runtime root path is too long for the local sockets")
    root = validate_private_root(root)
    environment = {k: v for k, v in os.environ.items() if k != "GNOME_KEYRING_CONTROL"}
    environment["XDG_RUNTIME_DIR"] = str(validate_private_root(root / "bus-runtime"))
    environment["XDG_DATA_HOME"] = str(validate_private_root(root / "secret-data"))
    return environment


def supervise(args, credentials: dict) -> int:
    root = validate_private_root(Path(args.runtime_root))
    private = private_session_environment(root)
    os.environ.pop("GNOME_KEYRING_CONTROL", None)
    os.environ["XDG_RUNTIME_DIR"] = private["XDG_RUNTIME_DIR"]
    os.environ["XDG_DATA_HOME"] = private["XDG_DATA_HOME"]
    unlock_keyring(credentials.pop("unlock"))
    backend = LibsecretBackend()
    path = Path(args.config or root / "server.json").absolute()
    if path.exists():
        config = read_config(path)
    else:
        config = initial_config(
            root,
            code_root=Path(__file__).resolve().parents[3],
            docker_config=Path(args.docker_config).absolute(),
        )
        write_config(path, config)
    fd = os.open(root / "supervisor.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError("A supervisor for this installation is already running") from None
    database = LocalDatabase(config, backend)
    children: list[subprocess.Popen] = []
    stop = False

    def request_stop(*_):
        nonlocal stop
        stop = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, request_stop)
    receipt = {"supervisor_pid": os.getpid(), "same_dbus_session": True}
    try:
        # From here on the launcher outside the session stops this process and not
        # the whole session, so a stop requested while the server is starting is
        # handled here: no worker is started after it.
        write_config(root / "running.json", receipt)
        database.initialize()
        database.start()
        database.migrate()
        username, password = credentials.pop("username", ""), credentials.pop("password", "")
        if username and password:
            from authsvc.launcher.runtime import build_runtime

            runtime = build_runtime(config)
            try:
                runtime.auth.bootstrap_admin(username, password)
            finally:
                runtime.engine.dispose()
        credentials.clear()
        for role in ("worker", "api"):
            if stop:
                return 0
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "authsvc.launcher.supervisor",
                        "--config",
                        str(path),
                        "--child",
                        role,
                    ],
                    stdin=subprocess.PIPE,
                )
            )
        receipt.update(
            worker_pid=children[0].pid, api_pid=children[1].pid, api_port=config["api"]["port"]
        )
        write_config(root / "running.json", receipt)
        # The start decision and a stop request are serialized: while the signals
        # are blocked, a request that already arrived is either handled (stop is
        # set) or pending, and one arriving later is a stop of started children.
        stopping = {signal.SIGTERM, signal.SIGINT}
        signal.pthread_sigmask(signal.SIG_BLOCK, stopping)
        try:
            start = not stop and not stopping & signal.sigpending()
            for process in children:
                with contextlib.suppress(BrokenPipeError):
                    if start:
                        process.stdin.write(_START)
                    process.stdin.close()
        finally:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, stopping)
        if not start:
            return 0
        while not stop:
            if any(process.poll() is not None for process in children):
                raise RuntimeError("A server component stopped unexpectedly")
            time.sleep(0.25)
        return 0
    finally:
        for process in children:
            # A child still waiting for the start byte reads the end of its pipe.
            if not process.stdin.closed:
                with contextlib.suppress(OSError):
                    process.stdin.close()
            if process.poll() is None:
                process.terminate()
        for process in children:
            try:
                process.wait(timeout=35)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        database.stop()
        (root / "running.json").unlink(missing_ok=True)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def installation_root(config, runtime_root) -> str:
    """Runtime root of the installation that is being started.

    An existing configuration names its own runtime root, and the keyring, the lock
    and the database must all come from that root; an explicit --runtime-root that
    names another folder is refused.
    """
    if config and Path(config).exists():
        configured = Path(read_config(Path(config))["runtime_root"]).absolute()
        if runtime_root and Path(runtime_root).absolute() != configured:
            raise ValueError("--runtime-root differs from the runtime root in --config")
        return str(configured)
    return runtime_root or str(Path.home() / ".local/share/authsvc")


def _leader_state(process):
    """``None`` while the session leader runs, ``"exited"`` once it has exited but
    is not reaped yet, ``"reaped"`` when it is no longer a waitable child.

    While the leader is not reaped, its PID, which is also the number of the
    session's process group, cannot be given to another process.
    """
    try:
        exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return "reaped"
    return "exited" if exited else None


def session_exited(process, timeout=0.0) -> bool:
    """Wait up to ``timeout`` seconds for the session leader to exit, without reaping it."""
    deadline = time.monotonic() + timeout
    while _leader_state(process) is None:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)
    return True


def _signal_supervisor(pid, session) -> bool:
    """Send SIGTERM to the supervisor ``pid`` if it belongs to the session group.

    The process descriptor stays bound to the process that was checked, so the
    signal cannot reach another process that has received the same PID.
    """
    try:
        descriptor = os.pidfd_open(pid)
    except OSError:
        return False
    try:
        if os.getpgid(pid) != session:
            return False
        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        return True
    except OSError:
        return False
    finally:
        os.close(descriptor)


def stop_private_session(process, runtime_root, *, force=False) -> None:
    """Stop the private session started for the supervisor.

    A normal stop goes to the supervisor inside the session: it stops the worker and
    the API while D-Bus, Secret Service and PostgreSQL still serve them, then stops
    the database and exits, and only then does dbus-run-session close the bus. The
    supervisor writes its receipt before it starts any work, so without the receipt
    there is nothing to drain; that case and a forced stop, the escalation, stop the
    whole session at once. The group is signalled only while its leader is not
    reaped: the launcher reaps it only after the last signal to the group.
    """
    if not force:
        try:
            receipt = json.loads((Path(runtime_root) / "running.json").read_text("utf-8"))
            pid = int(receipt["supervisor_pid"])
        except OSError, ValueError, KeyError, TypeError:
            pid = None
        if pid is not None and _signal_supervisor(pid, process.pid):
            return
    if _leader_state(process) == "reaped":
        return
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config")
    parser.add_argument("--runtime-root")
    parser.add_argument("--docker-config")
    parser.add_argument("--inside", action="store_true")
    parser.add_argument("--credentials-stdin", action="store_true")
    parser.add_argument("--initialize-admin", action="store_true")
    parser.add_argument("--child", choices=("api", "worker"))
    args = parser.parse_args(argv)
    if args.child:
        child(Path(args.config), args.child)
        return 0
    args.runtime_root = installation_root(args.config, args.runtime_root)
    if args.docker_config is None:
        args.docker_config = str(Path(args.runtime_root) / "docker-config")
    environment = None if args.inside else private_session_environment(args.runtime_root)
    if args.credentials_stdin:
        credentials = json.loads(sys.stdin.readline(32768))
    else:
        credentials = {"unlock": getpass.getpass("Пароль системного хранилища: ")}
        if args.initialize_admin:
            credentials["username"] = input("Имя первого администратора: ").strip()
            credentials["password"] = getpass.getpass("Пароль первого администратора: ")
    if not args.inside:
        command = [
            "dbus-run-session",
            "--",
            sys.executable,
            "-m",
            "authsvc.launcher.supervisor",
            "--inside",
            "--credentials-stdin",
            "--runtime-root",
            args.runtime_root,
            "--docker-config",
            args.docker_config,
        ]
        if args.config:
            command.extend(["--config", args.config])
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, start_new_session=True, env=environment
        )
        requests = 0

        def forward_stop(*_):
            nonlocal requests
            requests += 1
            if not session_exited(process):
                stop_private_session(process, args.runtime_root, force=requests > 1)

        signal.signal(signal.SIGTERM, forward_stop)
        signal.signal(signal.SIGINT, forward_stop)
        # The session leader is reaped only after the last signal to its group.
        try:
            process.stdin.write(json.dumps(credentials).encode() + b"\n")
            process.stdin.close()
            credentials.clear()
            while not session_exited(process, 3600):
                pass
        finally:
            if not session_exited(process):
                stop_private_session(process, args.runtime_root)
                if not session_exited(process, 60):
                    stop_private_session(process, args.runtime_root, force=True)
                    session_exited(process, 45)
            # A service of the private session that outlived the bus.
            stop_private_session(process, args.runtime_root, force=True)
        return process.wait()
    return supervise(args, credentials)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError, ValueError, OSError:
        sys.stderr.write(
            "Запуск остановлен: проверьте локальную конфигурацию и системные службы.\n"
        )
        raise SystemExit(1) from None
