"""Hermetic tests for the PostgreSQL cluster lifecycle."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from tools.pg_cluster import (
    AuthSvcError,
    ConfigError,
    LifecycleConfig,
    OwnershipError,
    PostgresLifecycle,
    ProcIdentity,
    _run_command,
)


class ControlledCommands:
    def __init__(self, root: Path, *, status_code: int = 0) -> None:
        self.root = root
        self.calls: list[list[str]] = []
        self.status_code = status_code
        self.start_failure: BaseException | None = None
        self.pid = 41001
        self.handler: Any = None
        self.on_stop: Any = None

    def __call__(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
        assert timeout > 0
        self.calls.append(argv)
        if self.handler is not None:
            return self.handler(self, argv, timeout)
        return self.base_dispatch(argv, timeout)

    def base_dispatch(
        self,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        assert timeout > 0
        command = argv[0]
        if command == "findmnt":
            return subprocess.CompletedProcess(argv, 0, b"ext4\n", b"")
        if command.endswith("/initdb"):
            if "--version" in argv:
                return subprocess.CompletedProcess(argv, 0, b"initdb (PostgreSQL) 18.6\n", b"")
            (self.root / "pgdata" / "PG_VERSION").write_text("18\n", encoding="ascii")
            (self.root / "pgdata" / "postgresql.conf").write_text("# generated\n", encoding="ascii")
            nested = self.root / "pgdata" / "base" / "nested"
            nested.mkdir(parents=True, mode=0o700)
            (nested / "state").write_text("owned\n", encoding="ascii")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if command.endswith("/postgres"):
            return subprocess.CompletedProcess(argv, 0, b"postgres (PostgreSQL) 18.6\n", b"")
        if command.endswith("/pg_ctl"):
            if "--version" in argv:
                return subprocess.CompletedProcess(argv, 0, b"pg_ctl (PostgreSQL) 18.6\n", b"")
            operation = argv[-1]
            if operation == "status":
                if self.status_code != 0:
                    return subprocess.CompletedProcess(argv, self.status_code, b"", b"")
                running = (self.root / "pgdata" / "postmaster.pid").exists()
                return subprocess.CompletedProcess(argv, 0 if running else 3, b"", b"")
            if operation == "start":
                (self.root / "runtime" / "postgresql.log").write_text("log\n", encoding="ascii")
                (self.root / "runtime" / "postmaster.pid").write_text(
                    f"{self.pid}\n", encoding="ascii"
                )
                (self.root / "pgdata" / "postmaster.pid").write_text(
                    f"{self.pid}\n", encoding="ascii"
                )
                if self.start_failure is not None:
                    raise self.start_failure
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if operation == "stop":
                (self.root / "runtime" / "postmaster.pid").unlink(missing_ok=True)
                (self.root / "pgdata" / "postmaster.pid").unlink(missing_ok=True)
                if self.on_stop is not None:
                    self.on_stop()
                return subprocess.CompletedProcess(argv, 0, b"", b"")
        raise AssertionError(f"unexpected command: {argv}")


class ControlledProcesses:
    def __init__(self) -> None:
        self.identities: dict[int, ProcIdentity] = {}
        self.error: BaseException | None = None

    def __call__(self, pid: int) -> ProcIdentity:
        if self.error is not None:
            raise self.error
        try:
            return self.identities[pid]
        except KeyError as exc:
            raise FileNotFoundError("postmaster process is absent") from exc


def make_root(tmp_path: Path) -> Path:
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    return root


def make_lifecycle(
    tmp_path: Path,
    commands: ControlledCommands,
    processes: ControlledProcesses,
    *,
    root: Path | None = None,
    port: int = 55432,
    fault: Any = None,
    credential_factory: Any = None,
) -> PostgresLifecycle:
    selected_root = make_root(tmp_path) if root is None else root
    config = LifecycleConfig(
        private_root=selected_root,
        port=port,
        service_uid=os.getuid(),
    )
    commands.on_stop = lambda: processes.identities.pop(commands.pid, None)
    return PostgresLifecycle(
        config,
        command_runner=commands,
        port_checker=lambda selected_port: None,
        proc_reader=processes,
        credential_factory=credential_factory,
        fault=fault,
    )


def initialize(
    lifecycle: PostgresLifecycle,
    commands: ControlledCommands,
    processes: ControlledProcesses,
) -> Any:
    credential = lifecycle.initdb()
    processes.identities[commands.pid] = ProcIdentity(
        pid=commands.pid,
        start_time=123456,
        uid=os.getuid(),
        command_line=("postgres", "-D", str(lifecycle.config.pgdata)),
        executable=Path("/usr/lib/postgresql/18/bin/postgres"),
    )
    return credential


@pytest.fixture(autouse=True)
def permit_fixed_binary_readability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "access", lambda path, mode: True)


def test_core_error_contract_is_used(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    lifecycle = make_lifecycle(
        tmp_path,
        ControlledCommands(root),
        ControlledProcesses(),
        root=root,
    )
    with pytest.raises(OwnershipError) as caught:
        lifecycle.stop()
    error = caught.value
    assert isinstance(error, AuthSvcError)
    assert error.code.value == "OWN-1001"
    assert error.to_payload()["error_code"] == "OWN-1001"
    assert error.to_payload()["message"] == error.message


def test_relative_root_is_rejected_without_lock_creation(tmp_path: Path) -> None:
    config = LifecycleConfig(private_root=Path("relative"), service_uid=os.getuid())
    lifecycle = PostgresLifecycle(config)
    with pytest.raises(ConfigError) as caught:
        lifecycle.status()
    assert caught.value.code.value == "CFG-1001"
    assert not Path(".pg-cluster.lock").exists()


def test_parent_traversal_root_is_rejected_before_lock_creation(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.mkdir(mode=0o700)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    config = LifecycleConfig(
        private_root=parent / ".." / "target",
        service_uid=os.getuid(),
    )
    lifecycle = PostgresLifecycle(config)
    with pytest.raises(ConfigError, match="canonical"):
        lifecycle.status()
    assert not (target / ".pg-cluster.lock").exists()


def test_symlink_ancestor_is_rejected_without_side_effect(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    config = LifecycleConfig(private_root=link / "private", service_uid=os.getuid())
    lifecycle = PostgresLifecycle(config)
    with pytest.raises(ConfigError, match="symlink"):
        lifecycle.status()
    assert not (real / "private" / ".pg-cluster.lock").exists()


def test_non_0700_root_is_rejected_without_chmod(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    root.chmod(0o755)
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(OwnershipError, match="0700"):
        lifecycle.status()
    assert stat.S_IMODE(root.stat().st_mode) == 0o755
    assert not (root / ".pg-cluster.lock").exists()


def test_default_port_is_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        port=5432,
    )
    with pytest.raises(ConfigError, match="high port"):
        lifecycle.preflight()


def test_exact_version_output_is_required(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[-1] == "--version" and argv[0].endswith("/pg_ctl"):
            return subprocess.CompletedProcess(
                argv,
                0,
                b"pg_ctl (PostgreSQL) 18.5\npg_ctl (PostgreSQL) 18.6\n",
                b"",
            )
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match=r"18\.6"):
        lifecycle.preflight()


def test_official_distro_version_metadata_is_accepted(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[-1] == "--version":
            tool = Path(argv[0]).name
            output = f"{tool} (PostgreSQL) 18.6 (Ubuntu 18.6-0ubuntu0.26.04.1)\n"
            return subprocess.CompletedProcess(argv, 0, output.encode(), b"")
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    lifecycle.preflight()


@pytest.mark.parametrize(
    "version_line",
    [
        "postgres (PostgreSQL) 18.60",
        "postgres-X (PostgreSQL) 18.6",
        "postgres (PostgreSQL) 18.6 (metadata) trailing",
    ],
)
def test_incoherent_version_output_is_rejected(
    tmp_path: Path,
    version_line: str,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[-1] == "--version" and argv[0].endswith("/postgres"):
            return subprocess.CompletedProcess(
                argv,
                0,
                f"{version_line}\n".encode(),
                b"",
            )
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match=r"18\.6"):
        lifecycle.preflight()


def test_nonzero_version_exit_is_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[-1] == "--version":
            return subprocess.CompletedProcess(argv, 1, b"postgres (PostgreSQL) 18.6\n", b"")
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match=r"18\.6"):
        lifecycle.preflight()


def test_non_ext4_is_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0] == "findmnt":
            return subprocess.CompletedProcess(argv, 0, b"drvfs\n", b"")
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match="ext4"):
        lifecycle.preflight()


def test_initdb_uses_scram_and_coherent_text_password(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    observed: dict[str, Any] = {}

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0].endswith("/initdb") and "--version" not in argv:
            password_path = Path(
                next(item.split("=", 1)[1] for item in argv if item.startswith("--pwfile="))
            )
            observed["path"] = password_path
            observed["mode"] = stat.S_IMODE(password_path.stat().st_mode)
            observed["content"] = password_path.read_bytes()
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        credential_factory=lambda: "safe-text-password",
    )
    credential = lifecycle.initdb()
    initdb_call = next(
        call for call in commands.calls if call[0].endswith("/initdb") and "--version" not in call
    )
    assert "--auth-local=scram-sha-256" in initdb_call
    assert "--auth-host=scram-sha-256" in initdb_call
    assert "--auth-superuser" not in initdb_call
    assert observed["mode"] == 0o600
    assert observed["content"] == b"safe-text-password"
    assert not observed["path"].exists()
    delivered: list[bytes] = []
    lifecycle.oneshot_bootstrap_credential(credential, lambda value: delivered.append(bytes(value)))
    assert delivered == [b"safe-text-password"]


def test_unsafe_injected_credential_is_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    lifecycle = make_lifecycle(
        tmp_path,
        ControlledCommands(root),
        ControlledProcesses(),
        root=root,
        credential_factory=lambda: "bad\nvalue",
    )
    with pytest.raises(AuthSvcError, match="single-line"):
        lifecycle.initdb()


@pytest.mark.parametrize("stage", ["password_fchmod", "password_write", "password_fsync"])
def test_password_creation_failure_removes_owned_file(
    tmp_path: Path,
    stage: str,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    password_paths: list[Path] = []

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0].endswith("/initdb") and "--version" not in argv:
            password_paths.append(
                Path(next(item.split("=", 1)[1] for item in argv if item.startswith("--pwfile=")))
            )
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler

    def fault(current: str) -> None:
        if current == stage:
            raise OSError("injected failure")

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OSError, match="injected failure"):
        lifecycle.initdb()
    assert not list((root / "runtime").glob(".initdb-pw-*"))


def test_password_cancellation_removes_owned_file(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == "password_write":
            raise KeyboardInterrupt()

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(KeyboardInterrupt):
        lifecycle.initdb()
    assert not list((root / "runtime").glob(".initdb-pw-*"))


def test_foreign_preexisting_password_file_is_preserved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = make_root(tmp_path)
    (root / "runtime").mkdir(mode=0o700)
    foreign = root / "runtime" / ".initdb-pw-fixed"
    foreign.write_text("foreign", encoding="ascii")
    monkeypatch.setattr(
        "tools.pg_cluster.uuid.uuid4",
        lambda: type("FixedUUID", (), {"hex": "fixed"})(),
    )
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(OwnershipError, match="existing"):
        lifecycle.initdb()
    assert foreign.read_text(encoding="ascii") == "foreign"


def test_replaced_password_file_is_preserved(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0].endswith("/initdb") and "--version" not in argv:
            password_path = Path(
                next(item.split("=", 1)[1] for item in argv if item.startswith("--pwfile="))
            )
            replacement = password_path.with_name(password_path.name + ".replacement")
            replacement.write_text("foreign", encoding="ascii")
            password_path.unlink()
            replacement.replace(password_path)
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(OwnershipError, match="replaced"):
        lifecycle.initdb()
    remaining = list((root / "runtime").glob(".initdb-pw-*"))
    assert len(remaining) == 1
    assert remaining[0].read_text(encoding="ascii") == "foreign"


def test_start_failure_rolls_back(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    commands.start_failure = AuthSvcError("start failed")
    with pytest.raises(AuthSvcError, match="start failed"):
        lifecycle.start()
    assert any(call[-1] == "stop" for call in commands.calls)


def test_cancellation_rolls_back(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    commands.start_failure = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        lifecycle.start()
    assert any(call[-1] == "stop" for call in commands.calls)


def test_unrecorded_process_is_not_stopped(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    (root / "runtime" / "postmaster.pid").write_text("41001\n", encoding="ascii")
    (root / "pgdata" / "postmaster.pid").write_text("41001\n", encoding="ascii")
    with pytest.raises(OwnershipError, match="no postmaster identity"):
        lifecycle.stop()
    assert not any(call[-1] == "stop" for call in commands.calls)
    assert lifecycle.status() == 4


def test_recorded_identity_mismatch_blocks_stop(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    lifecycle.start()
    unrelated = ProcIdentity(
        commands.pid,
        999999,
        os.getuid(),
        ("postgres", "-D", str(lifecycle.config.pgdata)),
        Path("/usr/lib/postgresql/18/bin/postgres"),
    )
    processes.identities[commands.pid] = unrelated
    with pytest.raises(AuthSvcError, match="termination state is indeterminate"):
        lifecycle.stop()
    assert not any(call[-1] == "stop" for call in commands.calls)
    assert processes.identities[commands.pid] == unrelated


def test_external_pid_cannot_replace_pgdata_pid(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    lifecycle.start()
    (root / "pgdata" / "postmaster.pid").write_text("41002\n", encoding="ascii")
    with pytest.raises(AuthSvcError, match="disagree"):
        lifecycle.stop()


def test_status_codes_are_zero_three_and_four(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    assert lifecycle.status() == 3
    initialize(lifecycle, commands, processes)
    lifecycle.start()
    assert lifecycle.status() == 0
    lifecycle.stop()
    assert lifecycle.status() == 3
    commands.status_code = 4
    assert lifecycle.status() == 4


def test_live_recorded_process_with_missing_pid_files_is_running(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    lifecycle.start()
    (root / "runtime" / "postmaster.pid").unlink()
    (root / "pgdata" / "postmaster.pid").unlink()
    commands.status_code = 3
    assert lifecycle.status() == 0


def test_cleanup_blocks_while_recorded_process_is_alive(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle.start()
    commands.status_code = 3
    with pytest.raises(AuthSvcError, match="remains alive"):
        lifecycle.cleanup()
    assert (root / "pgdata").exists()


def test_cleanup_unlinks_owned_root_symlink_without_following_target(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    sentinel = target / "keep"
    sentinel.write_text("keep", encoding="ascii")
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    owned_link = root / "pgdata" / "child-link"
    owned_link.symlink_to(target, target_is_directory=True)
    lifecycle.start()
    lifecycle.stop()
    lifecycle.cleanup()
    assert sentinel.read_text(encoding="ascii") == "keep"
    assert target.is_dir()
    assert not (root / "pgdata" / "child-link").exists()


def test_preexisting_directories_are_preserved(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    for name in ("pgdata", "sockets", "runtime", "backups"):
        (root / name).mkdir(mode=0o700)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle.cleanup()
    for name in ("pgdata", "sockets", "runtime", "backups"):
        assert (root / name).is_dir()


def test_replaced_pgdata_blocks_cleanup(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    (root / "pgdata").rename(root / "old-pgdata")
    (root / "pgdata").mkdir(mode=0o700)
    with pytest.raises(OwnershipError):
        lifecycle.cleanup()
    assert (root / "pgdata").is_dir()


def test_partial_cleanup_retains_ledger_and_retries(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    unrelated_runtime_artifact = root / "runtime" / "unrelated.bin"
    unrelated_runtime_artifact.write_text("unrelated", encoding="ascii")
    with pytest.raises(AuthSvcError, match="not empty"):
        lifecycle.cleanup()
    assert (root / ".pg-cluster-ledger.json").exists()
    assert unrelated_runtime_artifact.read_text(encoding="ascii") == "unrelated"
    assert (root / "pgdata").exists()
    unrelated_runtime_artifact.unlink()
    lifecycle.cleanup()
    assert not (root / ".pg-cluster-ledger.json").exists()
    assert not (root / "pgdata").exists()


def test_directory_creation_fault_is_recoverable(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == "mkdir_after:pgdata":
            raise OSError("injected mkdir failure")

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OSError, match="injected mkdir failure"):
        lifecycle.initdb()
    assert (root / ".pg-cluster-ledger.json").exists()
    lifecycle.cleanup()
    assert not (root / "pgdata").exists()
    assert not (root / ".pg-cluster-ledger.json").exists()


def test_inventory_capture_fault_cleans_bound_pgdata_and_retries(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == "inventory_capture":
            raise OSError("injected inventory failure")

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OSError, match="injected inventory failure"):
        lifecycle.initdb()
    assert (root / ".pg-cluster-ledger.json").exists()
    lifecycle.cleanup()
    assert not (root / "pgdata").exists()
    assert not (root / ".pg-cluster-ledger.json").exists()


def test_corrupt_ledger_path_cannot_escape_pgdata(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    ledger_path = root / ".pg-cluster-ledger.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    ledger["inventory"].append(
        {
            "relative": "../outside",
            "dev": 1,
            "ino": 1,
            "mode": stat.S_IFREG,
        }
    )
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
    sentinel = tmp_path / "outside"
    sentinel.write_text("keep", encoding="ascii")
    with pytest.raises(AuthSvcError, match="relative path"):
        lifecycle.cleanup()
    assert sentinel.read_text(encoding="ascii") == "keep"


def test_duplicate_inventory_paths_are_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    ledger_path = root / ".pg-cluster-ledger.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    ledger["inventory"].append(dict(ledger["inventory"][0]))
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
    with pytest.raises(AuthSvcError, match="duplicate"):
        lifecycle.cleanup()


def test_existing_nonempty_pgdata_is_refused(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    (root / "pgdata").mkdir(mode=0o700)
    (root / "pgdata" / "foreign").write_text("foreign", encoding="ascii")
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match="non-empty"):
        lifecycle.preflight()
    assert (root / "pgdata" / "foreign").exists()


def test_start_requires_explicit_stopped_state(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    commands.status_code = 4
    with pytest.raises(AuthSvcError, match="indeterminate"):
        lifecycle.start()
    assert not any(call[-1] == "start" for call in commands.calls)


def test_start_stop_round_trip(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle.start()
    assert lifecycle.status() == 0
    lifecycle.stop()
    assert lifecycle.status() == 3
    assert commands.pid not in processes.identities


def test_intercepted_and_base_commands_both_complete(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    intercepted: list[str] = []

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0] == "findmnt":
            intercepted.append(argv[0])
            return runner.base_dispatch(argv, timeout)
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    lifecycle.preflight()
    assert intercepted
    assert any(call[0].endswith("/initdb") for call in commands.calls)


def test_process_read_error_with_status_three_is_indeterminate(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle.start()
    commands.status_code = 3
    processes.error = PermissionError("injected proc read failure")
    assert lifecycle.status() == 4
    with pytest.raises(AuthSvcError, match="indeterminate"):
        lifecycle.cleanup()


def test_pid_reuse_never_signals_unrelated_process(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle.start()
    unrelated = ProcIdentity(
        commands.pid,
        999999,
        os.getuid(),
        ("unrelated",),
        Path("/usr/bin/unrelated"),
    )
    processes.identities[commands.pid] = unrelated
    with pytest.raises(AuthSvcError, match="indeterminate"):
        lifecycle.stop()
    assert not any(call[-1] == "stop" for call in commands.calls)
    assert processes.identities[commands.pid] == unrelated


def test_preexisting_directory_with_mkdir_fault_is_preserved(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    preexisting = root / "pgdata"
    preexisting.mkdir(mode=0o700)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == "mkdir_after:pgdata":
            raise OSError("injected mkdir fault")

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OSError, match="injected mkdir fault"):
        lifecycle.initdb()
    assert preexisting.is_dir()
    lifecycle.cleanup()
    assert preexisting.is_dir()


def test_ledger_temporary_collision_is_preserved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = make_root(tmp_path)
    foreign = root / ".ledger-fixed.tmp"
    foreign.write_text("foreign", encoding="ascii")
    monkeypatch.setattr(
        "tools.pg_cluster.uuid.uuid4",
        lambda: type("FixedUUID", (), {"hex": "fixed"})(),
    )
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(FileExistsError):
        lifecycle.initdb()
    assert foreign.read_text(encoding="ascii") == "foreign"


def test_replaced_ledger_temporary_is_preserved(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage != "ledger_before_replace":
            return
        temporary_files = list(root.glob(".ledger-*.tmp"))
        assert len(temporary_files) == 1
        temporary = temporary_files[0]
        temporary.unlink()
        temporary.write_text("foreign replacement", encoding="ascii")

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OwnershipError, match="replaced"):
        lifecycle.initdb()
    temporary_files = list(root.glob(".ledger-*.tmp"))
    assert len(temporary_files) == 1
    assert temporary_files[0].read_text(encoding="ascii") == "foreign replacement"
    ledger = (root / ".pg-cluster-ledger.json").read_text(encoding="utf-8")
    assert "foreign replacement" not in ledger


def test_non_finite_timeout_is_rejected(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    with pytest.raises(ConfigError, match="finite"):
        LifecycleConfig(
            private_root=root,
            service_uid=os.getuid(),
            command_timeout=float("inf"),
        )
    with pytest.raises(ConfigError, match="finite"):
        LifecycleConfig(
            private_root=root,
            service_uid=os.getuid(),
            initdb_timeout=float("nan"),
        )


def test_normal_postgres_file_inside_bound_pgdata_is_cleaned(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    normal_file = root / "pgdata" / "base" / "1234"
    normal_file.write_text("normal postgres output", encoding="ascii")
    lifecycle.cleanup()
    assert not normal_file.exists()
    assert not (root / ".pg-cluster-ledger.json").exists()


def test_existing_foreign_runtime_log_is_not_modified(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    foreign_log = root / "runtime" / "postgresql.log"
    foreign_log.write_text("foreign log", encoding="ascii")
    with pytest.raises(OwnershipError, match="runtime log"):
        lifecycle.start()
    assert foreign_log.read_text(encoding="ascii") == "foreign log"
    assert not any(call[-1] == "start" for call in commands.calls)


def test_failed_start_owned_log_is_cleaned(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    commands.start_failure = AuthSvcError("injected start failure")
    with pytest.raises(AuthSvcError, match="injected start failure"):
        lifecycle.start()
    lifecycle.cleanup()
    assert not (root / "runtime" / "postgresql.log").exists()
    assert not (root / ".pg-cluster-ledger.json").exists()


def test_existing_foreign_runtime_pid_is_not_modified(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    foreign_pid = root / "runtime" / "postmaster.pid"
    foreign_pid.write_text("99999\n", encoding="ascii")
    with pytest.raises(OwnershipError, match="runtime PID"):
        lifecycle.start()
    assert foreign_pid.read_text(encoding="ascii") == "99999\n"
    assert not any(call[-1] in {"start", "stop"} for call in commands.calls)


def test_run_command_normal_completion_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock()
    process.pid = 321
    process.returncode = 0
    process.communicate.return_value = (b"output", b"error")
    popen = Mock(return_value=process)
    monkeypatch.setattr(subprocess, "Popen", popen)
    killpg = Mock()
    monkeypatch.setattr(os, "killpg", killpg)

    result = _run_command(["safe-tool"], 3.5)

    assert result.returncode == 0
    process.communicate.assert_called_once_with(timeout=3.5)
    assert popen.call_args.kwargs["start_new_session"] is True
    killpg.assert_not_called()


def test_run_command_timeout_kills_and_reaps_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = Mock()
    process.pid = 322
    process.returncode = -signal.SIGKILL
    process.communicate.side_effect = [
        subprocess.TimeoutExpired(cmd=["safe-tool"], timeout=2.0),
        (b"", b""),
    ]
    monkeypatch.setattr(subprocess, "Popen", Mock(return_value=process))
    kill_calls: list[tuple[int, int]] = []

    def killpg(pid: int, sig: int) -> None:
        kill_calls.append((pid, sig))
        if sig == 0:
            raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", killpg)
    with pytest.raises(AuthSvcError, match="timed out"):
        _run_command(["safe-tool"], 2.0)

    assert kill_calls == [(322, signal.SIGKILL), (322, 0)]
    assert process.communicate.call_args_list[1].kwargs["timeout"] == 5
    assert "safe-tool" not in str(pytest.raises(AuthSvcError, match="timed out"))


def test_run_command_cancellation_kills_and_reaps_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = Mock()
    process.pid = 323
    process.communicate.side_effect = [KeyboardInterrupt(), (b"", b"")]
    monkeypatch.setattr(subprocess, "Popen", Mock(return_value=process))
    kill_calls: list[tuple[int, int]] = []

    def killpg(pid: int, sig: int) -> None:
        kill_calls.append((pid, sig))
        if sig == 0:
            raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", killpg)
    with pytest.raises(KeyboardInterrupt) as caught:
        _run_command(["safe-tool"], 2.0)

    assert kill_calls == [(323, signal.SIGKILL), (323, 0)]
    assert process.communicate.call_args_list[1].kwargs["timeout"] == 5
    assert not getattr(caught.value, "lifecycle_termination_unproved", False)


def test_run_command_unproved_termination_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = Mock()
    process.pid = 324
    process.communicate.side_effect = [
        subprocess.TimeoutExpired(cmd=["sensitive-tool"], timeout=2.0),
        subprocess.TimeoutExpired(cmd=["sensitive-tool"], timeout=5),
    ]
    monkeypatch.setattr(subprocess, "Popen", Mock(return_value=process))
    killpg = Mock()
    monkeypatch.setattr(os, "killpg", killpg)

    with pytest.raises(AuthSvcError) as caught:
        _run_command(["sensitive-tool"], 2.0)

    error = caught.value
    assert error.lifecycle_termination_unproved is True
    assert "sensitive-tool" not in error.message
    assert "output" not in error.message
    assert "error" not in error.message
    killpg.assert_called_once_with(324, signal.SIGKILL)
    assert process.communicate.call_args_list[1].kwargs["timeout"] == 5


def test_cleanup_is_blocked_after_unproved_termination(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    lifecycle._termination_unproved = True

    with pytest.raises(AuthSvcError, match="termination is unproved"):
        lifecycle.cleanup()

    assert (root / "pgdata").exists()
    assert (root / ".pg-cluster-ledger.json").exists()


def test_live_start_with_missing_pid_files_remains_unresolved(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    processes.identities[commands.pid] = ProcIdentity(
        commands.pid,
        123456,
        os.getuid(),
        ("postgres", "-D", str(lifecycle.config.pgdata)),
        Path("/usr/lib/postgresql/18/bin/postgres"),
    )

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        result = runner.base_dispatch(argv, timeout)
        if argv[-1] == "start":
            (root / "runtime" / "postmaster.pid").unlink()
            (root / "pgdata" / "postmaster.pid").unlink()
        return result

    commands.handler = handler
    commands.status_code = 3

    with pytest.raises(AuthSvcError, match="rollback was not proved"):
        lifecycle.start()

    assert not any(call[-1] == "stop" for call in commands.calls)
    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    assert ledger["attempt"] is not None
    assert ledger["postmaster"] is None
    with pytest.raises(AuthSvcError, match="startup attempt is unresolved"):
        lifecycle.cleanup()
    assert (root / "pgdata").exists()


def test_unproved_initdb_persistence_failure_reconstructs_command_phase(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    unproved = AuthSvcError("termination is unproved")
    unproved.lifecycle_termination_unproved = True

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0].endswith("/initdb") and "--version" not in argv:
            raise unproved
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    original_write = lifecycle._write_ledger

    def fail_unproved_phase(
        data: dict[str, Any],
        expected_identity: dict[str, int] | None = None,
    ) -> dict[str, int]:
        if data["phase"] == "termination_unproved":
            raise OSError("ledger persistence failed")
        return original_write(data, expected_identity)

    monkeypatch.setattr(lifecycle, "_write_ledger", fail_unproved_phase)
    with pytest.raises(AuthSvcError, match="termination is unproved"):
        lifecycle.initdb()

    reconstructed = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    assert ledger["phase"] == "command_in_progress"
    with pytest.raises(AuthSvcError, match="termination is unproved"):
        reconstructed.cleanup()
    assert (root / "pgdata").exists()


@pytest.mark.parametrize("failure_stage", ["password_write", "password_fsync"])
def test_password_unlink_failure_keeps_durable_record_until_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_stage: str,
) -> None:
    root = make_root(tmp_path)
    (root / "runtime").mkdir(mode=0o700)
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        credential_factory=lambda: "secret-password",
    )
    original_unlink = os.unlink

    def fault(current: str) -> None:
        if current == failure_stage:
            raise OSError("secret operation failed")

    monkeypatch.setattr(lifecycle, "_fault", fault)

    def fail_password_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
        if os.path.basename(os.fspath(path)).startswith(".initdb-pw-"):
            raise OSError("injected unlink failure")
        original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_password_unlink)
    with pytest.raises(OSError, match="secret operation failed"):
        lifecycle.initdb()

    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    password_items = [
        item for item in ledger["runtime_artifacts"] if item["name"].startswith(".initdb-pw-")
    ]
    assert len(password_items) == 1
    password_path = root / "runtime" / password_items[0]["name"]
    assert password_path.exists()
    assert password_path.read_bytes() == (
        b"" if failure_stage == "password_write" else b"secret-password"
    )
    with pytest.raises(AuthSvcError, match="cleanup is incomplete"):
        lifecycle.cleanup()
    assert (root / ".pg-cluster-ledger.json").exists()
    assert password_path.exists()
    assert (root / "pgdata").exists()

    monkeypatch.setattr(os, "unlink", original_unlink)
    lifecycle.cleanup()
    assert not password_path.exists()
    assert not (root / ".pg-cluster-ledger.json").exists()
    assert not (root / "pgdata").exists()
    assert (root / "runtime").is_dir()


def test_password_unlink_failure_after_successful_initdb_keeps_ledger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = make_root(tmp_path)
    (root / "runtime").mkdir(mode=0o700)
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    original_unlink = os.unlink

    def fail_password_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
        if os.path.basename(os.fspath(path)).startswith(".initdb-pw-"):
            raise OSError("injected unlink failure")
        original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_password_unlink)
    with pytest.raises(AuthSvcError, match="cleanup is incomplete"):
        lifecycle.initdb()

    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    password_items = [
        item for item in ledger["runtime_artifacts"] if item["name"].startswith(".initdb-pw-")
    ]
    assert len(password_items) == 1
    password_path = root / "runtime" / password_items[0]["name"]
    assert password_path.exists()
    assert ledger["phase"] == "capturing_inventory"
    with pytest.raises(AuthSvcError, match="cleanup is incomplete"):
        lifecycle.cleanup()
    assert (root / ".pg-cluster-ledger.json").exists()
    assert password_path.exists()
    assert (root / "pgdata").exists()

    monkeypatch.setattr(os, "unlink", original_unlink)
    lifecycle.cleanup()
    assert not password_path.exists()
    assert not (root / ".pg-cluster-ledger.json").exists()
    assert not (root / "pgdata").exists()


def test_substituted_password_preserved_and_cleanup_cannot_complete(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[0].endswith("/initdb") and "--version" not in argv:
            password_path = Path(
                next(item.split("=", 1)[1] for item in argv if item.startswith("--pwfile="))
            )
            replacement = password_path.with_name(password_path.name + ".foreign")
            replacement.write_text("foreign", encoding="ascii")
            password_path.unlink()
            replacement.replace(password_path)
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    with pytest.raises(OwnershipError, match="replaced"):
        lifecycle.initdb()
    password_path = next((root / "runtime").glob(".initdb-pw-*"))
    assert password_path.read_text(encoding="ascii") == "foreign"
    with pytest.raises(OwnershipError, match="replaced"):
        lifecycle.cleanup()
    assert (root / ".pg-cluster-ledger.json").exists()
    assert password_path.read_text(encoding="ascii") == "foreign"
    assert (root / "pgdata").exists()


@pytest.mark.parametrize("name", ["runtime", "sockets", "backups"])
def test_managed_root_replacement_before_start_blocks_all_mutations(
    tmp_path: Path,
    name: str,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    original = root / name
    original.rename(root / f"old-{name}")
    replacement = root / name
    replacement.mkdir(mode=0o700)

    with pytest.raises(OwnershipError, match="identity"):
        lifecycle.start()

    assert not any(call[-1] in {"start", "stop"} for call in commands.calls)
    assert not (replacement / "postgresql.log").exists()
    assert not (replacement / "postmaster.pid").exists()
    assert not list(replacement.iterdir())


def test_runtime_replacement_before_password_creation_creates_no_password(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    replaced = False

    def fault(stage: str) -> None:
        nonlocal replaced
        if stage == "before_password_file" and not replaced:
            replaced = True
            original = root / "runtime"
            original.rename(root / "old-runtime")
            (root / "runtime").mkdir(mode=0o700)

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(OwnershipError, match="identity"):
        lifecycle.initdb()

    assert not list((root / "runtime").glob(".initdb-pw-*"))
    assert not list((root / "old-runtime").glob(".initdb-pw-*"))


def test_cleanup_clears_retained_credential_when_validation_fails(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    root.chmod(0o755)

    with pytest.raises(OwnershipError, match="0700"):
        lifecycle.cleanup()

    assert credential._value == bytearray(len(credential._value))
    assert credential._consumed is True
    assert lifecycle._credential is not None
    assert lifecycle._credential._value == bytearray(len(lifecycle._credential._value))


@pytest.mark.parametrize("name", ["pgdata", "sockets", "runtime", "backups"])
def test_cancellation_at_mkdir_before_identity_has_locked_recovery(
    tmp_path: Path,
    name: str,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == f"mkdir_before_identity:{name}":
            raise KeyboardInterrupt()

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(KeyboardInterrupt):
        lifecycle.initdb()

    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    assert ledger["resources"][name]["identity"] is not None
    assert ledger["resources"][name]["created"] is True
    lifecycle.cleanup()
    assert not (root / name).exists()
    assert not (root / ".pg-cluster-ledger.json").exists()


def test_replaced_runtime_pid_file_blocks_stop_without_unlinking_foreign_file(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    initialize(lifecycle, commands, processes)
    lifecycle.start()
    runtime_pid = root / "runtime" / "postmaster.pid"
    runtime_pid.unlink()
    runtime_pid.write_text(f"{commands.pid}\n", encoding="ascii")
    (root / "pgdata" / "postmaster.pid").write_text(
        f"{commands.pid}\n",
        encoding="ascii",
    )

    with pytest.raises(OwnershipError, match="replaced"):
        lifecycle.stop()

    assert not any(call[-1] == "stop" for call in commands.calls)
    assert runtime_pid.read_text(encoding="ascii") == f"{commands.pid}\n"


def test_replaced_private_root_blocks_cleanup_and_preserves_data(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    root.rename(tmp_path / "old-private")
    replacement = make_root(tmp_path)
    (replacement / "foreign").write_text("keep", encoding="ascii")

    with pytest.raises(OwnershipError, match="private root"):
        lifecycle.cleanup()

    assert (replacement / "foreign").read_text(encoding="ascii") == "keep"
    assert not (replacement / ".pg-cluster.lock").exists()
    assert (tmp_path / "old-private" / ".pg-cluster-ledger.json").exists()
    assert (tmp_path / "old-private" / "pgdata").exists()


def test_cancellation_after_foreign_replacement_does_not_adopt_replacement(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def fault(stage: str) -> None:
        if stage == "mkdir_before_identity:pgdata":
            created = root / "pgdata"
            created.rename(root / "pgdata.owned")
            replacement = root / "pgdata"
            replacement.mkdir(mode=0o700)
            (replacement / "sentinel").write_text("keep", encoding="ascii")
            raise KeyboardInterrupt()

    lifecycle = make_lifecycle(
        tmp_path,
        commands,
        ControlledProcesses(),
        root=root,
        fault=fault,
    )
    with pytest.raises(KeyboardInterrupt):
        lifecycle.initdb()

    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    assert ledger["resources"]["pgdata"]["identity"] is None
    assert ledger["resources"]["pgdata"]["created"] is True
    assert (root / "pgdata" / "sentinel").read_text(encoding="ascii") == "keep"
    assert (root / "pgdata.owned").is_dir()

    with pytest.raises(AuthSvcError, match="unresolved"):
        lifecycle.cleanup()
    assert (root / "pgdata" / "sentinel").read_text(encoding="ascii") == "keep"
    assert (root / "pgdata.owned").is_dir()
    assert (root / ".pg-cluster-ledger.json").exists()
    ledger = json.loads((root / ".pg-cluster-ledger.json").read_text(encoding="utf-8"))
    assert ledger["resources"]["pgdata"]["identity"] is None


@pytest.mark.parametrize("tool", ["initdb", "pg_ctl", "postgres"])
@pytest.mark.parametrize("version", ["18x6", "18-6"])
def test_version_digit_mutations_are_rejected_with_distro_metadata(
    tmp_path: Path,
    tool: str,
    version: str,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)

    def handler(
        runner: ControlledCommands,
        argv: list[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        if argv[-1] == "--version":
            name = Path(argv[0]).name
            if name == tool:
                output = f"{name} (PostgreSQL) {version} (Ubuntu 18.6-0ubuntu0.26.04.1)\n"
                return subprocess.CompletedProcess(argv, 0, output.encode(), b"")
            return subprocess.CompletedProcess(
                argv,
                0,
                f"{name} (PostgreSQL) 18.6\n".encode(),
                b"",
            )
        return runner.base_dispatch(argv, timeout)

    commands.handler = handler
    lifecycle = make_lifecycle(tmp_path, commands, ControlledProcesses(), root=root)
    with pytest.raises(AuthSvcError, match=r"18\.6"):
        lifecycle.preflight()
    assert not (root / ".pg-cluster.lock").exists()


def test_fresh_root_without_ledger_creates_no_lock_for_noop_actions(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    assert lifecycle.status() == 3
    lifecycle.cleanup()
    assert not (root / ".pg-cluster.lock").exists()
    assert not list(root.iterdir())


def test_reconstructed_lifecycle_rejects_replaced_root_before_lock_creation(
    tmp_path: Path,
) -> None:
    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    ledger_text = (root / ".pg-cluster-ledger.json").read_text(encoding="utf-8")
    root.rename(tmp_path / "old-private")
    replacement = make_root(tmp_path)
    copied_ledger = replacement / ".pg-cluster-ledger.json"
    copied_ledger.write_text(ledger_text, encoding="utf-8")
    copied_ledger.chmod(0o600)
    reconstructed = make_lifecycle(tmp_path, commands, processes, root=replacement)

    with pytest.raises(OwnershipError):
        reconstructed.cleanup()

    assert not (replacement / ".pg-cluster.lock").exists()
    assert sorted(path.name for path in replacement.iterdir()) == [".pg-cluster-ledger.json"]
    assert (tmp_path / "old-private" / ".pg-cluster-ledger.json").exists()
    assert (tmp_path / "old-private" / "pgdata" / "PG_VERSION").exists()
    assert (tmp_path / "old-private" / "runtime").is_dir()


def test_cleanup_does_not_mutate_when_ledger_appears_without_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tools import pg_cluster as pg_cluster_module

    root = make_root(tmp_path)
    commands = ControlledCommands(root)
    processes = ControlledProcesses()
    lifecycle = make_lifecycle(tmp_path, commands, processes, root=root)
    credential = initialize(lifecycle, commands, processes)
    credential.clear()
    ledger_path = root / ".pg-cluster-ledger.json"
    lock_path = root / ".pg-cluster.lock"
    ledger_text = ledger_path.read_text(encoding="utf-8")
    lock_path.unlink(missing_ok=True)
    ledger_path.unlink()
    (root / "pgdata" / "owned-marker").write_text("owned\n", encoding="ascii")

    seeded = {"done": False}
    real_open = os.open

    def seeded_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        try:
            return real_open(path, flags, *args, **kwargs)
        except FileNotFoundError:
            if Path(path) == lock_path and not seeded["done"]:
                seeded["done"] = True
                ledger_path.write_text(ledger_text, encoding="utf-8")
                ledger_path.chmod(0o600)
            raise

    monkeypatch.setattr(pg_cluster_module.os, "open", seeded_open)
    reconstructed = make_lifecycle(tmp_path, commands, processes, root=root)
    with pytest.raises(AuthSvcError):
        reconstructed.cleanup()

    assert seeded["done"]
    assert not lock_path.exists()
    assert ledger_path.read_text(encoding="utf-8") == ledger_text
    assert (root / "pgdata" / "PG_VERSION").exists()
    assert (root / "pgdata" / "owned-marker").read_text(encoding="ascii") == "owned\n"
    assert not (root / "runtime" / "postgresql.log").exists()
