"""Server-side path guard tests: resolve_allowed_path.

Contract: ``resolve_allowed_path(base, candidate) -> Path`` resolves links
server-side, checks containment after resolution, rejects runtime state under
``/mnt``, and allows only the ext4 and tmpfs filesystems. The
filesystem type is detected from the OS after resolution - a caller-provided
label is never trusted and the public production signature carries NO
filesystem override; tests that need a fake reader monkeypatch the private
module-level ``native_filesystem_type`` seam instead.

Rejection diagnostics are fixed safe text: supplied path content (newlines,
oversized strings) is never echoed into a ConfigError. Unresolved symlink
cycles are rejected while legitimate nonexistent intended children and
dangling in-base links stay allowed.

Native filesystem expectations are capability-gated. Portable containment
positives use the private reader seam when pytest's temp root is not on an
allowed filesystem; real probes run only where the required mount exists.
Windows junction handling belongs to the client and is out of scope. Linux server guard
only.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

import authsvc.model.paths as paths_module
from authsvc.core.errors import ConfigError
from authsvc.model.paths import (
    ALLOWED_RUNTIME_FILESYSTEMS,
    RUNTIME_STATE_REJECTED_PREFIX,
    native_filesystem_type,
    resolve_allowed_path,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def base_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A controlled base that is portable across temp-root filesystems."""
    (base_dir := tmp_path / "stand-root").mkdir()
    (base_dir / "pgdata").mkdir()
    if native_filesystem_type(tmp_path) not in ALLOWED_RUNTIME_FILESYSTEMS:
        monkeypatch.setattr(paths_module, "native_filesystem_type", _fake_reader("tmpfs"))
    return base_dir


def _fake_reader(fstype: str):
    def reader(path: Path) -> str:
        return fstype

    return reader


def _rejects(base: Path | str, candidate: Path | str) -> ConfigError:
    with pytest.raises(ConfigError) as excinfo:
        resolve_allowed_path(base, candidate)
    return excinfo.value


# --------------------------------------------------------------------------- #
# containment
# --------------------------------------------------------------------------- #


def test_existing_directory_inside_base_is_allowed(base_dir: Path) -> None:
    resolved = resolve_allowed_path(base_dir, "pgdata")
    assert resolved == (base_dir / "pgdata").resolve()
    assert resolved.is_dir()


def test_nonexisting_intended_child_is_allowed(base_dir: Path) -> None:
    resolved = resolve_allowed_path(base_dir, "pgdata/new-cluster")
    assert resolved == (base_dir / "pgdata" / "new-cluster").resolve()
    assert not resolved.exists()


def test_dotdot_that_stays_inside_is_allowed(base_dir: Path) -> None:
    resolved = resolve_allowed_path(base_dir, "pgdata/../socket-dir")
    assert resolved == (base_dir / "socket-dir").resolve()


def test_relative_escape_is_rejected(base_dir: Path) -> None:
    with pytest.raises(ConfigError, match="outside"):
        resolve_allowed_path(base_dir, "../elsewhere")


def test_absolute_candidate_inside_base_is_allowed(base_dir: Path) -> None:
    resolved = resolve_allowed_path(base_dir, base_dir / "pgdata")
    assert resolved == (base_dir / "pgdata").resolve()


def test_absolute_candidate_outside_base_is_rejected(base_dir: Path) -> None:
    with pytest.raises(ConfigError, match="outside"):
        resolve_allowed_path(base_dir, "/etc/passwd")


def test_sibling_with_common_prefix_is_not_contained(base_dir: Path) -> None:
    sibling = base_dir.parent / (base_dir.name + "-evil")
    sibling.mkdir()
    try:
        with pytest.raises(ConfigError, match="outside"):
            resolve_allowed_path(base_dir, f"../{sibling.name}/pgdata")
    finally:
        sibling.rmdir()


# --------------------------------------------------------------------------- #
# symlink resolution (server-side)
# --------------------------------------------------------------------------- #


def test_symlink_to_inside_is_allowed(base_dir: Path) -> None:
    link = base_dir / "pgdata-link"
    os.symlink(base_dir / "pgdata", link)
    resolved = resolve_allowed_path(base_dir, "pgdata-link/new-cluster")
    assert resolved == (base_dir / "pgdata" / "new-cluster").resolve()


def test_symlink_escaping_base_is_rejected(base_dir: Path) -> None:
    outside = Path(tempfile.mkdtemp(prefix="pathguard-outside-"))
    try:
        link = base_dir / "escape"
        os.symlink(outside, link)
        with pytest.raises(ConfigError, match="outside"):
            resolve_allowed_path(base_dir, "escape/child")
    finally:
        shutil.rmtree(outside)


def test_symlink_chain_escaping_base_is_rejected(base_dir: Path) -> None:
    outside = Path(tempfile.mkdtemp(prefix="pathguard-outside-"))
    try:
        os.symlink(outside, base_dir / "hop-1")
        os.symlink(base_dir / "hop-1", base_dir / "hop-2")
        with pytest.raises(ConfigError, match="outside"):
            resolve_allowed_path(base_dir, "hop-2/child")
    finally:
        shutil.rmtree(outside)


def test_directory_symlink_base_is_resolved_before_containment(base_dir: Path) -> None:
    holder = Path(tempfile.mkdtemp(prefix="pathguard-holder-"))
    try:
        base_link = holder / "stand-link"
        os.symlink(base_dir, base_link)
        allowed = resolve_allowed_path(base_link, "pgdata/child")
        assert allowed == (base_dir / "pgdata" / "child").resolve()
        os.symlink(holder, base_dir / "base-loop-link")
        with pytest.raises(ConfigError, match="outside"):
            resolve_allowed_path(base_dir / "base-loop-link", "../holder-only/child")
    finally:
        shutil.rmtree(holder)


# --------------------------------------------------------------------------- #
# Runtime directories under the mount prefix
# --------------------------------------------------------------------------- #


def test_mnt_candidate_is_rejected_even_when_nonexistent(base_dir: Path) -> None:
    with pytest.raises(ConfigError, match="/mnt"):
        resolve_allowed_path(base_dir, "/mnt/does-not-exist-at-all/child")


def test_mnt_base_is_rejected() -> None:
    if not _host_has_mount("/mnt/e", "9p"):
        pytest.skip("host lacks the /mnt/e 9p drvfs exposure")
    assert Path("/mnt/e").is_dir(), "host contract: /mnt/e exists (9p drvfs)"
    with pytest.raises(ConfigError, match="/mnt"):
        resolve_allowed_path("/mnt/e", "stand-data")
    if not Path("/mnt").is_dir():
        pytest.skip("host lacks /mnt")
    with pytest.raises(ConfigError, match="/mnt"):
        resolve_allowed_path("/mnt", "child")


def test_mnt_prefix_is_componentwise_not_lexical(base_dir: Path) -> None:
    """A partial directory name does not match the reserved mount prefix."""
    holder = Path(tempfile.mkdtemp(prefix="mnt-evil-"))
    try:
        resolved = resolve_allowed_path(holder.parent, holder.name + "/child")
        assert resolved == (holder / "child").resolve()
    finally:
        shutil.rmtree(holder)


def test_runtime_state_prefix_constant_is_pinned() -> None:
    assert RUNTIME_STATE_REJECTED_PREFIX == "/mnt"


# --------------------------------------------------------------------------- #
# invalid base / candidate
# --------------------------------------------------------------------------- #


def test_invalid_base_is_rejected(base_dir: Path) -> None:
    with pytest.raises(ConfigError, match="base"):
        resolve_allowed_path(base_dir / "missing", "child")
    file_base = base_dir / "pgdata" / ".." / "pgdata" / "file.txt"
    file_base.write_text("x")
    with pytest.raises(ConfigError, match="directory"):
        resolve_allowed_path(file_base, "child")
    with pytest.raises(ConfigError, match="absolute"):
        resolve_allowed_path("relative/base", "child")


@pytest.mark.parametrize("bad_candidate", [None, 42, 1.5, ["x"]])
def test_invalid_candidate_type_is_a_type_error(base_dir: Path, bad_candidate: object) -> None:
    with pytest.raises(TypeError):
        resolve_allowed_path(base_dir, bad_candidate)  # type: ignore[arg-type]


def test_empty_or_nul_candidate_is_rejected(base_dir: Path) -> None:
    with pytest.raises(ConfigError, match="candidate"):
        resolve_allowed_path(base_dir, "   ")
    with pytest.raises(ConfigError, match="candidate"):
        resolve_allowed_path(base_dir, "bad\x00name")


def test_bad_base_type_is_a_type_error() -> None:
    for bad in (None, 42, ["x"]):
        with pytest.raises(TypeError):
            resolve_allowed_path(bad, "child")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# filesystem type: production-native detection, private test seam only
# --------------------------------------------------------------------------- #


def test_allowed_runtime_filesystems_constant_is_pinned() -> None:
    assert frozenset({"ext4", "tmpfs"}) == ALLOWED_RUNTIME_FILESYSTEMS
    assert isinstance(ALLOWED_RUNTIME_FILESYSTEMS, frozenset)


def test_public_filesystem_override_is_not_part_of_the_api(base_dir: Path) -> None:
    """The production guard accepts no caller filesystem override; the
    public interface is (base, candidate) -> Path and always detects the real
    OS mount metadata itself."""
    with pytest.raises(TypeError):
        resolve_allowed_path(base_dir, "pgdata/child", detect_filesystem=_fake_reader("ext4"))
    with pytest.raises(TypeError):
        resolve_allowed_path(base_dir, "pgdata/child", detect_filesystem=None)


def test_real_proc_mount_is_rejected_by_native_detection() -> None:
    """Real negative: /proc is a real 'proc' filesystem and must be rejected
    by actual native detection, not by any injected label (capability-gated)."""
    if not _host_has_mount("/proc", "proc"):
        pytest.skip("host lacks a proc filesystem at /proc")
    assert Path("/proc").is_dir()
    assert native_filesystem_type(Path("/proc")) == "proc"
    exc = _rejects("/proc", "version")
    assert "filesystem" in str(exc)


@pytest.mark.parametrize("fstype", ["9p", "drvfs", "btrfs", "vfat", "ntfs3", "cifs", ""])
def test_unsupported_filesystem_is_rejected_via_private_seam(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    monkeypatch.setattr(paths_module, "native_filesystem_type", _fake_reader(fstype))
    exc = _rejects(base_dir, "pgdata/child")
    assert "filesystem" in str(exc)


@pytest.mark.parametrize("fstype", ["ext4", "tmpfs"])
def test_supported_filesystem_passes_via_private_seam(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch, fstype: str
) -> None:
    monkeypatch.setattr(paths_module, "native_filesystem_type", _fake_reader(fstype))
    resolved = resolve_allowed_path(base_dir, "pgdata/child")
    assert resolved == (base_dir / "pgdata" / "child").resolve()


def test_private_seam_receives_the_resolved_path(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Path] = []

    def reader(path: Path) -> str:
        seen.append(path)
        return "tmpfs"

    monkeypatch.setattr(paths_module, "native_filesystem_type", reader)
    resolve_allowed_path(base_dir, "pgdata/../pgdata/child")
    assert seen == [(base_dir / "pgdata" / "child").resolve()]


def _host_has_mount(path_str: str, fstype: str) -> bool:
    """Capability check against the raw host mount table."""
    try:
        raw = Path("/proc/mounts").read_text(encoding="utf-8")
    except OSError:
        return False
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == path_str and parts[2] == fstype:
            return True
    return False


def test_native_reader_detects_actual_mount_types() -> None:
    """The reader detects from the OS mount table; caller labels are never
    used. Host-specific expectations are capability-gated: each
    probe runs only when this host really has that mount of that type."""
    for path_str, expected in (
        ("/dev/shm", "tmpfs"),
        ("/tmp", "tmpfs"),
        ("/mnt/e", "9p"),
        ("/proc", "proc"),
    ):
        if not _host_has_mount(path_str, expected):
            pytest.skip(f"host lacks a {expected} mount at {path_str}")
        assert native_filesystem_type(Path(path_str)) == expected


# --------------------------------------------------------------------------- #
# mount-table parser robustness
# --------------------------------------------------------------------------- #


def test_synthetic_stacked_mount_last_match_wins_at_equal_depth(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Equal-depth stacked mounts use the last entry and fail closed when it is disallowed."""
    mount_point = base_dir.resolve()
    allowed_table = paths_module._parse_mount_table(
        f"/dev/sda {mount_point} ext4 rw 0 0\n/dev/sdb {mount_point} tmpfs rw 0 0\n"
    )
    assert paths_module._detect(allowed_table, mount_point / "pgdata" / "child") == "tmpfs"

    def reader(path: Path) -> str:
        return paths_module._detect(allowed_table, path)

    monkeypatch.setattr(paths_module, "native_filesystem_type", reader)
    resolved = resolve_allowed_path(base_dir, "pgdata/child")
    assert resolved == (base_dir / "pgdata" / "child").resolve()

    disallowed_table = paths_module._parse_mount_table(
        f"/dev/sda {mount_point} ext4 rw 0 0\n/dev/sdb {mount_point} 9p rw 0 0\n"
    )
    assert paths_module._detect(disallowed_table, mount_point / "pgdata" / "child") == "9p"

    def disallowed_reader(path: Path) -> str:
        return paths_module._detect(disallowed_table, path)

    monkeypatch.setattr(paths_module, "native_filesystem_type", disallowed_reader)
    with pytest.raises(ConfigError, match="filesystem"):
        resolve_allowed_path(base_dir, "pgdata/child")


def test_synthetic_rootfs_line_does_not_shadow_the_real_root() -> None:
    table = paths_module._parse_mount_table("rootfs / rootfs rw 0 0\n/dev/sdd / ext4 rw 0 0\n")
    assert paths_module._detect(table, Path("/home/x")) == "ext4"


def test_deeper_mount_point_wins_over_ancestor() -> None:
    table = paths_module._parse_mount_table("/dev/sdd / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n")
    assert paths_module._detect(table, Path("/run/user/1002/x")) == "tmpfs"
    assert paths_module._detect(table, Path("/home/x")) == "ext4"


def test_mount_point_octal_escapes_are_decoded() -> None:
    table = paths_module._parse_mount_table(
        "tmpfs /media/tmp\\040dir tmpfs rw 0 0\n"
        "none /x/a\\012b tmpfs rw 0 0\n"
        "none /x/ta\\011b tmpfs rw 0 0\n"
        "none /x/back\\134slash tmpfs rw 0 0\n"
    )
    assert paths_module._detect(table, Path("/media/tmp dir/child")) == "tmpfs"
    assert paths_module._detect(table, Path("/x/a\nb")) == "tmpfs"
    assert paths_module._detect(table, Path("/x/ta\tb")) == "tmpfs"
    assert paths_module._detect(table, Path("/x/back\\slash")) == "tmpfs"


def test_detect_without_matching_mount_reports_empty() -> None:
    """A table that lists no ancestor of the path (here: no root entry at
    all) yields the empty detection; the caller's allowlist then rejects."""
    table = paths_module._parse_mount_table("/dev/sda /media/x ext4 rw 0 0\n")
    assert paths_module._detect(table, Path("/other/tree/child")) == ""


@pytest.mark.parametrize("failure", ["oserror", "decode", "garbage"])
def test_mount_table_read_failure_is_a_fixed_config_error(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """A missing/unreadable/undecodable mount table fails closed through the
    domain error, never a raw OSError or UnicodeDecodeError."""
    if failure == "oserror":

        def reader() -> str:
            raise OSError("no proc")
    elif failure == "decode":

        def reader() -> str:
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte")
    else:

        def reader() -> str:
            raise ValueError("garbage from the metadata source")

    # The portable base fixture may substitute a tmpfs reader on unsupported
    # temp roots. Restore the native reader so this test exercises the real
    # mount-metadata failure path when validation reaches filesystem detection.
    monkeypatch.setattr(paths_module, "native_filesystem_type", native_filesystem_type)
    monkeypatch.setattr(paths_module, "_read_mounts_text", reader)
    with pytest.raises(ConfigError, match="mount metadata"):
        resolve_allowed_path(base_dir, "pgdata/child")


# --------------------------------------------------------------------------- #
# safe rejection diagnostics
# --------------------------------------------------------------------------- #


def test_control_character_paths_are_rejected_as_config_error(base_dir: Path) -> None:
    """A newline/control-bearing path must raise the domain ConfigError with
    fixed safe text, never a raw ValueError from core message validation."""
    for bad in ("/tmp/pathguard-newline\nprobe", "bad\ttab", "carriage\rreturn", "nul\x01byte"):
        exc = _rejects(base_dir, bad)
        assert "control" in str(exc)
        assert "\n" not in str(exc)
        assert "\t" not in str(exc)
        assert "\r" not in str(exc)
    exc = _rejects(Path("b\nase"), "child")
    assert "control" in str(exc)


def test_oversized_path_is_rejected_as_config_error(base_dir: Path) -> None:
    """A 10k-character path must not blow past the core message cap."""
    huge = "/" + "a" * 10000
    exc = _rejects(base_dir, huge)
    assert len(str(exc)) <= 512
    assert "aaaa" not in str(exc)


def test_rejection_diagnostics_never_echo_supplied_paths(base_dir: Path) -> None:
    """No supplied path content reaches any rejection diagnostic."""
    marker = "zzEch0Pr0be"
    for bad in (f"../{marker}-escape", f"/tmp/{marker}-absolute", f"/mnt/{marker}-mnt"):
        exc = _rejects(base_dir, bad)
        assert marker not in str(exc)
        assert len(str(exc)) <= 512


# --------------------------------------------------------------------------- #
# invalid Unicode path text
# --------------------------------------------------------------------------- #


def test_unpaired_surrogate_paths_are_rejected_as_config_error(base_dir: Path) -> None:
    """An unpaired high/low surrogate cannot be encoded by the OS; the
    guard must reject such base/candidate text as a fixed ConfigError, never
    surface a raw UnicodeEncodeError from OS path encoding."""
    for bad in ("bad\ud800", "bad\udc00", "mixed\ud800tail", "\udfff"):
        exc = _rejects(base_dir, bad)
        assert "strict UTF-8" in str(exc)
        assert len(str(exc)) <= 512
        assert "\ud800" not in str(exc)
    for bad_base in ("/tmp/bad\ud800", "/tmp/bad\udc00"):
        exc = _rejects(bad_base, "child")
        assert "strict UTF-8" in str(exc)
        assert len(str(exc)) <= 512


def test_surrogate_via_json_escape_is_rejected_as_config_error(base_dir: Path) -> None:
    """A lone surrogate can arrive from a JSON \\ud800 escape; the guard
    still rejects it as ConfigError with fixed text."""
    candidate = json.loads('"bad\\ud800-child"')
    assert candidate == "bad\ud800-child"
    exc = _rejects(base_dir, candidate)
    assert "strict UTF-8" in str(exc)


def test_normal_non_ascii_and_cyrillic_paths_work(base_dir: Path) -> None:
    """Acceptance: valid non-ASCII (Cyrillic) path text keeps working."""
    base = base_dir / "стенд-данные"
    base.mkdir()
    (base / "журналы").mkdir()
    resolved = resolve_allowed_path(base, "журналы/pgdata")
    assert resolved == (base / "журналы" / "pgdata").resolve()
    resolved = resolve_allowed_path(base, "новый-каталог/сокет")
    assert resolved == (base / "новый-каталог" / "сокет").resolve()
    assert not resolved.exists()


# --------------------------------------------------------------------------- #
# unresolved symlink cycles vs legitimate nonexistent children
# --------------------------------------------------------------------------- #


def test_self_symlink_loop_is_rejected(base_dir: Path) -> None:
    """A self-referential link resolves to nothing and must be rejected."""
    os.symlink("loop", base_dir / "loop")
    exc = _rejects(base_dir, "loop")
    assert "cycle" in str(exc)


def test_symlink_chain_loop_is_rejected(base_dir: Path) -> None:
    """A two-link cycle a -> b -> a must be rejected, with or without a tail."""
    os.symlink("b", base_dir / "a")
    os.symlink("a", base_dir / "b")
    assert "cycle" in str(_rejects(base_dir, "a/child"))
    assert "cycle" in str(_rejects(base_dir, "b"))


def test_component_through_a_file_is_rejected(base_dir: Path) -> None:
    """A child under an existing regular file resolves to nothing real."""
    (base_dir / "plain.txt").write_text("x")
    assert "not a directory" in str(_rejects(base_dir, "plain.txt/child"))


def test_dangling_symlink_to_inside_is_a_nonexistent_child(base_dir: Path) -> None:
    """Boundary: a dangling in-base link targets a not-yet-created path; its
    resolution (the intended target) stays an allowed nonexistent child."""
    os.symlink(base_dir / "future-dir", base_dir / "dangling")
    resolved = resolve_allowed_path(base_dir, "dangling/child")
    assert resolved == (base_dir / "future-dir" / "child").resolve()
    assert not resolved.exists()


def test_real_native_tmpfs_probe_under_tmp(base_dir: Path) -> None:
    """Capability-gated: the tmpfs assertion runs only when the
    pytest temp root really is tmpfs; the containment probe itself proves the
    guard accepts a supported native filesystem."""
    detected = native_filesystem_type(base_dir)
    if detected != "tmpfs":
        pytest.skip(f"pytest temp root is on {detected!r}, not tmpfs")
    resolved = resolve_allowed_path(base_dir, "pgdata/child")
    assert resolved == (base_dir / "pgdata" / "child").resolve()
    assert native_filesystem_type(resolved) == "tmpfs"


def test_real_native_tmpfs_probe_dev_shm() -> None:
    if not (_host_has_mount("/dev/shm", "tmpfs") and Path("/dev/shm").is_dir()):
        pytest.skip("host lacks a tmpfs /dev/shm")
    holder = Path(tempfile.mkdtemp(prefix="pathguard-shm-", dir="/dev/shm"))
    try:
        resolved = resolve_allowed_path(holder, "stand-socket/child")
        assert resolved == (holder / "stand-socket" / "child").resolve()
    finally:
        shutil.rmtree(holder)


def test_real_native_ext4_probe_read_only() -> None:
    ext4_mounts = [
        line.split()[1]
        for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
        if line.split()[2] == "ext4" and line.split()[1] == "/"
    ]
    if not ext4_mounts:
        pytest.skip("no read-only ext4 mount point available on this host")
    resolved = resolve_allowed_path(Path("/"), "home/nonexistent-pathguard-probe-child")
    assert resolved == Path("/home/nonexistent-pathguard-probe-child").resolve()
    assert not resolved.exists()


def test_real_native_rejection_of_drvfs_mount() -> None:
    if not (_host_has_mount("/mnt/e", "9p") and Path("/mnt/e").is_dir()):
        pytest.skip("host lacks the /mnt/e 9p drvfs exposure")
    with pytest.raises(ConfigError, match="/mnt"):
        resolve_allowed_path("/mnt/e", "stand-data")
