"""Hermetic failure-injection tests for the integration cluster teardown.

No database and no foreign process is started: the cluster is a fake whose
stop, log-read, leak-scan and destroy behaviour is injected.  The regressions
prove the ordering guarantees the teardown must keep:

* the stop is attempted even when the diagnostic log read fails;
* the credential scan runs after the shutdown, so shutdown log entries are
  covered, and a scan failure never skips the destroy;
* the destroy only runs after a proved shutdown, so a failed or unproved
  shutdown keeps the private tree on disk;
* an in-flight primary failure is preserved, with the leak finding attached
  as a note instead of masking it.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

TEARDOWN_PATH = (
    Path(__file__).resolve().parents[1] / "integration" / "cluster_teardown.py"
)


def _tear_down_cluster() -> Any:
    spec = importlib.util.spec_from_file_location("cluster_teardown", TEARDOWN_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.tear_down_cluster


tear_down_cluster = _tear_down_cluster()


class FakeCluster:
    def __init__(
        self,
        *,
        stop_raises: BaseException | None = None,
        stop_result: bool = True,
        log_raises: bool = False,
        leaked: bool = False,
        destroy_raises: BaseException | None = None,
    ) -> None:
        self.root = Path("/tmp/fake-cluster-root")
        self.stop_raises = stop_raises
        self.stop_result = stop_result
        self.log_raises = log_raises
        self.leaked = leaked
        self.destroy_raises = destroy_raises
        self.stop_called = False
        self.destroy_called = False
        self.scan_ran_after_stop = False

    def stop(self) -> bool:
        self.stop_called = True
        if self.stop_raises is not None:
            raise self.stop_raises
        return self.stop_result

    def destroy(self) -> None:
        self.destroy_called = True
        if self.destroy_raises is not None:
            raise self.destroy_raises


def _scan(cluster: Any) -> bool:
    assert cluster.stop_called
    cluster.scan_ran_after_stop = cluster.stop_called
    if cluster.log_raises:
        raise OSError("injected log read failure")
    return cluster.leaked


def test_a_failed_log_read_never_skips_the_stop_or_the_destroy() -> None:
    cluster = FakeCluster(log_raises=True)
    with pytest.raises(pytest.fail.Exception, match="could not be scanned"):
        tear_down_cluster(cluster, _scan)
    assert cluster.stop_called
    assert cluster.destroy_called


def test_a_failed_stop_keeps_the_tree_and_reports_the_failure() -> None:
    cluster = FakeCluster(stop_raises=OSError("injected stop failure"))
    with pytest.raises(pytest.fail.Exception, match="could not be stopped"):
        tear_down_cluster(cluster, _scan)
    assert cluster.stop_called
    assert not cluster.destroy_called


def test_an_unproved_shutdown_keeps_the_tree() -> None:
    cluster = FakeCluster(stop_result=False)
    with pytest.raises(pytest.fail.Exception, match="did not prove its shutdown"):
        tear_down_cluster(cluster, _scan)
    assert cluster.stop_called
    assert not cluster.destroy_called


def test_the_scan_runs_after_the_stop() -> None:
    cluster = FakeCluster()
    tear_down_cluster(cluster, _scan)
    assert cluster.scan_ran_after_stop


def test_a_leaked_credential_fails_the_session() -> None:
    cluster = FakeCluster(leaked=True)
    with pytest.raises(pytest.fail.Exception, match="reached the server log"):
        tear_down_cluster(cluster, _scan)
    assert cluster.destroy_called


def test_a_clean_teardown_destroys_the_tree_quietly() -> None:
    cluster = FakeCluster()
    tear_down_cluster(cluster, _scan)
    assert cluster.stop_called
    assert cluster.destroy_called


def _raise_through_teardown(cluster: FakeCluster) -> None:
    try:
        raise RuntimeError("the setup failed before the teardown")
    finally:
        tear_down_cluster(cluster, _scan)


def test_a_primary_failure_is_preserved_with_the_leak_as_a_note() -> None:
    cluster = FakeCluster(leaked=True)
    with pytest.raises(RuntimeError, match="the setup failed") as caught:
        _raise_through_teardown(cluster)
    assert caught.value.__notes__  # type: ignore[attr-defined]
    assert any(
        "reached the server log" in note for note in caught.value.__notes__  # type: ignore[attr-defined]
    )
    assert cluster.destroy_called


def test_a_primary_failure_is_preserved_even_when_the_stop_fails() -> None:
    cluster = FakeCluster(stop_raises=OSError("injected stop failure"))
    with pytest.raises(RuntimeError, match="the setup failed") as caught:
        _raise_through_teardown(cluster)
    assert caught.value is not cluster.stop_raises
    assert not cluster.destroy_called


def test_a_destroy_failure_is_a_controlled_teardown_failure() -> None:
    """Without a primary failure a failing destroy fails the session itself."""

    cluster = FakeCluster(destroy_raises=OSError("injected destroy failure"))
    with pytest.raises(pytest.fail.Exception, match="could not be destroyed"):
        tear_down_cluster(cluster, _scan)
    assert cluster.stop_called
    assert cluster.destroy_called


def test_a_primary_failure_is_preserved_when_the_destroy_also_fails() -> None:
    """The destroy failure never replaces the primary failure."""

    cluster = FakeCluster(destroy_raises=OSError("injected destroy failure"))
    with pytest.raises(RuntimeError, match="the setup failed") as caught:
        _raise_through_teardown(cluster)
    assert caught.value is not cluster.destroy_raises
    assert any(
        "could not be destroyed" in note for note in caught.value.__notes__  # type: ignore[attr-defined]
    )
    assert cluster.destroy_called


def test_a_destroy_failure_is_never_raised_raw() -> None:
    """The destroy failure never escapes the teardown as its own exception."""

    cluster = FakeCluster(destroy_raises=RuntimeError("injected destroy failure"))
    with pytest.raises(pytest.fail.Exception) as caught:
        tear_down_cluster(cluster, _scan)
    assert "injected destroy failure" not in str(caught.value)
