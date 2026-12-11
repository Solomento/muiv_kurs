"""Ordered, fail-safe teardown of the disposable integration cluster.

The teardown runs in a fixed order and guarantees that the private cluster is
stopped even when a diagnostic read fails, even when the setup failed, and even
when the server was started but the started flag is stale:

1. the cluster is always stopped; a stop failure or an unproved shutdown is
   recorded, and the private tree is then kept on disk;
2. the server log is scanned for the test credentials **after** the
   shutdown, so entries written during the shutdown are covered too; a scan
   failure is recorded, never raised through the cleanup;
3. the private tree is destroyed only when the shutdown was proved; a failing
   destroy is captured as a teardown outcome and never masks a failure;
4. the outcomes are reported with a fixed priority: an in-flight primary
   failure of the test run is preserved (a credential finding and a failing
   destroy are attached to it as notes), otherwise the first teardown failure
   fails the session.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

import pytest


def tear_down_cluster(cluster: Any, scan_log: Callable[[Any], bool]) -> None:
    """Stop, scan and destroy the disposable cluster; report failures safely.

    ``scan_log`` receives the cluster and reports whether a test
    credential reached the server log.  Neither this function nor any message
    it raises ever carries a credential: only booleans and the private tree
    path leave the teardown.

    A failing ``destroy`` is captured like every other teardown outcome: it
    never replaces an in-flight primary failure, which is preserved and
    carries the destroy failure as a note, and it never escapes unhandled
    when there is no primary failure - it becomes a controlled teardown
    failure of its own.
    """

    primary = sys.exc_info()[1]
    stop_failure: BaseException | None = None
    try:
        stopped = cluster.stop()
    except BaseException as exc:  # a failed stop must never skip the scan
        stopped = False
        stop_failure = exc

    leak_detected = False
    scan_failure: BaseException | None = None
    try:
        leak_detected = scan_log(cluster)
    except BaseException as exc:  # a failed scan must never skip the destroy
        scan_failure = exc

    destroy_failure: BaseException | None = None
    if stopped and stop_failure is None:
        try:
            cluster.destroy()
        except BaseException as exc:  # a failed destroy must never mask a failure
            destroy_failure = exc

    if primary is not None:
        if leak_detected:
            primary.add_note("a temporary credential also reached the server log")
        if destroy_failure is not None:
            primary.add_note("the private cluster tree could not be destroyed")
        return

    if stop_failure is not None:
        pytest.fail(
            f"the temporary cluster could not be stopped; the private tree "
            f"{cluster.root} was kept on disk"
        )
    if not stopped:
        pytest.fail(
            f"the temporary cluster did not prove its shutdown; the private tree "
            f"{cluster.root} was kept on disk"
        )
    if destroy_failure is not None:
        pytest.fail(
            f"the temporary cluster could not be destroyed; the private tree "
            f"{cluster.root} was kept on disk"
        )
    if leak_detected:
        pytest.fail("a temporary credential reached the server log")
    if scan_failure is not None:
        pytest.fail("the server log could not be scanned for credentials")
