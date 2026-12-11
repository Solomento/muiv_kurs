"""Clock port: the injectable source of time for the whole service.

Single responsibility: declare the port the plan specifies (``now() -> aware
datetime``) and provide the one implementation of it that reads the system clock.

Why a port rather than a direct call: every other module must take time from an
injected ``Clock`` so that behaviour depending on time can be tested without waiting.
Within the core package, ``tests/unit/test_core_hygiene.py`` reports a direct or
aliased *syntactic* clock call outside this module as a purity violation. That check
is an AST gate over the source text of ``src/authsvc/core``: it sees direct calls and
import-aliased calls, not values retrieved dynamically (``getattr(datetime, "now")``,
subscription through ``datetime.__dict__``, or a callable fetched at run time and stored
under another name). No current core source uses such a retrieval, and none is claimed
to be covered. The gate scans ``src/authsvc/core`` only; extending it to the rest of the
application is a later, separately assigned gate and is not enforced or claimed here.

The returned datetime is always timezone aware (UTC), because a naive value cannot be
ordered against an aware one and would make stored timestamps ambiguous.

Clock semantics, stated explicitly: :class:`SystemClock` reads the operating system's
*wall clock* (``datetime.now(UTC)``). A wall clock is not monotonic - an NTP
correction or a manual adjustment can move it backwards - so ``now()`` timestamps an
event but does not order events and does not measure elapsed time. Two readings of
``now()`` are not guaranteed to be non-decreasing, and their difference is not
elapsed time. Lease, timeout and TTL logic must not subtract two ``now()`` readings; it
must use the separate monotonic helper the standard library already provides
(``time.monotonic()``), which no module in this package reads directly outside the
hygiene gate's syntactic confinement rule. Adding a monotonic member to this port would
be new API and is deliberately not done here; a run-level monotonic port, if one is
ever needed, belongs to the run executor that owns that behaviour and its own contract.

Pure by contract: reads no environment variable, no file and no network.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

__all__ = ["Clock", "SystemClock"]


@runtime_checkable
class Clock(Protocol):
    """Source of the current time, as declared in the public interface of the core package.

    ``now()`` is a wall-clock reading (UTC in every shipped implementation) and
    carries no monotonicity guarantee; see the module docstring for the full
    semantics.
    """

    def now(self) -> datetime:
        """Return the current instant as a timezone-aware datetime."""
        ...


class SystemClock:
    """The system wall clock, returned in UTC.

    This is the concrete implementation used at run time. It performs no I/O beyond
    reading the system clock itself. If a deployment ever needs another time source, it
    is a new implementation of the same port, not a change to any caller. ``now()``
    reads the wall clock: differences of two readings are not elapsed time; the
    separate monotonic helper (``time.monotonic()``) exists for that.
    """

    __slots__ = ()

    def now(self) -> datetime:
        return datetime.now(UTC)
