"""Single source of identifier creation.

Single responsibility: create environment identifiers. The plan declares
``new_env_id: uuid4(); single source of id creation``, so inside the core package this
module is the only place that calls a uuid constructor; every other core module asks it
for an id. ``tests/unit/test_core_hygiene.py`` checks that for ``src/authsvc/core``
only, and the check is alias-aware over the AST: ``from uuid import uuid7 as fresh``
followed by ``fresh()`` is classified as a uuid7 call, and importing a uuid constructor
outside this module is a violation even when it is never called. Its actual scope is
syntactic - direct calls and calls through a statically imported alias. A constructor
obtained dynamically at run time (``getattr(uuid, "uuid7")``, a lookup through
``uuid.__dict__``, or a callable fetched and stored under another name) is outside what
this AST gate can see; no current core source uses such a retrieval, and no claim of
complete enforcement against it is made here. Modules outside the core package are not
covered by that check either: a whole-application gate is later, separately assigned
work, and no claim is made about it.

Identifiers are always fresh and never derived from anything (name, counter, label or
time): a derived uuid would make an identifier predictable.

Pure by contract: no I/O, no environment access, no application imports.
"""

from __future__ import annotations

from uuid import UUID, uuid4

__all__ = ["new_env_id"]


def new_env_id() -> UUID:
    """Return a fresh environment identifier."""
    return uuid4()
