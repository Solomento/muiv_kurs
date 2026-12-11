"""Alembic migration environment for the authsvc application schema.

The migration environment never reads a credential from a file.  The owner DSN is
supplied either through the ``AUTHSVC_OWNER_DSN`` environment variable or through
the ``authsvc_owner_dsn`` attribute of the Alembic ``Config`` object, which the
migration command in :mod:`authsvc.storage.migration` sets programmatically.  No
DSN is written into ``alembic.ini``, into the revision files or into a log line.

The migrations run as the fixed ``authsvc_owner`` role only.  The identity check
compares ``current_user`` and ``session_user`` with the hard-coded role name and
refuses a superuser connection; no environment variable and no Config attribute
can redefine the expected identity, so a bootstrap DSN or a DSN that only sets
``options=-c role=authsvc_owner`` is refused.

Alembic uses the declarative metadata from :mod:`authsvc.storage.models`.
The initial revision fixes the PostgreSQL 18 schema with explicit
``op.create_table`` and ``op.create_index`` calls. Later model changes leave
the published revision intact.
"""

from __future__ import annotations

import os
from logging.config import fileConfig
from typing import Any

from alembic import context
from sqlalchemy import create_engine, pool

from authsvc.storage import models as _models  # noqa: F401  (registers the metadata)
from authsvc.storage.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

OWNER_DSN_ENV = "AUTHSVC_OWNER_DSN"
OWNER_ROLE = "authsvc_owner"

_OWNER_IDENTITY_QUERY = (
    "SELECT current_user, session_user, "
    "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)"
)


def _owner_dsn() -> str:
    """Return the owner DSN from the Config attributes or the environment."""

    supplied: Any = config.attributes.get("authsvc_owner_dsn")
    if not supplied:
        supplied = os.environ.get(OWNER_DSN_ENV)
    if not supplied or not isinstance(supplied, str):
        raise RuntimeError(
            "an owner DSN is required: set the AUTHSVC_OWNER_DSN environment variable "
            "or pass authsvc_owner_dsn through the Alembic Config object"
        )
    return supplied


def run_migrations_offline() -> None:
    """Emit SQL for the configured owner DSN without connecting."""

    context.configure(
        url=_owner_dsn(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run the migrations against the owner role on a live connection."""

    connectable = create_engine(_owner_dsn(), poolclass=pool.NullPool, future=True)
    try:
        with connectable.connect() as connection:
            _assert_the_owner_role(connection)
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
                compare_server_default=True,
                transaction_per_migration=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


def _assert_the_owner_role(connection: Any) -> None:
    """Refuse to migrate as anybody but the fixed schema owner.

    The migration path belongs to ``authsvc_owner`` alone, and the expected
    identity is hard-coded: no environment variable can redefine it.  The
    check runs on the exact connection that executes the migrations, before
    any statement of them is sent: ``current_user`` and ``session_user`` must
    both be the owner role - a DSN that only assumes the role through
    ``options=-c role=...`` keeps its real login as the session user - and a
    superuser is refused as well.  The read-only check closes its own
    auto-begun transaction again, so the migration transaction below remains
    owned by Alembic alone.
    """

    current, session_user, is_superuser = connection.exec_driver_sql(
        _OWNER_IDENTITY_QUERY
    ).one()
    connection.rollback()
    if current != OWNER_ROLE or session_user != OWNER_ROLE or is_superuser:
        raise RuntimeError("the migrations may only be executed as the schema owner")


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
