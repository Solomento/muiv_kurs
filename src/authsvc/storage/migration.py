"""Migration command interface for the authsvc application schema.

The migrations are executed by the ``authsvc_owner`` role only.  Every entry
point of this module - the upgrade, the schema check and the plain revision
read - proves the identity of the connected role first: ``current_user`` and
``session_user`` must both be the fixed ``authsvc_owner`` role, and that role
must not be a superuser.  A caller cannot redefine the expected identity: the
``AUTHSVC_OWNER_ROLE`` override of the previous revision is gone, so a
bootstrap or runtime DSN is refused with a controlled error by the identity
check itself, never by an incidental privilege side effect.

The owner DSN is supplied by the caller.  It is read from the environment
(``AUTHSVC_OWNER_DSN``) or passed explicitly, and it is never written to a file,
a command line or a log record.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext

from authsvc.core.errors import AuthSvcError

__all__ = [
    "OWNER_DSN_ENV",
    "OWNER_ROLE",
    "MigrationError",
    "MigrationSettings",
    "alembic_config",
    "assert_owner_identity",
    "current_revision",
    "default_ini_path",
    "owner_dsn_from_environment",
    "upgrade_to_head",
]

OWNER_DSN_ENV = "AUTHSVC_OWNER_DSN"
OWNER_ROLE = "authsvc_owner"

_OWNER_IDENTITY_QUERY = (
    "SELECT current_user, session_user, "
    "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)"
)


class MigrationError(AuthSvcError):
    """Raised when a migration cannot be prepared or executed."""


@dataclass(frozen=True, slots=True)
class MigrationSettings:
    """Everything a migration run needs, and nothing that identifies a secret.

    The DSN carries the owner password, so it is excluded from the repr: a
    settings object may be printed in a diagnostic without leaking the
    credential.
    """

    owner_dsn: str = field(repr=False)
    ini_path: Path
    script_location: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "ini_path", Path(self.ini_path))
        object.__setattr__(self, "script_location", Path(self.script_location))
        if not isinstance(self.owner_dsn, str) or not self.owner_dsn:
            raise MigrationError("an owner DSN is required to run migrations")
        if not self.ini_path.is_absolute():
            raise MigrationError("the Alembic ini path must be absolute")


def default_ini_path() -> Path:
    """Return the repository path of the shipped ``alembic.ini``."""

    return Path(__file__).resolve().parents[3] / "alembic.ini"


def owner_dsn_from_environment(environ: Mapping[str, str] | None = None) -> str:
    """Read the owner DSN from the environment.

    The DSN itself is never logged, echoed or persisted by this function; only
    its presence and its emptiness are reported.
    """

    source = os.environ if environ is None else environ
    value = source.get(OWNER_DSN_ENV, "")
    if not value or not isinstance(value, str):
        raise MigrationError(
            f"the {OWNER_DSN_ENV} environment variable must carry the owner DSN"
        )
    return value


def alembic_config(settings: MigrationSettings) -> Config:
    """Build the Alembic configuration for one migration run.

    The expected owner identity is the fixed ``authsvc_owner`` role; no
    environment variable can redefine it.
    """

    if not settings.ini_path.is_file():
        raise MigrationError("the Alembic ini file does not exist")
    config = Config(str(settings.ini_path))
    config.set_main_option("script_location", str(settings.script_location))
    config.attributes["authsvc_owner_dsn"] = settings.owner_dsn
    return config


def assert_owner_identity(connection: Any) -> None:
    """Refuse a connection that is not exactly the fixed schema owner.

    The check runs on the exact connection that will be used: ``current_user``
    and ``session_user`` must both be ``authsvc_owner`` (a DSN with
    ``options=-c role=authsvc_owner`` logs in as somebody else and keeps that
    somebody as the session user), and the role must not be a superuser.
    """

    current_user, session_user, is_superuser = connection.exec_driver_sql(
        _OWNER_IDENTITY_QUERY
    ).one()
    if current_user != OWNER_ROLE or session_user != OWNER_ROLE or is_superuser:
        raise MigrationError("the migrations may only be executed as the schema owner")


def upgrade_to_head(settings: MigrationSettings) -> None:
    """Upgrade the schema to the head revision as the owner role."""

    try:
        command.upgrade(alembic_config(settings), "head")
    except MigrationError:
        raise
    except Exception as exc:
        raise MigrationError("the migration to head failed") from exc


def current_revision(settings: MigrationSettings) -> str | None:
    """Return the revision the database currently carries, or ``None``."""

    config = alembic_config(settings)
    try:
        with _connect(config) as connection:
            assert_owner_identity(connection)
            context = MigrationContext.configure(connection)
            return context.get_current_revision()
    except MigrationError:
        raise
    except Exception as exc:
        raise MigrationError("the current revision could not be read") from exc


def _connect(config: Config) -> Any:
    from sqlalchemy import create_engine, pool

    connectable = create_engine(
        config.attributes["authsvc_owner_dsn"],
        poolclass=pool.NullPool,
        future=True,
    )
    return connectable.connect()
