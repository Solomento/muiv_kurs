"""Role provisioning and privilege probe for the authsvc application schema.

The provisioning command is executed by the isolated cluster administrator,
the only credential that may create roles.  It creates the two application
roles with separate credentials and gives the runtime role no membership in
the owner role.

The runtime grants and the schema guards are applied by the Alembic revision
``0002`` through ``tools/migrate.py upgrade`` alone: this command has no
grant-apply action, so there is no second writer of the frozen revision
outside Alembic.

Passwords are never accepted as command line arguments.  They are read either
from a file with mode 0600 or from an environment variable, and they are never
printed.

Usage::

    AUTHSVC_ADMIN_DSN=postgresql://authsvc_bootstrap:<pw>@127.0.0.1:<port>/postgres \
    AUTHSVC_OWNER_PASSWORD_FILE=/run/secrets/owner \
    AUTHSVC_RUNTIME_PASSWORD_FILE=/run/secrets/runtime \
    AUTHSVC_APP_DATABASE=authsvc \
        python tools/db_roles.py provision

    AUTHSVC_OWNER_DSN=... python tools/db_roles.py probe
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

CODE_ROOT = Path(__file__).resolve().parents[1]
if str(CODE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(CODE_ROOT / "src"))

import psycopg  # noqa: E402

from authsvc.storage.roles_sql import (  # noqa: E402
    OWNER_ROLE,
    RUNTIME_ROLE,
    RoleProvisioningError,
    collect_role_privileges,
    create_application_database,
    provision_roles,
)

ADMIN_DSN_ENV = "AUTHSVC_ADMIN_DSN"
OWNER_DSN_ENV = "AUTHSVC_OWNER_DSN"
DATABASE_ENV = "AUTHSVC_APP_DATABASE"


class _CommandError(Exception):
    """A controlled failure whose message is always safe to print."""


def _write(line: str) -> None:
    sys.stdout.write(f"{line}\n")


def _fail(line: str, code: int = 1) -> int:
    sys.stderr.write(f"{line}\n")
    return code


def _read_secret(name: str) -> str:
    """Read one credential from a 0600 file or from an environment variable.

    The failure messages report the boundary that failed, never the content.
    """

    file_variable = f"{name}_FILE"
    path = os.environ.get(file_variable, "")
    if path:
        secret_path = Path(path)
        try:
            info = secret_path.stat()
        except OSError:
            raise _CommandError(
                f"the credential file {path} named by {file_variable} cannot be read"
            ) from None
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise _CommandError(
                f"the credential file {path} must not be readable by others"
            )
        try:
            secret = secret_path.read_text(encoding="utf-8").strip()
        except OSError:
            raise _CommandError(
                f"the credential file {path} named by {file_variable} cannot be read"
            ) from None
    else:
        secret = os.environ.get(name, "")
    if not secret:
        raise _CommandError(f"the credential {name} was not supplied")
    return secret


def _provision() -> int:
    admin_dsn = os.environ.get(ADMIN_DSN_ENV, "")
    if not admin_dsn:
        return _fail(f"the {ADMIN_DSN_ENV} environment variable must carry the DSN", 2)
    database = os.environ.get(DATABASE_ENV, "authsvc")
    try:
        owner_password = _read_secret("AUTHSVC_OWNER_PASSWORD")
        runtime_password = _read_secret("AUTHSVC_RUNTIME_PASSWORD")
    except _CommandError as failure:
        return _fail(str(failure), 2)
    try:
        connection = psycopg.connect(admin_dsn, autocommit=True, connect_timeout=10)
    except psycopg.Error:
        return _fail("the provisioning could not connect to the cluster")
    try:
        with connection:
            provision_roles(
                connection,
                owner_password=owner_password,
                runtime_password=runtime_password,
                owner_role=OWNER_ROLE,
                runtime_role=RUNTIME_ROLE,
            )
            create_application_database(
                connection, database=database, owner_role=OWNER_ROLE
            )
    except RoleProvisioningError as failure:
        # the message of the refusal never carries a DSN, a password, a
        # verifier or a statement
        return _fail(f"the provisioning was refused: {failure}")
    except psycopg.Error:
        return _fail("the provisioning could not be executed against the cluster")
    except OSError:
        return _fail("the provisioning could not be executed against the cluster")
    except Exception:  # the command never prints a traceback
        return _fail("the provisioning could not be executed against the cluster")
    _write(f"the roles {OWNER_ROLE} and {RUNTIME_ROLE} are provisioned")
    _write(f"the database {database} is owned by {OWNER_ROLE}")
    return 0


def _probe() -> int:
    owner_dsn = os.environ.get(OWNER_DSN_ENV, "")
    if not owner_dsn:
        return _fail(f"the {OWNER_DSN_ENV} environment variable must carry the DSN", 2)
    try:
        with psycopg.connect(owner_dsn, autocommit=True, connect_timeout=10) as connection:
            report = collect_role_privileges(connection)
    except psycopg.Error:
        return _fail("the probe could not connect to the cluster")
    except Exception:  # the command never prints a traceback
        return _fail("the probe could not be executed against the cluster")
    _write(json.dumps(report, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "action",
        choices=("provision", "probe"),
        help="the role action to perform",
    )
    arguments = parser.parse_args(argv)
    if arguments.action == "provision":
        return _provision()
    return _probe()


if __name__ == "__main__":
    raise SystemExit(main())
