"""Shared fixtures for the PostgreSQL integration tests.

The suite always provisions **its own disposable cluster** under the native
temporary directory.  It never connects to a cluster, a database or a role that
somebody else owns, and it never drops an object that it did not create
itself.  Every scratch database carries a random name and is removed again in
a ``finally`` block.

The cluster is started only when ``AUTHSVC_INTEGRATION=1`` is set, so the
ordinary unit marker selection never starts a database.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg
import pytest
from sqlalchemy.engine import make_url

from authsvc.storage.migration import MigrationSettings, default_ini_path, upgrade_to_head
from authsvc.storage.roles_sql import create_application_database, provision_roles

from .cluster_teardown import tear_down_cluster
from .pg_harness import TemporaryPostgresCluster

CODE_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = CODE_ROOT / "migrations"

PROVISION_ENV = "AUTHSVC_INTEGRATION"
BOOTSTRAP_ROLE = "authsvc_bootstrap"


@dataclass(frozen=True, slots=True)
class DatabaseUnderTest:
    """Connection facts for the database the integration tests exercise.

    The DSNs carry the role passwords, so they are excluded from the repr: a
    fixture value may be printed in a diagnostic without leaking a credential.
    """

    owner_dsn: str = field(repr=False)
    runtime_dsn: str = field(repr=False)
    admin_dsn: str = field(repr=False)
    port: int
    database: str
    filesystem: str
    server_log_path: Path
    owner_role: str = "authsvc_owner"
    runtime_role: str = "authsvc_runtime"

    def _libpq_dsn(self, dsn: str) -> str:
        url = make_url(dsn)
        return url.render_as_string(hide_password=False).replace(
            "postgresql+psycopg://", "postgresql://", 1
        )

    def owner_dsn_for(self, database: str) -> str:
        url = make_url(self.owner_dsn).set(database=database)
        return url.render_as_string(hide_password=False)

    def runtime_dsn_for(self, database: str) -> str:
        url = make_url(self.runtime_dsn).set(database=database)
        return url.render_as_string(hide_password=False)

    def connect_owner(self, database: str | None = None) -> psycopg.Connection[Any]:
        connection = psycopg.connect(
            self._libpq_dsn(self.owner_dsn_for(database) if database else self.owner_dsn),
            connect_timeout=10,
        )
        connection.autocommit = True
        return connection

    def connect_runtime(self, database: str | None = None) -> psycopg.Connection[Any]:
        connection = psycopg.connect(
            self._libpq_dsn(
                self.runtime_dsn_for(database) if database else self.runtime_dsn
            ),
            connect_timeout=10,
        )
        connection.autocommit = True
        return connection

    def connect_admin(self, database: str = "postgres") -> psycopg.Connection[Any]:
        url = make_url(self.admin_dsn).set(database=database)
        connection = psycopg.connect(
            self._libpq_dsn(url.render_as_string(hide_password=False)),
            connect_timeout=10,
        )
        connection.autocommit = True
        return connection

    def server_log(self) -> str:
        """Return the content of the cluster's own server log."""

        return self.server_log_path.read_text(encoding="utf-8", errors="replace")

    def owner_settings(self, database: str | None = None) -> MigrationSettings:
        return MigrationSettings(
            owner_dsn=self.owner_dsn_for(database) if database else self.owner_dsn,
            ini_path=default_ini_path(),
            script_location=MIGRATIONS_DIR,
        )

    def runtime_settings(self, database: str | None = None) -> MigrationSettings:
        return MigrationSettings(
            owner_dsn=self.runtime_dsn_for(database) if database else self.runtime_dsn,
            ini_path=default_ini_path(),
            script_location=MIGRATIONS_DIR,
        )


@pytest.fixture(scope="session")
def database() -> Iterator[DatabaseUnderTest]:
    """Provide the disposable database under test and tear it down again."""

    if os.environ.get(PROVISION_ENV) != "1":
        pytest.skip(f"set {PROVISION_ENV}=1 to provision the temporary integration cluster")

    cluster = TemporaryPostgresCluster()
    try:
        cluster.initialise()
        cluster.start()
        with cluster.connect_admin() as admin:
            provision_roles(
                admin,
                owner_password=cluster.owner_password,
                runtime_password=cluster.runtime_password,
            )
            create_application_database(admin, database=cluster.database)
        upgrade_to_head(
            MigrationSettings(
                owner_dsn=cluster.owner_dsn(),
                ini_path=default_ini_path(),
                script_location=MIGRATIONS_DIR,
            )
        )
        yield DatabaseUnderTest(
            owner_dsn=cluster.owner_dsn(),
            runtime_dsn=cluster.runtime_dsn(),
            admin_dsn=cluster.dsn(BOOTSTRAP_ROLE, cluster.admin_password, database="postgres"),
            port=cluster.port,
            database=cluster.database,
            filesystem=cluster.filesystem_type(),
            server_log_path=cluster.server_log_path,
        )
    finally:
        tear_down_cluster(cluster, _credential_leaked_into_the_log)


def _credential_leaked_into_the_log(cluster: TemporaryPostgresCluster) -> bool:
    """Report whether a temporary credential reached the server log.

    The credentials are never part of the return value or of a message: only
    the boolean outcome leaves this function.
    """

    content = cluster.server_log()
    return any(
        secret in content
        for secret in (
            cluster.owner_password,
            cluster.runtime_password,
            cluster.admin_password,
        )
    )


@pytest.fixture
def owner_connection(database: DatabaseUnderTest) -> Iterator[psycopg.Connection[Any]]:
    """A connection that acts as the schema owner."""

    with database.connect_owner() as connection:
        yield connection


@pytest.fixture
def runtime_connection(database: DatabaseUnderTest) -> Iterator[psycopg.Connection[Any]]:
    """A connection that acts as the application runtime role."""

    with database.connect_runtime() as connection:
        yield connection


@pytest.fixture
def admin_connection(database: DatabaseUnderTest) -> Iterator[psycopg.Connection[Any]]:
    """A connection that acts as the cluster administrator.

    The administrator credential exists only inside the disposable cluster and
    is never used by the application; it is exposed for the role-provisioning
    and role-membership probes.
    """

    with database.connect_admin() as connection:
        yield connection


@pytest.fixture
def scratch_databases(database: DatabaseUnderTest) -> Iterator[Any]:
    """Provide a factory for uniquely named scratch databases.

    Every name carries a random suffix, so the fixture can never touch a
    database that somebody else created, and every database it created is
    dropped again in the ``finally`` block.
    """

    created: list[str] = []

    def factory() -> str:
        name = f"authsvc_scratch_{secrets.token_hex(6)}"
        with database.connect_admin() as admin, admin.cursor() as cursor:
            cursor.execute(f'CREATE DATABASE "{name}" OWNER {database.owner_role}')
        created.append(name)
        return name

    try:
        yield factory
    finally:
        with database.connect_admin() as admin, admin.cursor() as cursor:
            for name in created:
                cursor.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()",
                    (name,),
                )
                cursor.execute(f'DROP DATABASE IF EXISTS "{name}"')


@pytest.fixture
def scratch_database(scratch_databases: Any) -> str:
    """Create one uniquely named scratch database on the disposable cluster."""

    return scratch_databases()
