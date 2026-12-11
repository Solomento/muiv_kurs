"""The logging guards of the provisioning session, proven against a real log.

The provisioning session sends the SCRAM verifiers of the two application
roles.  A verifier is a credential, so the provisioning session disables every
built-in logging path that can carry a statement text and reads every one of
them back before the first credential statement is sent.

This suite provisions an **isolated** cluster whose server is configured to log
*everything*: the plain statement log, the error statement log, the duration
based statement log, the sampled transaction log and the built-in debug output
(``debug_print_parse``, ``debug_print_rewritten`` and ``debug_print_plan``)
with ``log_min_messages`` at the debug level.  The suite then proves that

* the debug path is really live - a fresh marker session produces an actual
  parse tree in the log;
* neither the plaintext password nor its verifier reaches the log
  of the provisioning session, neither as a whole string nor split by the
  pretty printing of the parse tree;
* the guards hold for a connection in autocommit mode and for a connection
  that is not in autocommit mode;
* a connection that carries an open transaction is refused, and the refusal
  leaves that transaction exactly as it was: the same transaction id, the
  uncommitted rows still visible and nothing committed.

The log is scanned **after** the shutdown of the cluster, so no entry of the
shutdown itself is missed.  Nothing of the credential material is printed: the
assertions only compare booleans.
"""

from __future__ import annotations

import secrets
import time
from typing import Any

import pytest
from psycopg.pq import TransactionStatus

from authsvc.storage.roles_sql import RoleProvisioningError, provision_roles

from .cluster_teardown import tear_down_cluster
from .pg_harness import TemporaryPostgresCluster

pytestmark = pytest.mark.integration_db

#: The server configuration of the isolated cluster: every logging path that
#: can carry a statement text is forced on, and the built-in debug output is
#: forced on with the debug message level.
_FORCED_LOGGING = (
    "log_statement = 'all'\n"
    "log_min_error_statement = 'error'\n"
    "log_min_duration_statement = 0\n"
    "log_min_duration_sample = 0\n"
    "log_transaction_sample_rate = 1.0\n"
    "log_duration = on\n"
    "debug_print_parse = on\n"
    "debug_print_rewritten = on\n"
    "debug_print_plan = on\n"
    "debug_pretty_print = on\n"
    "log_min_messages = debug5\n"
)


def _wait_for_marker(cluster: TemporaryPostgresCluster, marker: str, timeout: float) -> str:
    """Return the server log once the marker statement reached it."""

    deadline = time.monotonic() + timeout
    content = ""
    while time.monotonic() < deadline:
        content = cluster.server_log()
        if marker in content:
            return content
        time.sleep(0.05)
    return content


def _without_whitespace(text: str) -> str:
    """Return the text without any whitespace.

    The pretty printed parse tree breaks a statement across several lines, so
    a verifier that was logged through that path never appears as one string.
    The comparison of the credential material therefore ignores the
    whitespace of both sides.
    """

    return "".join(text.split())


def _credential_findings(
    content: str,
    *,
    passwords: tuple[str, ...],
    verifiers: tuple[str, ...],
) -> dict[str, bool]:
    """Return the boolean findings of one log; no credential is ever returned."""

    squeezed = _without_whitespace(content)
    findings: dict[str, bool] = {}
    for index, password in enumerate(passwords):
        findings[f"password_{index}"] = password in content
    for index, verifier in enumerate(verifiers):
        findings[f"verifier_{index}"] = verifier in content
        findings[f"verifier_{index}_squeezed"] = (
            _without_whitespace(verifier) in squeezed
        )
    findings["verifier_prefix"] = "SCRAM-SHA-256$" in content
    findings["verifier_prefix_squeezed"] = "SCRAM-SHA-256$" in squeezed
    return findings


def _stored_verifiers(cluster: TemporaryPostgresCluster) -> tuple[str, str]:
    """Return the verifiers the server stored for the two application roles."""

    with cluster.connect_admin() as admin, admin.cursor() as cursor:
        cursor.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = 'authsvc_owner'"
        )
        owner_verifier = str(cursor.fetchone()[0])
        cursor.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = 'authsvc_runtime'"
        )
        runtime_verifier = str(cursor.fetchone()[0])
    return owner_verifier, runtime_verifier


def test_the_debug_path_is_live_in_the_forced_cluster() -> None:
    """A fresh session really produces a parse tree in the log.

    Without this proof the credential assertions below could pass vacuously:
    the cluster has to log the parse tree of an ordinary statement.
    """

    cluster = TemporaryPostgresCluster(settings=_FORCED_LOGGING)
    try:
        cluster.initialise()
        cluster.start()
        marker = f"authsvc-parse-marker-{secrets.token_hex(8)}"
        with cluster.connect_admin() as admin, admin.cursor() as cursor:
            cursor.execute("SELECT %s", (marker,))
        content = _wait_for_marker(cluster, marker, timeout=20.0)
        assert marker in content
        # the parse tree of the marker really is in the log
        assert "parse tree" in content
        cluster.stop()
        content = cluster.server_log()
        assert "parse tree" in content
    finally:
        tear_down_cluster(cluster, _credential_leaked_into_the_log)


def test_no_credential_reaches_the_log_of_a_fully_logging_cluster() -> None:
    """Neither the plaintext password nor the verifier reaches the log.

    The provisioning connection is in autocommit mode, so every statement is
    a transaction of its own and every one of them starts after the logging
    guards were established.
    """

    owner_password = secrets.token_hex(24)
    runtime_password = secrets.token_hex(24)
    cluster = TemporaryPostgresCluster(settings=_FORCED_LOGGING)
    try:
        cluster.initialise()
        cluster.start()
        with cluster.connect_admin() as admin:
            provision_roles(
                admin,
                owner_password=owner_password,
                runtime_password=runtime_password,
            )
        owner_verifier, runtime_verifier = _stored_verifiers(cluster)
        assert owner_verifier.startswith("SCRAM-SHA-256$") is True

        # the log is scanned after the shutdown, so no entry is missed
        cluster.stop()
        content = cluster.server_log()
        assert "parse tree" in content  # the debug path was live

        findings = _credential_findings(
            content,
            passwords=(owner_password, runtime_password),
            verifiers=(owner_verifier, runtime_verifier),
        )
        assert findings == {
            "password_0": False,
            "password_1": False,
            "verifier_0": False,
            "verifier_0_squeezed": False,
            "verifier_1": False,
            "verifier_1_squeezed": False,
            "verifier_prefix": False,
            "verifier_prefix_squeezed": False,
        }
    finally:
        tear_down_cluster(cluster, _credential_leaked_into_the_log)


def test_a_non_autocommit_connection_without_a_transaction_is_safe() -> None:
    """The credential statements run in a fresh, unsampled transaction.

    The provisioning establishes the guards in a transaction of its own and
    commits that transaction, so the transaction that carries the credentials
    starts after the guards were established and is not sampled.
    """

    owner_password = secrets.token_hex(24)
    runtime_password = secrets.token_hex(24)
    cluster = TemporaryPostgresCluster(settings=_FORCED_LOGGING)
    try:
        cluster.initialise()
        cluster.start()
        with cluster.connect_admin(autocommit=False) as admin:
            provision_roles(
                admin,
                owner_password=owner_password,
                runtime_password=runtime_password,
            )
        owner_verifier, runtime_verifier = _stored_verifiers(cluster)
        cluster.stop()
        content = cluster.server_log()
        assert "parse tree" in content

        findings = _credential_findings(
            content,
            passwords=(owner_password, runtime_password),
            verifiers=(owner_verifier, runtime_verifier),
        )
        assert findings == {
            "password_0": False,
            "password_1": False,
            "verifier_0": False,
            "verifier_0_squeezed": False,
            "verifier_1": False,
            "verifier_1_squeezed": False,
            "verifier_prefix": False,
            "verifier_prefix_squeezed": False,
        }
    finally:
        tear_down_cluster(cluster, _credential_leaked_into_the_log)


def test_a_connection_with_an_open_transaction_is_refused() -> None:
    """An open transaction of the caller is refused, never committed.

    The sampled transaction log decides at the start of a transaction whether
    that transaction is logged, so a transaction that was started before the
    guards were established could still carry the credential statements into
    the log.  The provisioning refuses such a connection before it sends the
    first credential statement, and it leaves the transaction of the caller
    exactly as it was: the same transaction id, the uncommitted rows still
    visible and nothing committed.
    """

    owner_password = secrets.token_hex(24)
    runtime_password = secrets.token_hex(24)
    cluster = TemporaryPostgresCluster(settings=_FORCED_LOGGING)
    try:
        cluster.initialise()
        cluster.start()
        with cluster.connect_admin(autocommit=False) as admin:
            with admin.cursor() as cursor:
                # the caller opens a transaction of its own
                cursor.execute("SELECT txid_current()")
                transaction_id = cursor.fetchone()[0]
                cursor.execute("CREATE TEMP TABLE caller_probe (id integer)")
                cursor.execute("INSERT INTO caller_probe VALUES (1)")
            with pytest.raises(RoleProvisioningError):
                provision_roles(
                    admin,
                    owner_password=owner_password,
                    runtime_password=runtime_password,
                )
            with admin.cursor() as cursor:
                # the transaction of the caller is the same transaction
                assert admin.info.transaction_status == TransactionStatus.INTRANS
                cursor.execute("SELECT txid_current()")
                assert cursor.fetchone()[0] == transaction_id
                # the uncommitted row of the caller is still visible
                cursor.execute("SELECT count(*) FROM caller_probe")
                assert cursor.fetchone()[0] == 1
                # and no role was provisioned
                cursor.execute(
                    "SELECT count(*) FROM pg_roles "
                    "WHERE rolname IN ('authsvc_owner', 'authsvc_runtime')"
                )
                assert cursor.fetchone()[0] == 0
            # nothing was committed: another session does not see the row
            with cluster.connect_admin() as other, other.cursor() as cursor:
                cursor.execute(
                    "SELECT count(*) FROM pg_class WHERE relname = 'caller_probe'"
                )
                assert cursor.fetchone()[0] == 0
            admin.rollback()
            with admin.cursor() as cursor:
                # the rollback of the caller removed its own row
                cursor.execute("SELECT count(*) FROM pg_class WHERE relname = 'caller_probe'")
                assert cursor.fetchone()[0] == 0

        marker = f"authsvc-log-marker-{secrets.token_hex(8)}"
        with cluster.connect_admin() as admin, admin.cursor() as cursor:
            cursor.execute("SELECT %s", (marker,))
        content = _wait_for_marker(cluster, marker, timeout=20.0)
        assert marker in content

        findings = _credential_findings(
            content,
            passwords=(owner_password, runtime_password),
            verifiers=(),
        )
        assert findings == {
            "password_0": False,
            "password_1": False,
            "verifier_prefix": False,
            "verifier_prefix_squeezed": False,
        }
    finally:
        tear_down_cluster(cluster, _credential_leaked_into_the_log)


def _credential_leaked_into_the_log(cluster: Any) -> bool:
    """Report whether a test credential reached the server log.

    Only the boolean outcome leaves this function; the credential itself is
    never part of a return value or of a message.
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
