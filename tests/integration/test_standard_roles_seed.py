from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration_db


def test_owner_migrations_seed_canonical_application_roles(database):
    with database.connect_runtime() as connection:
        rows = connection.execute('SELECT id, code FROM role ORDER BY id').fetchall()
        assert rows == [(1, 'administrator'), (2, 'operator'), (3, 'observer')]
        assert connection.execute(
            "SELECT has_table_privilege(current_user, 'role', 'INSERT')"
        ).fetchone()[0] is False
