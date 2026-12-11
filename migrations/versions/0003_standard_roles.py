"""Seed the immutable application role vocabulary as the database owner."""

from alembic import op
from sqlalchemy import text

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    expected = {1: "administrator", 2: "operator", 3: "observer"}
    existing = dict(connection.execute(text('SELECT id, code FROM role')).all())
    if any(expected.get(key) != value for key, value in existing.items()):
        raise RuntimeError("Existing role identities differ from the application contract")
    connection.execute(text(
        "INSERT INTO role (id, code) VALUES "
        "(1, 'administrator'), (2, 'operator'), (3, 'observer') "
        "ON CONFLICT DO NOTHING"
    ))
    if dict(connection.execute(text('SELECT id, code FROM role')).all()) != expected:
        raise RuntimeError("Application role seed verification failed")


def downgrade() -> None:
    """Preserve role rows that can already be referenced by user assignments."""
