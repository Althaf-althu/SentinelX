"""Harden user email uniqueness with case-insensitive lower(email) index.

Revision ID: 20261218_0002
Revises: 20261218_0001
Create Date: 2026-12-18 21:50:00+00:00

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0002"
down_revision: str | Sequence[str] | None = "20261218_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Normalize existing user emails and enforce case-insensitive uniqueness."""
    op.execute(sa.text("UPDATE users SET email = lower(btrim(email))"))
    op.create_index(
        "uq_users_email_lower",
        "users",
        [sa.literal_column("lower(email)")],
        unique=True,
    )


def downgrade() -> None:
    """Drop case-insensitive email unique index."""
    op.drop_index("uq_users_email_lower", table_name="users")
