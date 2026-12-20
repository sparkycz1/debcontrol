"""Per-account colour theme (User.theme)

A nullable column only: NULL keeps today's behaviour (the `theme` cookie,
else dark).

Revision ID: d6e8f0a2b4c7
Revises: c3d5e7f9a2b4
Create Date: 2026-12-20 19:30:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d6e8f0a2b4c7"
down_revision: str | None = "c3d5e7f9a2b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("theme", sa.String(length=8), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "theme")
