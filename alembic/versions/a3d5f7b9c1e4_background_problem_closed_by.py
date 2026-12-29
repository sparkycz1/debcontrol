"""closed_by on background_problems

How a problem was closed: the next success, seven quiet days, or a person.
Empty for the ones closed before.

Revision ID: a3d5f7b9c1e4
Revises: f2c4e6a8b0d3
Create Date: 2026-12-29 10:30:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a3d5f7b9c1e4"
down_revision: str | None = "f2c4e6a8b0d3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "background_problems", sa.Column("closed_by", sa.String(length=16), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("background_problems", "closed_by")
