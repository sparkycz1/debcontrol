"""Background problems (Health -> Problems)

`background_problems`: what a periodic collector or a background task
could not do, per machine and source, with how often and since when; the
next success closes it (app.services.background_problems). A new table
only: nothing existing changes.

Revision ID: c3d5e7f9a2b4
Revises: b8e2c4f6a1d3
Create Date: 2026-11-28 14:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c3d5e7f9a2b4"
down_revision: str | None = "b8e2c4f6a1d3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "background_problems",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("machine_id", sa.Uuid(), nullable=True),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("message", sa.String(length=1000), nullable=False),
        sa.Column("count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["machine_id"], ["machines.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_background_problems_open",
        "background_problems",
        ["machine_id", "source"],
        unique=False,
        postgresql_where=sa.text("resolved_at IS NULL"),
        sqlite_where=sa.text("resolved_at IS NULL"),
    )
    op.create_index(
        "ix_background_problems_last_at", "background_problems", ["last_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_background_problems_last_at", table_name="background_problems")
    op.drop_index("ix_background_problems_open", table_name="background_problems")
    op.drop_table("background_problems")
