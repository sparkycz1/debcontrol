"""Host certificates (machines.host_certificate_path, host_certificate_expires_at)

Both nullable: no machine has a host certificate until someone installs
one.

Revision ID: a2c4e6f8b0d1
Revises: f1a3b5c7d9e2
Create Date: 2026-12-21 14:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a2c4e6f8b0d1"
down_revision: str | None = "f1a3b5c7d9e2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "machines", sa.Column("host_certificate_path", sa.String(length=255), nullable=True)
    )
    op.add_column(
        "machines",
        sa.Column("host_certificate_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_machines_host_certificate_expires_at",
        "machines",
        ["host_certificate_expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_machines_host_certificate_expires_at", table_name="machines")
    op.drop_column("machines", "host_certificate_expires_at")
    op.drop_column("machines", "host_certificate_path")
