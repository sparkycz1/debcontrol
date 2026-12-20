"""Update health gate (MachineUpdateRun.health_*)

`health_gate` defaults to false, so existing runs and every caller that
doesn't ask for it behave as before; the rest are nullable.

Revision ID: e7f9a1b3c5d8
Revises: d6e8f0a2b4c7
Create Date: 2026-12-20 21:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e7f9a1b3c5d8"
down_revision: str | None = "d6e8f0a2b4c7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "machine_update_runs",
        sa.Column("health_gate", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column("machine_update_runs", sa.Column("health_before", sa.JSON(), nullable=True))
    op.add_column("machine_update_runs", sa.Column("health_after", sa.JSON(), nullable=True))
    op.add_column(
        "machine_update_runs", sa.Column("health_outcome", sa.String(length=16), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("machine_update_runs", "health_outcome")
    op.drop_column("machine_update_runs", "health_after")
    op.drop_column("machine_update_runs", "health_before")
    op.drop_column("machine_update_runs", "health_gate")
