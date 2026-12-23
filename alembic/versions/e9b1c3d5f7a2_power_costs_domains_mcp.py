"""Power use per day, domain expiry checks, access for external AI

New table machine_power_days: how much electricity each physical machine
took on each day, by the estimate. New settings: the price of electricity
and its currency (none: no costs are shown) and access for external AI
clients (off). endpoint_checks gets the two expiry dates of a "domain"
check. Nothing existing is changed.

Revision ID: e9b1c3d5f7a2
Revises: d7a9c1e3f5b8
Create Date: 2026-12-23 17:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e9b1c3d5f7a2"
down_revision: str | None = "d7a9c1e3f5b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "machine_power_days",
        sa.Column(
            "machine_id",
            sa.Uuid(),
            sa.ForeignKey("machines.id", ondelete="CASCADE"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("day", sa.Date(), primary_key=True, nullable=False),
        sa.Column("watt_hours", sa.Float(), nullable=False),
        sa.Column("seconds", sa.Float(), nullable=False),
    )
    op.create_index("ix_machine_power_days_day", "machine_power_days", ["day"])
    op.add_column("app_settings", sa.Column("electricity_price", sa.Float(), nullable=True))
    op.add_column(
        "app_settings",
        sa.Column("electricity_currency", sa.String(8), server_default="", nullable=False),
    )
    op.add_column(
        "app_settings",
        sa.Column("mcp_enabled", sa.Boolean(), server_default="false", nullable=False),
    )
    op.add_column(
        "endpoint_checks",
        sa.Column("domain_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("endpoint_checks", sa.Column("domain_expires_on", sa.Date(), nullable=True))


def downgrade() -> None:
    op.execute("DELETE FROM endpoint_checks WHERE kind = 'domain'")
    op.drop_column("endpoint_checks", "domain_expires_on")
    op.drop_column("endpoint_checks", "domain_expires_at")
    for name in ("mcp_enabled", "electricity_currency", "electricity_price"):
        op.drop_column("app_settings", name)
    op.drop_table("machine_power_days")
