"""Who gets onto the machines, what runs there, and disk self-tests

New tables: machine_access (accounts, SSH keys, timers and cron of each
machine), ssh_logins, ssh_failed_logins and ssh_key_removals. New settings:
whether that is read (on), how long logins are kept (90 days), and every
how many days disks test themselves (NULL: never). disks.tests holds the
tests debcontrol started. Nothing existing is changed.

Revision ID: d7a9c1e3f5b8
Revises: c5f7a9b1d3e5
Create Date: 2026-12-23 14:30:00.000000

"""

import uuid
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d7a9c1e3f5b8"
down_revision: str | None = "c5f7a9b1d3e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _machine_id(*, primary_key: bool = False) -> sa.Column[uuid.UUID]:
    return sa.Column(
        "machine_id",
        sa.Uuid(),
        sa.ForeignKey("machines.id", ondelete="CASCADE"),
        primary_key=primary_key,
        nullable=False,
    )


def upgrade() -> None:
    op.create_table(
        "machine_access",
        _machine_id(primary_key=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("logins_readable", sa.Boolean(), nullable=True),
        sa.Column("logins_until", sa.Float(), nullable=True),
        sa.Column("logins_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accounts", sa.JSON(), nullable=True),
        sa.Column("accounts_complete", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("jobs", sa.JSON(), nullable=True),
        sa.Column("cron_readable", sa.Boolean(), nullable=True),
        sa.Column("cron_covered_from", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "ssh_logins",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _machine_id(),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("address", sa.String(64), nullable=False),
        sa.Column("network", sa.String(64), nullable=False),
        sa.Column("method", sa.String(32), nullable=False),
        sa.Column("key_fingerprint", sa.String(64), nullable=True),
        sa.Column("new_address", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.create_index("ix_ssh_logins_at", "ssh_logins", ["at"])
    op.create_index("ix_ssh_logins_machine_id_at", "ssh_logins", ["machine_id", "at"])
    op.create_index("ix_ssh_logins_machine_id_network", "ssh_logins", ["machine_id", "network"])
    op.create_table(
        "ssh_failed_logins",
        sa.Column("id", sa.Uuid(), primary_key=True),
        _machine_id(),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("address", sa.String(64), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("usernames", sa.JSON(), nullable=True),
        sa.UniqueConstraint("machine_id", "day", "address"),
    )
    op.create_index("ix_ssh_failed_logins_day", "ssh_failed_logins", ["day"])
    op.create_table(
        "ssh_key_removals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("comment", sa.String(200), nullable=True),
        _machine_id(),
        sa.Column("requested_by", sa.String(255), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.create_index(
        "ix_ssh_key_removals_fingerprint", "ssh_key_removals", ["fingerprint", "requested_at"]
    )
    op.add_column("disks", sa.Column("tests", sa.JSON(), nullable=True))
    op.add_column(
        "app_settings",
        sa.Column("access_checks_enabled", sa.Boolean(), server_default="true", nullable=False),
    )
    op.add_column(
        "app_settings",
        sa.Column("ssh_login_retention_days", sa.Integer(), server_default="90", nullable=True),
    )
    for name in ("disk_test_short_days", "disk_test_long_days"):
        op.add_column("app_settings", sa.Column(name, sa.Integer(), nullable=True))


def downgrade() -> None:
    for name in (
        "disk_test_long_days",
        "disk_test_short_days",
        "ssh_login_retention_days",
        "access_checks_enabled",
    ):
        op.drop_column("app_settings", name)
    op.drop_column("disks", "tests")
    for table in ("ssh_key_removals", "ssh_failed_logins", "ssh_logins", "machine_access"):
        op.drop_table(table)
