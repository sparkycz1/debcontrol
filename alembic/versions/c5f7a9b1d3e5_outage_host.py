"""The Proxmox VE host a machine went down with (machines.outage_host_id),
and indexes for the list of tasks

While set, the machine's own "unreachable"/"reachable again" notifications
are left to the host's. Nullable: nothing is attributed to a host yet. Not
a foreign key: a host deleted meanwhile must not silence its guests.

The Tasks page lists every kind of run by time, and the top bar counts the
open ones on every page.

Revision ID: c5f7a9b1d3e5
Revises: b3d5f7a9c1e2
Create Date: 2026-12-23 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c5f7a9b1d3e5"
down_revision: str | None = "b3d5f7a9c1e2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_BY_TIME = (
    "machine_update_runs",
    "tune_up_runs",
    "config_backup_runs",
    "security_audits",
    "runbook_runs",
    "scheduled_task_runs",
)
_OPEN = ("security_audits", "runbook_runs")


def upgrade() -> None:
    op.add_column("machines", sa.Column("outage_host_id", sa.Uuid(), nullable=True))
    for table in _BY_TIME:
        op.create_index(f"ix_{table}_created_at", table, ["created_at"])
    for table in _OPEN:
        op.create_index(
            f"ix_{table}_open",
            table,
            ["status"],
            postgresql_where=sa.text("status IN ('pending', 'running')"),
        )


def downgrade() -> None:
    for table in _OPEN:
        op.drop_index(f"ix_{table}_open", table_name=table)
    for table in _BY_TIME:
        op.drop_index(f"ix_{table}_created_at", table_name=table)
    op.drop_column("machines", "outage_host_id")
