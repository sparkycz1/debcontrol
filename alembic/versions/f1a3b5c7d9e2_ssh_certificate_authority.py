"""SSH certificate authority (ssh_identity.ca_*, machines.ssh_certificate)

All nullable or false by default: no CA exists and every machine keeps
signing in with the plain key until someone turns certificates on.

Revision ID: f1a3b5c7d9e2
Revises: e7f9a1b3c5d8
Create Date: 2026-12-20 22:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "f1a3b5c7d9e2"
down_revision: str | None = "e7f9a1b3c5d8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("ssh_identity", sa.Column("ca_public_key", sa.Text(), nullable=True))
    op.add_column(
        "ssh_identity", sa.Column("ca_private_key_encrypted", sa.LargeBinary(), nullable=True)
    )
    op.add_column("ssh_identity", sa.Column("ca_fingerprint", sa.String(length=255), nullable=True))
    op.add_column(
        "ssh_identity", sa.Column("ca_created_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "machines",
        sa.Column("ssh_certificate", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("machines", "ssh_certificate")
    op.drop_column("ssh_identity", "ca_created_at")
    op.drop_column("ssh_identity", "ca_fingerprint")
    op.drop_column("ssh_identity", "ca_private_key_encrypted")
    op.drop_column("ssh_identity", "ca_public_key")
