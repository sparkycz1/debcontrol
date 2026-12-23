"""oidc_expected_issuer on app_settings

For a provider whose discovery document names another issuer than the
address it is served at. Empty (every existing instance): the two have to
be the same.

Revision ID: f2c4e6a8b0d3
Revises: e9b1c3d5f7a2
Create Date: 2026-12-23 20:00:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "f2c4e6a8b0d3"
down_revision: str | None = "e9b1c3d5f7a2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "app_settings", sa.Column("oidc_expected_issuer", sa.String(length=500), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("app_settings", "oidc_expected_issuer")
