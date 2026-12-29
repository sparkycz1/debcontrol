"""Something debcontrol does in the background that went wrong — a
machine's facts, packages, services, update check or monitoring sample
that could not be taken, or a background task that crashed — kept so the
operator can see what broke, why, since when and how often
(**Health → Problems**, `app.services.background_problems`).

One open row per (machine, source): a repeat of the same failure updates
it (`count`, `last_at`, the newest `message`). It closes (`resolved_at`,
`closed_by` says how) with the next success, when it has not happened again
for `QUIET_DAYS`, or by hand. Closed rows are kept for `RETENTION_DAYS`.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, Integer, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

RETENTION_DAYS = 30
QUIET_DAYS = 7

# `BackgroundProblem.closed_by`: how it was closed.
CLOSED_SUCCESS = "success"
CLOSED_QUIET = "quiet"
CLOSED_MANUAL = "manual"


class BackgroundProblem(Base):
    __tablename__ = "background_problems"
    __table_args__ = (
        # "Is there an open one for this machine and source?" — on every
        # collector run, so a partial index over the open rows only.
        Index(
            "ix_background_problems_open",
            "machine_id",
            "source",
            postgresql_where=text("resolved_at IS NULL"),
            sqlite_where=text("resolved_at IS NULL"),
        ),
        Index("ix_background_problems_last_at", "last_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    # None for a task that is not about one machine.
    machine_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=True
    )
    # What was being done: "facts", "packages", "services", "readiness",
    # "updates", "monitoring", or "task:<celery task name>".
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    # "timeout", "connection", "auth", "host_key" or "error".
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    message: Mapped[str] = mapped_column(String(1000), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    first_at: Mapped[datetime] = mapped_column(nullable=False)
    last_at: Mapped[datetime] = mapped_column(nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # How it was closed: `CLOSED_*`. None while open, and for the ones closed
    # before 1.1.0.
    closed_by: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
