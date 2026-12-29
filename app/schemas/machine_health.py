"""Request body for snoozing one health problem (`app.services.machine_health`)."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, Field

from app.services import machine_health


class HealthSnoozeRequest(BaseModel):
    # `Finding.key` as GET /api/v1/machines/{id}/health lists it.
    key: str = Field(min_length=1, max_length=255)
    # None = until the problem is gone.
    hours: int | None = Field(default=None, ge=1, le=machine_health.MAX_SNOOZE_HOURS)
    note: str | None = Field(default=None, max_length=500)


class HealthGroupSnoozeRequest(BaseModel):
    # `group` as GET /api/v1/attention lists it ("warning:reboot_required").
    group: str = Field(min_length=1, max_length=100)
    # None = until the problem is gone.
    hours: int | None = Field(default=None, ge=1, le=machine_health.MAX_SNOOZE_HOURS)
    note: str | None = Field(default=None, max_length=500)


class BackgroundProblemsCloseRequest(BaseModel):
    """Which open background problems to close: one, those of a machine, or
    (neither given) all."""

    id: uuid.UUID | None = None
    machine_id: uuid.UUID | None = None
