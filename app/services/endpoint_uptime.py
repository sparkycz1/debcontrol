"""How each endpoint check did on every one of the last 30 days (UTC): the
strip of bars on the Checks page, `GET /api/v1/checks/uptime`.

The same days and colors as the public status page's history
(`app.services.status_page`). With TimescaleDB they come from the daily
aggregate it uses; without it, the days that are over are counted once and
kept until the next day begins, so opening the page counts today's probes
only.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from datetime import time as clock

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import timescale
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.services.status_page import WINDOW_DAYS, Day, aggregate_counts, day_of, days_of, utc_day

# (up, total) of each check on each day.
Counts = dict[uuid.UUID, dict[date, tuple[int, int]]]

# The finished days, by the day they were counted on: one entry at most.
_finished: dict[date, Counts] = {}


def reset() -> None:
    _finished.clear()


async def _count(db: AsyncSession, start: datetime, end: datetime | None = None) -> Counts:
    day = utc_day(db, EndpointCheckResult.checked_at)
    query = (
        select(
            EndpointCheckResult.check_id,
            day,
            func.sum(case((EndpointCheckResult.ok.is_(True), 1), else_=0)),
            func.count(),
        )
        .where(EndpointCheckResult.checked_at >= start)
        .group_by(EndpointCheckResult.check_id, day)
    )
    if end is not None:
        query = query.where(EndpointCheckResult.checked_at < end)
    counts: Counts = {}
    for check_id, raw_day, up, total in (await db.execute(query)).all():
        parsed = day_of(raw_day)
        if parsed is not None:
            counts.setdefault(check_id, {})[parsed] = (int(up or 0), int(total or 0))
    return counts


async def daily(db: AsyncSession) -> dict[uuid.UUID, tuple[Day, ...]]:
    """`{check id: its days, oldest first, ending today}` for every check."""
    ids = list((await db.scalars(select(EndpointCheck.id))).all())
    if not ids:
        return {}
    today = datetime.now(UTC).date()
    if await timescale.enabled(db):
        _totals, counts = await aggregate_counts(
            db, timescale.ENDPOINT_CHECK_DAILY, "check_id", ids, today
        )
        return {check_id: days_of(counts.get(check_id, {}), today) for check_id in ids}
    midnight = datetime.combine(today, clock(), UTC)
    before = _finished.get(today)
    if before is None:
        before = await _count(db, midnight - timedelta(days=WINDOW_DAYS - 1), midnight)
        _finished.clear()
        _finished[today] = before
    now = await _count(db, midnight)
    return {
        check_id: days_of(before.get(check_id, {}) | now.get(check_id, {}), today)
        for check_id in ids
    }
