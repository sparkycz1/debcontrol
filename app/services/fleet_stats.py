"""Fleet-wide machine counts — the exact queries the Dashboard shows live
(`app.web.routes.dashboard`), factored out so the daily snapshot job
(`app.tasks.app_jobs.record_fleet_snapshot`) records precisely the same
definitions rather than a second, potentially-drifting copy of them.

`group_ids` narrows every count to machines in those groups, for the live
Dashboard of an account restricted to specific machine groups (see
`app.services.access_scope`). The snapshot job passes nothing and keeps
recording genuine fleet-wide totals — it runs with no "current user" to
scope to, and its historical series would be meaningless if it varied by
whoever happened to be logged in.
"""

from __future__ import annotations

import uuid
from collections.abc import Set as AbstractSet
from typing import TypedDict

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.machine import Machine


class FleetStats(TypedDict):
    total: int
    online: int
    offline: int
    needs_updates: int
    needs_security_updates: int
    needs_reboot: int


async def compute_fleet_stats(
    db: AsyncSession, group_ids: AbstractSet[uuid.UUID] | None = None
) -> FleetStats:
    """Every count in one query. `group_ids=None` (the default) means no
    scoping at all — the whole fleet."""

    outdated = (
        (Machine.upgradable_count > 0)
        | (Machine.flatpak_upgradable_count > 0)
        | (Machine.snap_upgradable_count > 0)
    )

    def matching(condition: ColumnElement[bool]) -> ColumnElement[int]:
        # `count` skips the NULL a non-matching row yields.
        return func.count(case((condition, 1)))

    query = select(
        func.count(),
        matching(Machine.is_reachable.is_(True)),
        matching(Machine.is_reachable.is_(False)),
        matching(outdated),
        matching(Machine.security_upgradable_count > 0),
        matching(Machine.reboot_required.is_(True)),
    ).select_from(Machine)
    if group_ids is not None:
        query = query.where(Machine.group_id.in_(group_ids))
    total, online, offline, needs_updates, needs_security_updates, needs_reboot = (
        await db.execute(query)
    ).one()
    return {
        "total": total,
        "online": online,
        "offline": offline,
        "needs_updates": needs_updates,
        "needs_security_updates": needs_security_updates,
        "needs_reboot": needs_reboot,
    }
