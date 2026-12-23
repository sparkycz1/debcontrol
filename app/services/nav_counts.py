"""The small numbers next to the menu entries: how many machines have a
problem, how many checks are down, how many machines wait for security
updates — and, for the icon in the top bar, how many tasks are running or
waiting (`app.services.task_center`). Worked out for a full page load only
(not for the panels a page refreshes on its own) and kept in process for a
few seconds per scope."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime

from sqlalchemy import ColumnElement, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import Machine
from app.db.models.role import Permission
from app.db.models.user import User
from app.services import task_center
from app.services.access_scope import allowed_group_ids

_TTL_SECONDS = 10.0
_MAX_SCOPES = 200

# href of the menu entry -> (count, level: "danger" or "warn")
NavCounts = dict[str, tuple[int, str]]

# Machine groups the account sees, and whether it sees runbooks.
_Scope = tuple[frozenset[uuid.UUID] | None, bool]

_cache: dict[_Scope, tuple[float, NavCounts]] = {}


def reset() -> None:
    _cache.clear()


async def _compute(
    db: AsyncSession, scope: frozenset[uuid.UUID] | None, runbooks: bool
) -> NavCounts:
    def matching(condition: ColumnElement[bool]) -> ColumnElement[int]:
        # `count` skips the NULL a non-matching row yields.
        return func.count(case((condition, 1)))

    query = select(
        matching(Machine.health_status == "critical"),
        matching(Machine.health_status == "warning"),
        matching(Machine.security_upgradable_count > 0),
    ).where(Machine.is_active)
    if scope is not None:
        query = query.where(Machine.group_id.in_(scope))
    critical, warning, security = (await db.execute(query)).one()
    now = datetime.now(UTC)
    down = (
        await db.execute(
            select(func.count())
            .select_from(EndpointCheck)
            .where(
                EndpointCheck.enabled.is_(True),
                EndpointCheck.last_ok.is_(False),
                or_(
                    EndpointCheck.acknowledged_at.is_(None),
                    EndpointCheck.acknowledged_until <= now,
                ),
            )
        )
    ).scalar_one()
    counts: NavCounts = {}
    if critical or warning:
        counts["/health"] = (int(critical) + int(warning), "danger" if critical else "warn")
    if down:
        counts["/checks"] = (int(down), "danger")
    if security:
        counts["/security/updates"] = (int(security), "warn")
    tasks = await task_center.active_count(db, scope, runbooks=runbooks)
    if tasks:
        counts["/tasks"] = (tasks, "warn")
    return counts


async def for_user(db: AsyncSession, user: User) -> NavCounts:
    if not user.has_permission(Permission.MACHINE_VIEW):
        return {}
    allowed = await allowed_group_ids(db, user)
    scope = (
        frozenset(allowed) if allowed is not None else None,
        task_center.sees_runbooks(user),
    )
    now = time.monotonic()
    cached = _cache.get(scope)
    if cached is not None and now - cached[0] < _TTL_SECONDS:
        return cached[1]
    counts = await _compute(db, *scope)
    if len(_cache) >= _MAX_SCOPES:
        _cache.clear()
    _cache[scope] = (now, counts)
    return counts
