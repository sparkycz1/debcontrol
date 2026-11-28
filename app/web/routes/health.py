"""The fleet's health in one place (nav: **Health**, `machine.view`): the
health score, how many machines are in each state, every machine with a
problem and its problems, and every snoozed problem — see
`app.services.machine_health`. Snoozing and clearing go through the
machine's own routes (`/machines/{id}/health/snooze`, `.../unsnooze`,
`machine.manage`), back to this page. Scoped to the machines the account
can see. The **Tune-up** tab next to it is `health_tune_up`."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user, require_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import background_problems, machine_health
from app.services.access_scope import allowed_group_ids
from app.web.routes.health_tune_up import health_tabs
from app.web.templating import templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])


@router.get("/health")
async def fleet_health_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    scope = await allowed_group_ids(db, current_user)
    return templates.TemplateResponse(
        request,
        "health/index.html",
        {
            "fleet": await machine_health.fleet_health(db, scope),
            "machines": await machine_health.worst_machines(db, scope, limit=0),
            "snoozes": await machine_health.all_snoozes(db, scope),
            "snooze_choices": machine_health.SNOOZE_CHOICES,
            "can_manage": current_user.has_permission(Permission.MACHINE_MANAGE),
            "tabs": health_tabs(request),
            "active_tab": "health",
        },
    )


@router.get("/health/problems")
async def background_problems_page(
    request: Request,
    machine: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """What went wrong in the background — why, since when, how often
    (`app.services.background_problems`): open first, then the ones fixed
    in the last 7 days. `?machine=<id>` shows one machine's."""
    machine_ids, include_fleet = await background_problems.scope_of(db, current_user)
    try:
        only = uuid.UUID(machine) if machine else None
    except ValueError:
        only = None
    if only is not None and machine_ids is not None and only not in machine_ids:
        only, machine_ids = None, set()
    rows = await background_problems.listing(
        db, machine_ids, include_fleet=include_fleet and only is None, machine_id=only
    )
    return templates.TemplateResponse(
        request,
        "health/problems.html",
        {
            "rows": rows,
            "open_count": sum(1 for r in rows if r.problem.resolved_at is None),
            "only": only,
            "tabs": health_tabs(request),
            "active_tab": "problems",
        },
    )
