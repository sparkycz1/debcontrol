"""Tasks (`/tasks`, the icon in the top bar, `machine.view`): everything
debcontrol is doing — running and waiting, failed, or all of the last seven
days — with a link to each one's output (`app.services.task_center`).

`/tasks/panel` is the list alone, re-fetched while the page is open;
`/tasks/badge` the icon alone, re-fetched only while something is active.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user, require_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import nav_counts, task_center
from app.web.templating import t, templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])


async def _context(
    request: Request, db: AsyncSession, user: User, view: str, kind: str
) -> dict[str, Any]:
    view = view if view in task_center.VIEWS else "active"
    kind = kind if kind in task_center.KINDS else ""
    return {
        "tasks": await task_center.listing(db, user, view, kind=kind or None),
        "view": view,
        "kind": kind,
        "kinds": task_center.KINDS,
        "limit": task_center.LIMIT,
        "tabs": [
            (key, t(request, f"tasks.view.{key}"), f"/tasks?view={key}&kind={kind}")
            for key in task_center.VIEWS
        ],
    }


@router.get("/tasks")
async def tasks_page(
    request: Request,
    view: str = "active",
    kind: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    context = await _context(request, db, current_user, view, kind)
    return templates.TemplateResponse(request, "tasks/list.html", context)


@router.get("/tasks/panel")
async def tasks_panel(
    request: Request,
    view: str = "active",
    kind: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    context = await _context(request, db, current_user, view, kind)
    return templates.TemplateResponse(request, "partials/tasks_panel.html", context)


@router.get("/tasks/badge")
async def tasks_badge(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    counts = await nav_counts.for_user(db, current_user)
    return templates.TemplateResponse(
        request, "partials/tasks_badge.html", {"nav_counts": counts}
    )
