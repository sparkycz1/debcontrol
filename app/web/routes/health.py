"""The fleet's health in one place (nav: **Health**, `machine.view`): the
health score, how many machines are in each state, every machine with a
problem and its problems, and every snoozed problem — see
`app.services.machine_health`. Snoozing and clearing go through the
machine's own routes (`/machines/{id}/health/snooze`, `.../unsnooze`,
`machine.manage`), back to this page. Scoped to the machines the account
can see. The **Tune-up** tab next to it is `health_tune_up`."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user, require_permission
from app.core.csrf import verify_csrf
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import attention, background_problems, machine_health, proxy_trust
from app.services.access_scope import allowed_group_ids
from app.web.routes.health_tune_up import health_tabs
from app.web.templating import templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])


@router.get("/health")
async def fleet_health_page(
    request: Request,
    page: int = Query(1, ge=1),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    scope = await allowed_group_ids(db, current_user)
    entries = await attention.listing(db, current_user)
    pages = max(1, -(-len(entries) // attention.PAGE_SIZE))
    page = min(page, pages)
    first = (page - 1) * attention.PAGE_SIZE
    return templates.TemplateResponse(
        request,
        "health/index.html",
        {
            "fleet": await machine_health.fleet_health(db, scope),
            "entries": entries[first : first + attention.PAGE_SIZE],
            "entry_count": len(entries),
            "page": page,
            "pages": pages,
            "max_listed": attention.MAX_LISTED,
            "snoozes": await machine_health.all_snoozes(db, scope),
            "can_manage": current_user.has_permission(Permission.MACHINE_MANAGE),
            "tabs": health_tabs(request),
            "active_tab": "health",
        },
    )


@router.post(
    "/health/snooze",
    dependencies=[
        Depends(require_permission(Permission.MACHINE_MANAGE)),
        Depends(verify_csrf),
    ],
)
async def snooze_problem_everywhere(
    request: Request,
    group: str = Form(..., max_length=attention.MAX_GROUP_LENGTH),
    duration: str = Form("24h"),
    note: str = Form(""),
    origin: str = Form(""),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Put one problem off on every machine that has it now
    (`app.services.attention.snooze_group`)."""
    try:
        hours = machine_health.snooze_hours_for(duration)
        machines = await attention.snooze_group(
            db,
            group,
            group_ids=await allowed_group_ids(db, current_user),
            hours=hours,
            by=current_user.username,
            note=note,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    await db.commit()
    if machines:
        await log_event(
            db,
            request=request,
            action="machine.health.snooze",
            summary=f'Snoozed "{group}" on {len(machines)} machine(s)',
            target_type="machine",
            details={
                "group": group,
                "hours": hours,
                "note": note.strip()[:500] or None,
                "machines": [m.name for m in machines[:100]],
                "machine_count": len(machines),
            },
        )
    return RedirectResponse(
        url="/dashboard" if origin == "dashboard" else "/health",
        status_code=status.HTTP_303_SEE_OTHER,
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
    close_machines, close_fleet = await background_problems.closable_by(db, current_user)
    closable = {
        r.problem.id
        for r in rows
        if r.problem.resolved_at is None
        and (
            close_fleet
            if r.problem.machine_id is None
            else close_machines is None or r.problem.machine_id in close_machines
        )
    }
    return templates.TemplateResponse(
        request,
        "health/problems.html",
        {
            "rows": rows,
            "closable": closable,
            "split_message": background_problems.summary_and_details,
            "open_count": sum(1 for r in rows if r.problem.resolved_at is None),
            "only": only,
            "proxy_trust": proxy_trust.find() if include_fleet and only is None else None,
            "tabs": health_tabs(request),
            "active_tab": "problems",
        },
    )


@router.post("/health/problems/close", dependencies=[Depends(verify_csrf)])
async def close_background_problems(
    request: Request,
    problem: str = Form(""),
    machine: str = Form(""),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Close one problem by hand (`problem`), or every open one the account
    may close (`machine`: of that machine only). One that is still there
    opens again the next time it happens. Problems of a machine need
    `machine.manage`, those of no machine `settings.manage`."""
    machine_ids, include_fleet = await background_problems.closable_by(db, current_user)
    if not include_fleet and machine_ids is not None and not machine_ids:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Not allowed to close problems.")
    try:
        problem_id = uuid.UUID(problem) if problem else None
        machine_id = uuid.UUID(machine) if machine else None
    except ValueError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Not a valid id."
        ) from None
    closed = await background_problems.close(
        db,
        machine_ids,
        include_fleet=include_fleet,
        problem_id=problem_id,
        machine_id=machine_id,
    )
    if closed:
        await db.commit()
        await log_event(db, request=request, **background_problems.close_audit(closed))
    return RedirectResponse(
        url="/health/problems" + (f"?machine={machine_id}" if machine_id else ""),
        status_code=status.HTTP_303_SEE_OTHER,
    )
