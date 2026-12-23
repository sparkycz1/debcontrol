"""Who gets onto the machines and what runs there on a schedule
(`app.services.machine_access`), across the machines the account sees:

- `/security/logins` — SSH logins, the ones from a new address marked, and
  failed attempts per machine;
- `/security/access` — every SSH key and the accounts it opens, and every
  account with what it may do;
- `/security/access/key?fp=` — one key: where it is, and taking it off
  chosen machines (`action.terminal`);
- `/health/jobs` — systemd timers and cron jobs, what is wrong first.

Each takes `?machine=<id>` for one machine. The rest needs `machine.view`.
A cron job's full command line can hold a password: only an account with
`action.terminal` sees it, the others the program's name."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user, require_permission
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.db.models.machine_access import SshKeyRemoval
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import machine_access
from app.tasks.access import remove_ssh_key
from app.web.routes.health_tune_up import health_tabs
from app.web.routes.security import security_tabs
from app.web.templating import templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])

DAY_CHOICES = (1, 7, 30, 90)
MAX_LOGINS = 300
MAX_ROWS = 500


def _machine_id(text: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(text) if text else None
    except ValueError:
        return None


def _name_of(rows: list[machine_access.StateRow], machine_id: uuid.UUID | None) -> str | None:
    return next((r.machine_name for r in rows if r.machine_id == machine_id), None)


@router.get("/security/logins")
async def ssh_logins_page(
    request: Request,
    q: str = Query("", max_length=100),
    days: int = 7,
    new: bool = False,
    machine: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    days = days if days in DAY_CHOICES else 7
    machine_id = _machine_id(machine)
    since = datetime.now(UTC) - timedelta(days=days)
    logins, more = await machine_access.list_logins(
        db, current_user,
        since=since, machine_id=machine_id, query=q, new_only=new, limit=MAX_LOGINS,
    )
    states = await machine_access.states(db, current_user, machine_id)
    names = {
        key.fingerprint: key.comments[0]
        for key in machine_access.keys_by_fingerprint(states, set())
        if key.comments
    }
    return templates.TemplateResponse(
        request,
        "security/logins.html",
        {
            "logins": logins,
            "more": more,
            "failed": await machine_access.list_failed(
                db, current_user, since=since, machine_id=machine_id
            ),
            "unreadable": [r for r in states if r.state and r.state.logins_readable is False],
            "key_names": names,
            "q": q,
            "days": days,
            "day_choices": DAY_CHOICES,
            "new": new,
            "machine_id": machine_id,
            "machine_name": _name_of(states, machine_id),
            "tabs": security_tabs(request),
            "active_tab": "logins",
        },
    )


@router.get("/security/access")
async def ssh_access_page(
    request: Request,
    q: str = Query("", max_length=100),
    machine: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine_id = _machine_id(machine)
    states = await machine_access.states(db, current_user, machine_id)
    keys = machine_access.keys_by_fingerprint(states, await machine_access.own_fingerprints(db))
    people = [
        (row, account)
        for row in states
        for account in (row.state.accounts if row.state else None) or []
    ]
    text = q.strip().lower()
    if text:
        keys = [
            key for key in keys
            if text in key.fingerprint.lower()
            or any(text in comment.lower() for comment in key.comments)
            or any(text in (p.account.lower(), p.machine_name.lower()) for p in key.places)
        ]
        people = [
            (row, account) for row, account in people
            if text in account["name"].lower() or text in row.machine_name.lower()
        ]
    return templates.TemplateResponse(
        request,
        "security/access.html",
        {
            "keys": keys[:MAX_ROWS],
            "people": people[:MAX_ROWS],
            "key_count": len(keys),
            "people_count": len(people),
            "partial": [r for r in states if r.state and not r.state.accounts_complete],
            "q": q,
            "machine_id": machine_id,
            "machine_name": _name_of(states, machine_id),
            "tabs": security_tabs(request),
            "active_tab": "access",
        },
    )


@router.get("/security/access/key")
async def ssh_key_page(
    request: Request,
    fp: str = Query("", max_length=64),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    states = await machine_access.states(db, current_user)
    keys = machine_access.keys_by_fingerprint(states, await machine_access.own_fingerprints(db))
    key = next((k for k in keys if k.fingerprint == fp), None)
    removals = await machine_access.list_removals(db, current_user, fp) if fp else []
    if key is None and not removals:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "security/key.html",
        {
            "fingerprint": fp,
            "key": key,
            "removals": removals,
            "waiting": any(r.removal.status == "pending" for r in removals),
            "can_remove": current_user.has_permission(Permission.ACTION_TERMINAL),
            "csrf_token": csrf_token,
            "tabs": security_tabs(request),
            "active_tab": "access",
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post(
    "/security/access/key/remove",
    dependencies=[
        Depends(require_permission(Permission.ACTION_TERMINAL)),
        Depends(verify_csrf),
    ],
)
async def remove_ssh_key_everywhere(
    request: Request,
    fingerprint: str = Form(...),
    machine_ids: list[uuid.UUID] = Form(default=[]),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Take a key off the ticked machines, one background task each. The
    same permission as the terminal: it decides who can sign in there."""
    try:
        removals = await machine_access.request_key_removal(
            db, current_user, fingerprint, set(machine_ids)
        )
    except machine_access.KeyNotRemovableError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await log_key_removal(db, request, removals)
    # The stored fingerprint, quoted: base64 has "+" and "/".
    return RedirectResponse(
        url=f"/security/access/key?fp={quote(removals[0].fingerprint, safe='')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


async def log_key_removal(
    db: AsyncSession,
    request: Request,
    removals: list[SshKeyRemoval],
) -> None:
    """The audit entry, then one task per machine."""
    fingerprint = removals[0].fingerprint
    name = removals[0].comment or fingerprint
    await log_event(
        db,
        request=request,
        action="ssh_key.remove",
        summary=f'Asked to remove the SSH key "{name}" from {len(removals)} machine(s)',
        details={
            "fingerprint": fingerprint,
            "comment": removals[0].comment,
            "machine_ids": [str(r.machine_id) for r in removals],
        },
    )
    for removal in removals:
        remove_ssh_key.delay(str(removal.id))


@router.get("/health/jobs")
async def scheduled_jobs_page(
    request: Request,
    q: str = Query("", max_length=100),
    state: str = "",
    machine: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    state = state if state in machine_access.JOB_FILTERS else ""
    machine_id = _machine_id(machine)
    states = await machine_access.states(db, current_user, machine_id, want="jobs")
    jobs = machine_access.list_jobs(states, state, q)
    return templates.TemplateResponse(
        request,
        "health/jobs.html",
        {
            "jobs": jobs[:MAX_ROWS],
            "job_count": len(jobs),
            "problem_count": len(machine_access.list_jobs(states, "problem")),
            "unreadable": [r for r in states if r.state and r.state.cron_readable is False],
            "show_commands": current_user.has_permission(Permission.ACTION_TERMINAL),
            "q": q,
            "state": state,
            "states": machine_access.JOB_FILTERS,
            "machine_id": machine_id,
            "machine_name": _name_of(states, machine_id),
            "tabs": health_tabs(request),
            "active_tab": "jobs",
        },
    )
