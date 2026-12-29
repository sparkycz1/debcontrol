"""REST API for machine health (`app.services.machine_health`) — the same
reads and the same snooze/clear actions as the Health page and a
machine's health panel, under the same permissions (`machine.view` to
read, `machine.manage` to snooze) and audit action codes, scoped to the
machines the token's account can see.

- `GET /api/v1/health` — the fleet: score, count per status, every
  machine with a warning or a critical problem, every snoozed problem.
- `GET /api/v1/machines/{id}/health` — one machine: status, the twelve
  categories, its problems and its snoozed problems.
- `GET /api/v1/attention` — every open problem of the fleet in one list
  (`app.services.attention`): machines, checks, certificates, debcontrol.
- `POST /api/v1/health/snoozes` — snooze one problem on every machine that
  has it, by its `group` from the list above.
- `POST /api/v1/machines/{id}/health/snoozes` — snooze one problem (by its
  `key`) for `hours`, or until it is gone (`hours` null).
- `DELETE /api/v1/machines/{id}/health/snoozes/{key}` — clear a snooze.
- `GET /api/v1/machines/{id}/health/usual` — the machine's usual behavior
  at this hour of the week (`app.services.machine_baseline`) next to its
  readings now; `?week=true` adds all 168 hours of each metric.
- `GET /api/v1/background-problems`, `POST /api/v1/background-problems/close`
  — what debcontrol could not do in the background, and closing it by hand.

Each problem carries its message key (`health.finding.<message>`) with
its parameters, plus `text`: the sentence in the token owner's language.
The thresholds are settings (`GET`/`PATCH /api/v1/settings`,
`health_*`)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.schemas.machine_health import (
    BackgroundProblemsCloseRequest,
    HealthGroupSnoozeRequest,
    HealthSnoozeRequest,
)
from app.services import attention, background_problems, machine_health
from app.services.access_scope import allowed_group_ids
from app.web.routes.api_v1_common import get_machine_or_404

router = APIRouter(prefix="/api/v1")

_view = Depends(require_api_permission(Permission.MACHINE_VIEW))
_manage = Depends(require_api_permission(Permission.MACHINE_MANAGE))


def _with_text(item: dict[str, Any], locale: str | None) -> dict[str, Any]:
    finding = machine_health.Finding.from_dict(item)
    return {**item, "text": machine_health.finding_text(finding, locale) if finding else None}


def _view_dict(view: machine_health.HealthView, locale: str | None) -> dict[str, Any]:
    data = view.as_dict()
    data["problems"] = [_with_text(p, locale) for p in data["problems"]]
    data["snoozed"] = [_with_text(p, locale) for p in data["snoozed"]]
    return data


@router.get("/health", dependencies=[_view])
async def fleet_health_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> dict[str, object]:
    scope = await allowed_group_ids(db, user)
    fleet = await machine_health.fleet_health(db, scope)
    machines = await machine_health.worst_machines(db, scope, limit=0)
    snoozes = await machine_health.all_snoozes(db, scope)
    return {
        **fleet.as_dict(),
        "machines": [
            {"id": str(m.id), "name": m.name, **_view_dict(v, user.locale)} for m, v in machines
        ],
        "snoozes": [
            {
                **machine_health.snooze_to_dict(s),
                "machine_name": m.name,
                "problem": _with_text(f.as_dict(), user.locale) if f else None,
            }
            for m, s, f in snoozes
        ],
    }


@router.get("/attention", dependencies=[_view])
async def attention_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, Any]]:
    """What needs attention, worst first: each entry with its `severity`,
    `category`, `text`, the machines or checks it is about (`targets`) and
    the `group` that `POST /api/v1/health/snoozes` takes. The failures of
    debcontrol itself need `settings.view`."""
    return [attention.as_dict(entry, user.locale) for entry in await attention.listing(db, user)]


@router.post("/health/snoozes", dependencies=[_manage], status_code=status.HTTP_201_CREATED)
async def snooze_health_group_api(
    payload: HealthGroupSnoozeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Snooze one problem on every machine that has it now. 404 when no
    machine this token can see has it."""
    try:
        machines = await attention.snooze_group(
            db,
            payload.group,
            group_ids=await allowed_group_ids(db, user),
            hours=payload.hours,
            by=user.username,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    if not machines:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="No machine has this problem.")
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.health.snooze",
        summary=f'Snoozed "{payload.group}" on {len(machines)} machine(s) (REST API)',
        target_type="machine",
        details={
            "group": payload.group,
            "hours": payload.hours,
            "note": payload.note,
            "machines": [m.name for m in machines[:100]],
            "machine_count": len(machines),
        },
    )
    return {"group": payload.group, "machines": [{"id": str(m.id), "name": m.name}
                                                 for m in machines]}


@router.get("/machines/{machine_id}/health", dependencies=[_view])
async def machine_health_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    return _view_dict(await machine_health.view_for(db, machine), user.locale)


@router.get("/machines/{machine_id}/health/usual", dependencies=[_view])
async def machine_usual_behavior_api(
    machine_id: uuid.UUID,
    week: bool = False,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Usual behavior now: each metric's usual range (5th-95th percentile)
    and median at this hour of the week (UTC), the reading now and whether
    it is unusual. Network in bytes/second, latency in ms, CPU and memory
    in percent, load as the 1-minute load average."""
    machine = await get_machine_or_404(machine_id, db, user)
    usual = await machine_health.usual_now(db, machine)
    data: dict[str, object] = usual.as_dict()
    if week:
        data["week"] = {
            metric: [
                None if b is None else {"samples": b.samples, "median": round(b.median, 3),
                                        "low": round(b.p5, 3), "high": round(b.p95, 3)}
                for b in buckets
            ]
            for metric, buckets in (usual.baseline.buckets if usual.baseline else {}).items()
        }
    return data


@router.post(
    "/machines/{machine_id}/health/snoozes",
    dependencies=[_manage],
    status_code=status.HTTP_201_CREATED,
)
async def snooze_machine_health_api(
    payload: HealthSnoozeRequest,
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Snooze one current problem: it stops counting towards the machine's
    health until `hours` pass, it goes away, it gets worse or the snooze is
    deleted. 404 when the machine has no such problem right now."""
    machine = await get_machine_or_404(machine_id, db, user)
    try:
        row = await machine_health.snooze(
            db, machine, payload.key, hours=payload.hours, by=user.username, note=payload.note
        )
    except machine_health.UnknownFindingError:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, detail="No such problem on this machine."
        ) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.health.snooze",
        summary=f'Snoozed "{payload.key}" on "{machine.name}" (REST API)',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"key": payload.key, "hours": payload.hours, "note": row.note},
    )
    return {"snooze": machine_health.snooze_to_dict(row)}


@router.delete(
    "/machines/{machine_id}/health/snoozes/{key:path}",
    dependencies=[_manage],
    status_code=status.HTTP_204_NO_CONTENT,
)
async def unsnooze_machine_health_api(
    request: Request,
    machine_id: uuid.UUID,
    key: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    machine = await get_machine_or_404(machine_id, db, user)
    found = await machine_health.unsnooze(db, machine, key)
    await db.commit()
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="This problem is not snoozed.")
    await log_event(
        db,
        request=request,
        action="machine.health.snooze.clear",
        summary=f'Cleared the snooze of "{key}" on "{machine.name}" (REST API)',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"key": key},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/background-problems", dependencies=[_view])
async def background_problems_api(
    machine_id: uuid.UUID | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    """What went wrong in the background (Health -> Problems): open ones
    first, then the ones fixed in the last 7 days, each with `source`
    (facts, packages, services, readiness, updates, monitoring or
    `task:<name>`), `kind` (timeout, connection, auth, host_key, error),
    `message`, `count`, `first_at`, `last_at`, `resolved_at` and `closed_by`
    (success, quiet = not seen again for 7 days, manual). Problems of
    no machine (a crashed task) need `settings.view`. `?machine_id=` for
    one machine."""
    machine_ids, include_fleet = await background_problems.scope_of(db, user)
    if machine_id is not None:
        await get_machine_or_404(machine_id, db, user)
    rows = await background_problems.listing(
        db,
        machine_ids,
        include_fleet=include_fleet and machine_id is None,
        machine_id=machine_id,
    )
    return [background_problems.to_dict(r) for r in rows]


@router.post("/background-problems/close")
async def close_background_problems_api(
    payload: BackgroundProblemsCloseRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, int]:
    """Close open problems by hand: the one with this `id`, the ones of one
    `machine_id`, or with neither every open one this account may close.
    Problems of a machine need `machine.manage`, those of no machine
    `settings.manage`. A problem that is still there opens again the next
    time it happens. 404 when `id` is not an open problem in reach."""
    machine_ids, include_fleet = await background_problems.closable_by(db, user)
    if not include_fleet and machine_ids is not None and not machine_ids:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Not allowed to close problems.")
    if payload.machine_id is not None:
        await get_machine_or_404(payload.machine_id, db, user)
    closed = await background_problems.close(
        db,
        machine_ids,
        include_fleet=include_fleet,
        problem_id=payload.id,
        machine_id=payload.machine_id,
    )
    if payload.id is not None and not closed:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="No such open problem.")
    if closed:
        await db.commit()
        await log_event(
            db, request=request, **background_problems.close_audit(closed, via_api=True)
        )
    return {"closed": len(closed)}
