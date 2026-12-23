"""Disks (nav: **Disks**, `machine.view`): every physical disk followed by
its serial number (`app.services.disk_history`), wherever it sits now.

- `/disks` — all of them: machine and device, model, kind, temperature,
  wear, the failure risk and how many events each has; `?risk=` narrows
  to "elevated", "high" or "failing" (all three with `?risk=attention`).
- `/disks/{id}` — one disk: the risk and why, wear, data written, the
  temperature over `?days=` (7, 30, 90 or 365), its error counters, every
  event it ever had (also from other machines) and its S.M.A.R.T.
  attributes.
- `POST /disks/{id}/self-test` — start a short or long S.M.A.R.T. test
  now (`action.updates`; `app.services.disk_tests`).
- `/disks/{id}/report` — the same as one printable page (for a warranty
  claim: print it or save it as PDF from the browser).

Scoped to the disks of machines the account can see; one that isn't (or
doesn't exist) is a 404."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user, require_permission
from app.core.app_settings import get_or_create_app_settings
from app.core.csrf import verify_csrf
from app.db.models.disk import Disk
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import disk_history, disk_tests
from app.tasks.disk_tests import start_disk_test
from app.web.templating import templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])

DAY_CHOICES = (7, 30, 90, 365)
ATTENTION = ("elevated", "high", "failing")


def _risk_of(disk: Disk) -> str:
    return str((disk.prediction or {}).get("risk") or "low")


async def _disk_or_404(db: AsyncSession, user: User, disk_id: uuid.UUID) -> Disk:
    disk = await disk_history.visible_disk(db, user, disk_id)
    if disk is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return disk


@router.get("/disks")
async def disks_page(
    request: Request,
    risk: str = Query("", pattern="^(|low|elevated|high|failing|attention)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    query = await disk_history.visible_disks_query(db, current_user)
    disks = list((await db.execute(query)).scalars().all())
    counts = dict.fromkeys(disk_history.RISKS, 0)
    for disk in disks:
        counts[_risk_of(disk)] = counts.get(_risk_of(disk), 0) + 1
    if risk == "attention":
        disks = [d for d in disks if _risk_of(d) in ATTENTION]
    elif risk:
        disks = [d for d in disks if _risk_of(d) == risk]
    disks.sort(
        key=lambda d: (
            -disk_history.RISKS.index(_risk_of(d)),
            (d.machine_name or "").lower(),
            d.device or "",
        )
    )
    settings = await get_or_create_app_settings(db)
    return templates.TemplateResponse(
        request,
        "disks/list.html",
        {
            "disks": [
                (d, disk_history.latest_view(d), disk_history.prediction_view(d)) for d in disks
            ],
            "risk": risk,
            "counts": counts,
            "thresholds": disk_history.DiskThresholds.from_settings(settings),
        },
    )


async def _detail_context(
    db: AsyncSession, disk: Disk, days: int
) -> dict[str, object]:
    now = datetime.now(UTC)
    samples = await disk_history.samples_since(db, disk.id, now - timedelta(days=days))
    settings = await get_or_create_app_settings(db)
    thresholds = disk_history.DiskThresholds.from_settings(settings)
    latest = disk_history.latest_view(disk)
    temp_class = disk_history.temperature_class(latest)
    return {
        "disk": disk,
        "latest": latest,
        "prediction": disk_history.prediction_view(disk),
        "events": await disk_history.events_of(db, disk.id),
        "samples": samples,
        "sample_times": [s.sampled_at for s in samples],
        "temperatures": [s.temperature_c for s in samples],
        "days": days,
        "day_choices": DAY_CHOICES,
        "temp_class": temp_class,
        "temp_thresholds": thresholds.temp[temp_class],
        "thresholds": thresholds,
        "wear_level": disk_history.wear_level(latest, thresholds),
        "temperature_level": disk_history.temperature_level(latest, thresholds),
        "tests": disk_tests.view(disk),
        "now": now,
    }


@router.get("/disks/{disk_id}")
async def disk_page(
    request: Request,
    disk_id: uuid.UUID,
    days: int = Query(30),
    test: str = "",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    disk = await _disk_or_404(db, current_user, disk_id)
    if days not in DAY_CHOICES:
        days = 30
    return templates.TemplateResponse(
        request,
        "disks/detail.html",
        {
            **await _detail_context(db, disk, days),
            "can_test": current_user.has_permission(Permission.ACTION_UPDATES),
            "test_asked": test == "asked",
        },
    )


@router.post(
    "/disks/{disk_id}/self-test",
    dependencies=[Depends(require_permission(Permission.ACTION_UPDATES)), Depends(verify_csrf)],
)
async def start_disk_self_test(
    request: Request,
    disk_id: uuid.UUID,
    kind: str = Form(..., pattern="^(short|long)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    disk = await _disk_or_404(db, current_user, disk_id)
    await ask_for_self_test(db, request, disk, kind, current_user)
    return RedirectResponse(
        url=f"/disks/{disk.id}?test=asked", status_code=status.HTTP_303_SEE_OTHER
    )


async def ask_for_self_test(
    db: AsyncSession, request: Request, disk: Disk, kind: str, user: User
) -> None:
    """Start a self-test in the background and record who asked."""
    start_disk_test.delay(str(disk.id), kind, user.username)
    await log_event(
        db,
        request=request,
        action="disk.self_test",
        summary=f"Started a {kind} self-test of disk {disk.model} {disk.serial}",
        target_type="machine",
        target_id=disk.machine_id,
        target_label=disk.machine_name,
        details={"disk_id": str(disk.id), "serial": disk.serial, "kind": kind},
    )


@router.get("/disks/{disk_id}/report")
async def disk_report(
    request: Request,
    disk_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    disk = await _disk_or_404(db, current_user, disk_id)
    return templates.TemplateResponse(
        request, "disks/report.html", await _detail_context(db, disk, 365)
    )
