"""REST API for what is on a machine and how it is doing: packages, services,
hardware, monitoring, watched files, purchase details, timeline and notes.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import asdict
from datetime import date, datetime

# NOT the builtin `TimeoutError` — `celery.exceptions.TimeoutError` does not
# subclass it, so catching the builtin around `AsyncResult.get(timeout=...)`
# would silently never match.
from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_note import MAX_NOTE_LENGTH
from app.db.models.machine_package import MachinePackage
from app.db.models.machine_service import MachineService
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import (
    hardware_inventory,
    machine_timeline,
    monitoring_history,
    power_estimate,
    watched_files,
)
from app.services.machine_notes import EmptyNoteError, add_note, delete_note
from app.ssh.packages import PackageSource
from app.tasks import inventory_jobs, monitoring_jobs, reachability_jobs
from app.tasks.inventory_jobs import check_watched_files
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import (
    as_utc,
    get_machine_or_404,
    machine_to_dict,
    manage_machines,
    package_to_dict,
    view_machines,
)

router = APIRouter(prefix="/api/v1")


@router.get("/machines/{machine_id}/timeline", dependencies=[view_machines])
async def machine_timeline_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
    days: int = machine_timeline.DEFAULT_RANGE_DAYS,
    kind: str = "",
) -> dict[str, object]:
    """A machine's History tab as data, newest first: notes, detected
    changes, update runs, reachability transitions and — only for a token
    whose user has `audit.view` — audited actions. `days` is one of
    1/7/30/90/365, `kind` optionally one of `note`/`change`/`update_run`/
    `reachability`/`audit`. See `app.services.machine_timeline`."""
    machine = await get_machine_or_404(machine_id, db, user)
    timeline = await machine_timeline.load_timeline(
        db,
        machine,
        days=days,
        include_audit=user.has_permission(Permission.AUDIT_VIEW),
        kinds={kind} if kind in machine_timeline.TIMELINE_KINDS else None,
    )
    return {
        "days": timeline.days,
        "since": timeline.since.isoformat(),
        "truncated": timeline.truncated,
        "includes_audit": timeline.includes_audit,
        "events": [event.as_dict() for event in timeline.events],
    }


class MachineNoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=MAX_NOTE_LENGTH)


@router.post(
    "/machines/{machine_id}/notes",
    dependencies=[manage_machines],
    status_code=status.HTTP_201_CREATED,
)
async def add_machine_note_api(
    machine_id: uuid.UUID,
    payload: MachineNoteCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Add a note to the machine's history — same as the History tab's
    form (`machine.manage`, audited as `machine.note.add`)."""
    machine = await get_machine_or_404(machine_id, db, user)
    try:
        note = await add_note(db, request, machine, user, payload.body)
    except EmptyNoteError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="The note is empty."
        ) from None
    return {
        "id": str(note.id),
        "author": note.author,
        "body": note.body,
        "created_at": note.created_at.isoformat() if note.created_at else None,
    }


@router.delete(
    "/machines/{machine_id}/notes/{note_id}",
    dependencies=[manage_machines],
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_machine_note_api(
    machine_id: uuid.UUID,
    note_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> None:
    machine = await get_machine_or_404(machine_id, db, user)
    if not await delete_note(db, request, machine, note_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found.")


@router.get("/machines/{machine_id}/packages", dependencies=[view_machines])
async def list_machine_packages_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    pkg_source: str = "",
    held_only: bool = False,
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    await get_machine_or_404(machine_id, db, user)
    query = select(MachinePackage).where(MachinePackage.machine_id == machine_id)
    if q.strip():
        query = query.where(MachinePackage.name.ilike(f"%{q.strip()}%"))
    if pkg_source in {source.value for source in PackageSource}:
        query = query.where(MachinePackage.source == PackageSource(pkg_source))
    if held_only:
        query = query.where(MachinePackage.held.is_(True))
    result = await db.execute(query.order_by(MachinePackage.source, MachinePackage.name))
    return [package_to_dict(p) for p in result.scalars().all()]


@router.get("/machines/{machine_id}/packages/held", dependencies=[view_machines])
async def list_machine_held_packages_api(
    machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    await get_machine_or_404(machine_id, db, user)
    result = await db.execute(
        select(MachinePackage)
        .where(MachinePackage.machine_id == machine_id, MachinePackage.held.is_(True))
        .order_by(MachinePackage.name)
    )
    return [package_to_dict(p) for p in result.scalars().all()]


@router.get("/machines/{machine_id}/services", dependencies=[view_machines])
async def list_machine_services_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    state: str = "",
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """The Monitoring tab's systemd services table, with the same
    per-service CPU/memory columns (see MachineService)."""
    await get_machine_or_404(machine_id, db, user)
    query = select(MachineService).where(MachineService.machine_id == machine_id)
    if q.strip():
        query = query.where(MachineService.unit.ilike(f"%{q.strip()}%"))
    if state:
        query = query.where(MachineService.active_state == state)
    result = await db.execute(query.order_by(MachineService.unit))
    return [
        {
            "unit": s.unit,
            "load_state": s.load_state,
            "active_state": s.active_state,
            "sub_state": s.sub_state,
            "description": s.description,
            "cpu_percent": s.cpu_percent,
            "cpu_percent_peak": s.cpu_percent_peak,
            "memory_bytes": s.memory_bytes,
            "memory_peak_bytes": s.memory_peak_bytes,
        }
        for s in result.scalars().all()
    ]


@router.get("/machines/{machine_id}/hardware", dependencies=[view_machines])
async def get_machine_hardware_api(
    machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Everything the Monitoring tab shows beyond the trend graphs, as of
    the latest readings: S.M.A.R.T. detail (facts cadence), Docker
    containers, the most recent sample's sensors/fans/GPUs, PCIe and USB
    devices, IPMI sensors and event log, and the UPSes NUT serves."""
    machine = await get_machine_or_404(machine_id, db, user)
    latest = (
        await db.execute(
            select(MachineMonitoringSample)
            .where(MachineMonitoringSample.machine_id == machine_id)
            .order_by(MachineMonitoringSample.sampled_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return {
        "is_physical": machine.is_physical,
        # systemd-detect-virt's kind ("none", "kvm", "lxc", ...; 0.152.0).
        "virtualization": machine.virtualization,
        "smart_devices": machine.smart_devices,
        "docker_status": machine.docker_status,
        "docker_containers": machine.docker_containers,
        "disk_forecast": machine.disk_forecast,
        "docker_image_updates": machine.docker_image_updates,
        # Which newer version exists, per image, with only the keys that
        # are known: `local_version` / `remote_version` (what the image
        # declares), `series` (newest tag of the same series) and `newest`
        # (newest tag of all, when that is another one).
        "docker_image_versions": machine.docker_image_versions,
        "docker_images_checked_at": (
            machine.docker_images_checked_at.isoformat()
            if machine.docker_images_checked_at
            else None
        ),
        "docker_image_check": machine.docker_image_check,
        "sampled_at": latest.sampled_at.isoformat() if latest else None,
        "sensor_temps": latest.sensor_temps if latest else None,
        "sensor_fans": latest.sensor_fans if latest else None,
        "gpus": latest.gpus if latest else None,
        "gpu_power_watts": latest.gpu_power_watts if latest else None,
        # app.ssh.peripherals (with facts) and app.ssh.ups (every sample).
        "pci_devices": machine.pci_devices,
        "usb_devices": machine.usb_devices,
        "ipmi": machine.ipmi,
        "ups_devices": machine.ups_devices,
    }


@router.get("/machines/{machine_id}/monitoring", dependencies=[view_machines])
async def get_machine_monitoring_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    range_key: str = Query(
        monitoring_history.DEFAULT_TIME_RANGE,
        description="One of " + ", ".join(k for k, _l, _d in monitoring_history.TIME_RANGES),
    ),
    start: datetime | None = Query(
        None, description="With `end`: a custom window instead of `range_key` (ISO 8601)."
    ),
    end: datetime | None = Query(None, description="End of the custom window (ISO 8601)."),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The Monitoring tab's trend graphs as data: CPU/RAM/load, network and
    disk I/O rates, filesystem usage and availability/latency, downsampled
    to ~150 points over `range_key` (`bucket_timestamps` is the shared X
    axis), plus the latest raw readings. `/hardware` has the rest of the
    tab (S.M.A.R.T., Docker, sensors)."""
    machine = await get_machine_or_404(machine_id, db, user)
    window = monitoring_history.resolve_window(range_key, as_utc(start), as_utc(end))
    history, availability = await monitoring_history.load_machine_history(
        db, machine_id, window
    )
    encoded: dict[str, object] = jsonable_encoder(
        {
            "monitoring": asdict(history),
            "availability": asdict(availability),
            "power_estimate": asdict(power_estimate.estimate(history, machine)),
        }
    )
    return {
        "range_key": window.range_key,
        "since": window.since.isoformat(),
        "until": window.until.isoformat() if window.until else None,
        **encoded,
    }


@router.post("/machines/{machine_id}/monitoring/refresh", dependencies=[manage_machines])
async def refresh_monitoring_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The Monitoring tab's "Refresh now": a fresh monitoring sample,
    reachability check and services snapshot, waited for together."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    monitoring_result = monitoring_jobs.sample_machine_monitoring.delay(str(machine.id))
    reachability_result = reachability_jobs.check_machine_reachability_now.delay(str(machine.id))
    services_result = inventory_jobs.refresh_machine_services.delay(str(machine.id))
    error: str | None = None
    try:
        results = await asyncio.gather(
            task_answer(monitoring_result, timeout=app_settings.ssh_connect_timeout + 30),
            task_answer(reachability_result, timeout=app_settings.ssh_connect_timeout + 15),
            task_answer(services_result, timeout=app_settings.ssh_connect_timeout + 15),
        )
        for result in results:
            if isinstance(result, dict) and not result.get("ok"):
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The background job did not respond in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.monitoring.refresh",
        summary=f'Refreshed monitoring for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True}


@router.post("/machines/{machine_id}/refresh-facts", dependencies=[manage_machines])
async def refresh_facts_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_facts.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 5)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The background job did not respond in time."
    except Exception as exc:
        error = str(exc)

    if error is None:
        machine = await get_machine_or_404(machine_id, db, user)

    await log_event(
        db,
        request=request,
        action="machine.facts.refresh",
        summary=f'Refreshed facts for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return machine_to_dict(machine)


@router.post("/machines/{machine_id}/refresh-packages", dependencies=[manage_machines])
async def refresh_packages_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_packages.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The background job did not respond in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.packages.refresh",
        summary=f'Refreshed installed packages for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True}


@router.post("/machines/{machine_id}/refresh-services", dependencies=[manage_machines])
async def refresh_services_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_services.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The background job did not respond in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.services.refresh",
        summary=f'Refreshed services for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True}


class _Asset(BaseModel):
    purchase_date: date | None = None
    warranty_until: date | None = None
    serial: str | None = Field(default=None, max_length=128)
    note: str | None = Field(default=None, max_length=255)


@router.get("/hardware-inventory", dependencies=[view_machines])
async def hardware_inventory_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, object]]:
    """Every machine that is not known to be virtual: vendor, model and
    serial from its firmware, the purchase and warranty dates someone
    recorded, and `warranty_days_left` (negative once it has ended).
    Soonest warranty end first."""
    return [
        {
            "machine_id": str(row.machine.id),
            "machine_name": row.machine.name,
            **(hardware_inventory.as_dict(row.machine) or {}),
        }
        for row in await hardware_inventory.inventory(db, user)
    ]


@router.put("/machines/{machine_id}/asset", dependencies=[manage_machines])
async def set_machine_asset_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _Asset,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Record when a physical machine was bought, until when its warranty
    runs, a serial number to use instead of the firmware's, and a note.
    Sends the whole record: a field left out is cleared. 400 for a
    virtual machine."""
    machine = await get_machine_or_404(machine_id, db, user)
    if not hardware_inventory.applies(machine):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A virtual machine has no hardware record.",
        )
    try:
        hardware_inventory.apply_asset(
            machine,
            purchase_date=payload.purchase_date,
            warranty_until=payload.warranty_until,
            asset_serial=payload.serial or "",
            asset_note=payload.note or "",
        )
    except hardware_inventory.AssetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.asset.update",
        summary=f'Changed the hardware record of "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={
            "purchase_date": str(payload.purchase_date) if payload.purchase_date else None,
            "warranty_until": str(payload.warranty_until) if payload.warranty_until else None,
        },
    )
    return hardware_inventory.as_dict(machine) or {}


class _WatchedFiles(BaseModel):
    paths: list[str] = Field(max_length=watched_files.MAX_FILES)


@router.get("/machines/{machine_id}/watched-files", dependencies=[view_machines])
async def watched_files_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """The files watched for changes on this machine: path, state
    (`pending` / `ok` / `missing` / `unreadable` / `too_large`), when last
    read and last changed, and by how many lines. Never the content."""
    machine = await get_machine_or_404(machine_id, db, user)
    return [watched_files.as_dict(row) for row in await watched_files.list_files(db, machine.id)]


@router.put("/machines/{machine_id}/watched-files", dependencies=[manage_machines])
async def set_watched_files_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _WatchedFiles,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """Replace the list of watched files (full paths readable by the
    machine's account; at most 20). A file dropped from the list is
    forgotten together with what was stored of it."""
    machine = await get_machine_or_404(machine_id, db, user)
    try:
        wanted = watched_files.parse_paths("\n".join(payload.paths))
    except watched_files.WatchedFilesError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    added, removed = await watched_files.set_paths(db, machine, wanted)
    if added or removed:
        await log_event(
            db,
            request=request,
            action="machine.watched_files.update",
            summary=f'Changed the watched files of "{machine.name}"',
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details={"file": wanted, "added": added, "removed": removed},
        )
    if wanted and machine.host_key_fingerprint:
        check_watched_files.delay(str(machine.id))
    return [watched_files.as_dict(row) for row in await watched_files.list_files(db, machine.id)]


@router.get(
    "/machines/{machine_id}/watched-files/{file_id}/diff", dependencies=[manage_machines]
)
async def watched_file_diff_api(
    machine_id: uuid.UUID,
    file_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The last change of one watched file as a unified diff. File
    content, hence the manage permission."""
    machine = await get_machine_or_404(machine_id, db, user)
    rows = await watched_files.list_files(db, machine.id)
    row = next((r for r in rows if r.id == file_id), None)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    return {**watched_files.as_dict(row), "diff": "\n".join(watched_files.diff_of(row))}
