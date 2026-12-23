"""REST API for system updates: what is available, preview, start, history, roll back,
held packages and changelogs.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

# NOT the builtin `TimeoutError` — `celery.exceptions.TimeoutError` does not
# subclass it, so catching the builtin around `AsyncResult.get(timeout=...)`
# would silently never match.
from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.db.models.user import User
from app.db.session import get_db
from app.services.access_scope import machines_visible_to
from app.services.machine_actions import trigger_check_updates
from app.services.security_updates import load_security_overview
from app.ssh import proxmox_snapshots
from app.ssh.security_advisories import is_safe_package_name
from app.tasks import update_check_jobs
from app.tasks.update_check_jobs import preview_machine_update
from app.tasks.update_run_jobs import (
    rollback_machine_update,
    rollback_to_snapshot,
    run_machine_update,
)
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import (
    _UpdatesTrigger,
    action_power,
    action_updates,
    get_machine_or_404,
    update_run_to_dict,
    view_machines,
)

router = APIRouter(prefix="/api/v1")
_UPDATE_RUNS_PAGE_SIZE = 50


@router.get("/machines/security-updates", dependencies=[view_machines])
async def security_updates_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, object]]:
    """Machines → Security updates as data: every pending apt security
    update across the visible fleet, grouped by (package, new version),
    with `cves` (None = not looked up yet), `urgency` and the machines it's
    pending on — see `app.services.security_updates`."""
    rows = await load_security_overview(db, await machines_visible_to(db, user))
    return [row.as_dict() for row in rows]


@router.get("/machines/{machine_id}/update-runs", dependencies=[view_machines])
async def list_machine_update_runs_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    status_filter: str = "",
    page: int = 1,
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The API equivalent of `GET /machines/{id}/updates` — every update run
    for this machine, newest first, paginated/filterable the same way."""
    await get_machine_or_404(machine_id, db, user)
    page = max(page, 1)

    query = select(MachineUpdateRun).where(MachineUpdateRun.machine_id == machine_id)
    if status_filter in {s.value for s in UpdateRunStatus}:
        query = query.where(MachineUpdateRun.status == UpdateRunStatus(status_filter))

    offset = (page - 1) * _UPDATE_RUNS_PAGE_SIZE
    result = await db.execute(
        query.order_by(MachineUpdateRun.created_at.desc())
        .offset(offset)
        .limit(_UPDATE_RUNS_PAGE_SIZE + 1)
    )
    runs = list(result.scalars().all())
    has_older = len(runs) > _UPDATE_RUNS_PAGE_SIZE
    runs = runs[:_UPDATE_RUNS_PAGE_SIZE]
    return {
        "runs": [update_run_to_dict(r) for r in runs],
        "page": page,
        "has_older": has_older,
    }


@router.get("/machines/{machine_id}/update-runs/{run_id}", dependencies=[view_machines])
async def get_machine_update_run_api(
    machine_id: uuid.UUID,
    run_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """One update run — what a script polls after `POST .../updates` until
    `status` is no longer `pending`/`running`."""
    await get_machine_or_404(machine_id, db, user)
    run = await db.get(MachineUpdateRun, run_id)
    if run is None or run.machine_id != machine_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return update_run_to_dict(run)


@router.get("/machines/{machine_id}/updates/preview", dependencies=[action_updates])
async def preview_machine_update_api(
    request: Request,
    machine_id: uuid.UUID,
    strategy: UpgradeStrategy = UpgradeStrategy.DIST_UPGRADE,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The API equivalent of the web UI's `GET /machines/{id}/updates/preview`
    — a dry-run simulation (apt's `-s` flag; nothing on the machine changes)
    of what `POST /machines/{id}/updates` would do, most importantly what
    `autoremove` would remove.

    Unlike the web UI, `POST /machines/{id}/updates` below is **not** forced
    through this preview first — a scripted/API caller presumably already
    knows what it's asking for (that's the whole point of automating it),
    the same reasoning that already applies to every other unconfirmed
    single-machine trigger in this API. This preview is offered as an
    optional tool for a caller that *wants* to check before triggering (or
    wants to render its own preview UI), not a mandatory gate — see
    `api_v1.py`'s docstring for how that compares to the destructive actions
    here that *do* require an explicit `confirm`/`confirm_name` field."""
    machine = await get_machine_or_404(machine_id, db, user)
    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before previewing updates.",
        )

    async_result = preview_machine_update.delay(str(machine.id), strategy.value)
    app_settings = await get_or_create_app_settings(db)
    try:
        # `AsyncResult.get()` is a blocking, synchronous call — off the event
        # loop it goes, or it would stall every other in-flight request for
        # as long as this preview takes.
        result = await task_answer(async_result, timeout=app_settings.update_timeout_seconds + 5)
    except CeleryTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="The background job did not respond in time.",
        ) from exc
    if not isinstance(result, dict) or not result.get("ok"):
        error = str(result.get("error")) if isinstance(result, dict) else "Unknown error."
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {
        "to_install_or_upgrade": result.get("to_install_or_upgrade") or [],
        "to_remove": result.get("to_remove") or [],
    }


@router.post("/machines/{machine_id}/updates", dependencies=[action_updates])
async def trigger_machine_update_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _UpdatesTrigger,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before running updates.",
        )
    run = MachineUpdateRun(
        machine_id=machine.id,
        strategy=payload.strategy,
        snapshot_before=payload.snapshot_before,
        health_gate=payload.health_gate,
    )
    db.add(run)
    await db.commit()
    await db.refresh(run)
    run_machine_update.delay(str(run.id))

    await log_event(
        db,
        request=request,
        action="machine.updates.run",
        summary=f'Triggered {payload.strategy.value.replace("_", "-")} on "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"strategy": payload.strategy.value, "run_id": str(run.id)},
    )
    return update_run_to_dict(run)


class _SnapshotRollback(BaseModel):
    # The machine's name, typed out: the same safeguard as in the web UI.
    confirm_name: str


@router.post(
    "/machines/{machine_id}/updates/{run_id}/snapshot-rollback",
    dependencies=[action_updates, action_power],
)
async def rollback_to_snapshot_api(
    request: Request,
    machine_id: uuid.UUID,
    run_id: uuid.UUID,
    payload: _SnapshotRollback,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Roll the guest back to the Proxmox snapshot taken before this update
    run. Everything written on the machine since is lost and the guest is
    restarted; the snapshot stays. Waits for Proxmox to finish. Needs both
    the update and the power permission, and `confirm_name` equal to the
    machine's name."""
    machine = await get_machine_or_404(machine_id, db, user)
    run = await db.get(MachineUpdateRun, run_id)
    if run is None or run.machine_id != machine.id or not run.snapshot_name:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Snapshot not found.")
    details: dict[str, object] = {
        "run_id": str(run.id),
        "snapshot": run.snapshot_name,
        "vmid": run.snapshot_vmid,
    }
    if payload.confirm_name.strip() != machine.name:
        await log_event(
            db,
            request=request,
            action="machine.update.snapshot_rollback",
            summary=f'Blocked rollback of "{machine.name}" to a snapshot: wrong confirmation',
            outcome=AuditOutcome.DENIED,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details=details,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="confirm_name must be the machine's name.",
        )
    error: str | None = None
    try:
        result = await task_answer(
            rollback_to_snapshot.delay(str(run.id)),
            timeout=proxmox_snapshots.TASK_WAIT_SECONDS + 120,
        )
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "Timed out waiting for Proxmox."
    await log_event(
        db,
        request=request,
        action="machine.update.snapshot_rollback",
        summary=(
            f'Rolled "{machine.name}" back to snapshot {run.snapshot_name}'
            if error is None
            else f'Rollback of "{machine.name}" to snapshot {run.snapshot_name} failed'
        ),
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={**details, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    await db.refresh(run)
    return update_run_to_dict(run)


@router.post("/machines/{machine_id}/updates/{run_id}/rollback", dependencies=[action_updates])
async def rollback_machine_update_api(
    request: Request,
    machine_id: uuid.UUID,
    run_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The API equivalent of `POST /machines/{id}/updates/{run_id}/rollback`
    — see `app/web/routes/machines.py`'s `rollback_machine_update_endpoint`
    and `app.tasks.update_run_jobs._rollback_machine_update`."""
    machine = await get_machine_or_404(machine_id, db, user)
    source_run = await db.get(MachineUpdateRun, run_id)
    if source_run is None or source_run.machine_id != machine.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Update run not found.")
    if source_run.status != UpdateRunStatus.SUCCEEDED or not source_run.package_snapshot:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This update run has no captured package snapshot to roll back to.",
        )
    if source_run.rollback_of_run_id is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Can't roll back a rollback."
        )

    rollback_run = MachineUpdateRun(
        machine_id=machine.id, strategy=source_run.strategy, rollback_of_run_id=source_run.id
    )
    db.add(rollback_run)
    await db.commit()
    await db.refresh(rollback_run)
    rollback_machine_update.delay(str(rollback_run.id))

    await log_event(
        db,
        request=request,
        action="machine.updates.rollback",
        summary=f'Triggered rollback of update run {source_run.id} on "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"source_run_id": str(source_run.id), "rollback_run_id": str(rollback_run.id)},
    )
    return update_run_to_dict(rollback_run)


@router.post("/machines/{machine_id}/check-updates", dependencies=[action_updates])
async def check_machine_updates_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    skipped = await trigger_check_updates([machine])
    await log_event(
        db,
        request=request,
        action="machine.updates.check",
        summary=f'Checked for updates on "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"skipped": skipped},
    )
    return {"skipped": skipped}


async def _set_hold_api(
    request: Request, machine: Machine, package: str, *, hold: bool, db: AsyncSession
) -> dict[str, object]:
    if not is_safe_package_name(package):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid package name.")
    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint first.",
        )
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    try:
        result = await task_answer(
            update_check_jobs.set_machine_package_hold.delay(str(machine.id), package, hold),
            timeout=app_settings.ssh_connect_timeout + 90,
        )
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The command did not finish in time."
    except Exception as exc:
        error = str(exc)
    await log_event(
        db,
        request=request,
        action="machine.package.hold" if hold else "machine.package.unhold",
        summary=f'{"Held" if hold else "Released"} package "{package}" on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"package": package, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    await db.refresh(machine)
    return {"package": package, "held": hold, "apt_held_packages": machine.apt_held_packages}


@router.post("/machines/{machine_id}/packages/{package}/hold", dependencies=[action_updates])
async def hold_package_api(
    request: Request,
    machine_id: uuid.UUID,
    package: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """`apt-mark hold` one package — no update run upgrades it until it is
    released (`DELETE` on the same path). Same permission as running
    updates; needs root or a sudoers grant for `apt-mark`."""
    machine = await get_machine_or_404(machine_id, db, user)
    return await _set_hold_api(request, machine, package, hold=True, db=db)


@router.delete("/machines/{machine_id}/packages/{package}/hold", dependencies=[action_updates])
async def release_package_api(
    request: Request,
    machine_id: uuid.UUID,
    package: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """`apt-mark unhold` — the reverse of `POST .../hold`."""
    machine = await get_machine_or_404(machine_id, db, user)
    return await _set_hold_api(request, machine, package, hold=False, db=db)


@router.get("/machines/{machine_id}/packages/{package}/changelog", dependencies=[view_machines])
async def package_changelog_api(
    machine_id: uuid.UUID,
    package: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """What changed in a pending apt update since the installed version
    (`apt-get changelog`, fetched live, trimmed to the new entries)."""
    machine = await get_machine_or_404(machine_id, db, user)
    if not is_safe_package_name(package):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid package name.")
    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint first.",
        )
    app_settings = await get_or_create_app_settings(db)
    try:
        result = await task_answer(
            update_check_jobs.view_package_changelog.delay(str(machine.id), package),
            timeout=app_settings.ssh_connect_timeout + 60,
        )
    except CeleryTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="The command did not finish in time."
        ) from exc
    if not isinstance(result, dict) or not result.get("ok"):
        detail = str((result or {}).get("error") or "Unknown error.")
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=detail)
    return {
        "package": package,
        "installed_version": result.get("installed_version"),
        "changelog": result.get("changelog") or "",
    }
