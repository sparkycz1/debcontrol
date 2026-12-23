"""REST API for a Proxmox VE machine: its guests, actions on them and which ones need
no backup.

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
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.user import User
from app.db.session import get_db
from app.services import proxmox_backup_exempt, proxmox_guest_links, update_snapshots
from app.ssh import proxmox
from app.tasks import command_jobs
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import (
    action_power,
    get_machine_or_404,
    isoformat,
    manage_machines,
    view_machines,
)

router = APIRouter(prefix="/api/v1")


@router.get("/machines/{machine_id}/proxmox", dependencies=[view_machines])
async def machine_proxmox_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """A machine's Proxmox tab as data: the Proxmox VE version, VMs and
    containers with their state, ZFS pools, storages and backups (jobs,
    recent vzdump tasks, guests no job covers). Each is null on a machine
    without it — see `app.ssh.proxmox` for every field. Guests and pools
    are as of `monitoring_updated_at`, the rest as of `facts_updated_at`."""
    machine = await get_machine_or_404(machine_id, db, user)
    return {
        "product": machine.proxmox_product,
        "pve_version": machine.pve_version,
        "cluster": machine.pve_cluster,
        "failed_tasks": machine.pve_failed_tasks,
        "pbs_version": machine.pbs_version,
        "backup_server": machine.pbs_data,
        "pmg_version": machine.pmg_version,
        "mail_gateway": machine.pmg_data,
        "guests": machine.pve_guests,
        # The cluster's nodes and storages with their usage (monitoring
        # sample); see GET /api/v1/proxmox/capacity for what is allocated.
        "resources": machine.pve_resources,
        # Each local guest's configuration and IP addresses by VMID (facts
        # refresh): notes, disks, mount points, network cards.
        "guest_details": machine.pve_guest_details,
        "zfs_pools": machine.zfs_pools,
        "storage": machine.pve_storage,
        "backups": machine.pve_backups,
        # Per guest (VMID): when its newest backup on this node's backup
        # storages was made (`last`, epoch seconds) and how many it has.
        # Null until the host's facts were refreshed by 0.105.0 or later.
        "guest_backups": machine.pve_guest_backups,
        # VMIDs marked as deliberately not backed up: still listed in
        # `backups.not_backed_up`, no longer warned about. (Nor is a
        # template, which the web UI leaves out of the warning as well.)
        "backup_exempt": machine.pve_backup_exempt or [],
        # Snapshots debcontrol took before updates and that are still on
        # this host; it never deletes them itself.
        "debcontrol_snapshots": [
            kept.as_dict() for kept in update_snapshots.kept_snapshots(machine)
        ],
        # Guests that are managed machines themselves: VMID -> machine id.
        "guest_machines": {
            str(vmid): str(found.id)
            for vmid, found in (
                await proxmox_guest_links.machines_for_guests(db, user, machine)
            ).items()
        },
        "monitoring_updated_at": isoformat(machine.monitoring_updated_at),
        "facts_updated_at": isoformat(machine.facts_updated_at),
    }


async def _set_backup_exempt_api(
    request: Request, machine: Machine, vmid: int, *, exempt: bool, db: AsyncSession
) -> dict[str, object]:
    try:
        await proxmox_backup_exempt.set_exempt(db, request, machine, [vmid], exempt=exempt)
    except proxmox_backup_exempt.UnknownGuestError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "Not a guest the last refresh reported as not backed up."
                if exempt
                else "That guest is not marked."
            ),
        ) from None
    return {"backup_exempt": machine.pve_backup_exempt or []}


@router.put(
    "/machines/{machine_id}/proxmox/backup-exempt/{vmid}", dependencies=[manage_machines]
)
async def mark_backup_exempt_api(
    request: Request,
    machine_id: uuid.UUID,
    vmid: int,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Mark a guest as deliberately not backed up: it stays in
    `backups.not_backed_up` but is no longer warned about. Only a guest
    the last refresh reported as not backed up can be marked.
    `machine.manage`, audited as `machine.proxmox.backup_exempt.add`."""
    machine = await get_machine_or_404(machine_id, db, user)
    return await _set_backup_exempt_api(request, machine, vmid, exempt=True, db=db)


@router.delete(
    "/machines/{machine_id}/proxmox/backup-exempt/{vmid}", dependencies=[manage_machines]
)
async def unmark_backup_exempt_api(
    request: Request,
    machine_id: uuid.UUID,
    vmid: int,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The reverse of `PUT` on the same path."""
    machine = await get_machine_or_404(machine_id, db, user)
    return await _set_backup_exempt_api(request, machine, vmid, exempt=False, db=db)


@router.post(
    "/machines/{machine_id}/proxmox/guests/{vmid}/{action}", dependencies=[action_power]
)
async def proxmox_guest_action_api(
    request: Request,
    machine_id: uuid.UUID,
    vmid: int,
    action: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Start / shutdown / reboot / stop one Proxmox VE guest (as listed in
    `GET .../proxmox` → `guests`). Same permission as machine power
    actions; audited as `machine.guest.<action>`."""
    machine = await get_machine_or_404(machine_id, db, user)
    guest = proxmox.find_guest(machine.pve_guests, vmid)
    if action not in proxmox.GUEST_ACTIONS or guest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Unknown guest or action."
        )
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    try:
        result = await task_answer(
            command_jobs.run_proxmox_guest_action.delay(str(machine.id), vmid, action),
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
        action=f"machine.guest.{action}",
        summary=f'Guest {vmid} {action} on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"vmid": vmid, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"vmid": vmid, "action": action, "ok": True}
