"""REST API for machines themselves: list, detail, create, edit, delete, compare,
export/import and the queue of pending machines.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.security import encrypt_secret
from app.db.machine_columns import without_details
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_package import MachinePackage
from app.db.models.pending_machine import PendingMachine
from app.db.models.user import User
from app.db.session import get_db
from app.schemas.acknowledgement import AcknowledgeRequest
from app.schemas.machine import MachineCreate, MachineUpdate
from app.schemas.machine_config import MachineConfigExport
from app.services import (
    acknowledgements,
    docker_sbom,
    hardware_inventory,
    machine_compare,
    machine_health,
    proxmox_guest_links,
    self_host,
)
from app.services.access_scope import machines_visible_to, visible_machines_by_ids
from app.services.fleet_overview import FLEET_COLUMNS, build_fleet_overview
from app.services.machine_config import export_machine_config, import_machine_config
from app.services.machine_tags import set_machine_tags
from app.ssh.packages import PackageSource
from app.web.machine_search import apply_group_filter, apply_status_filter, apply_tag_filter
from app.web.routes.api_v1_common import (
    get_machine_or_404,
    isoformat,
    machine_to_dict,
    manage_machines,
    package_to_dict,
    require_group_in_scope,
    view_machines,
)

router = APIRouter(prefix="/api/v1")
_PACKAGE_SEARCH_LIMIT = 500


@router.get("/machines", dependencies=[view_machines])
async def list_machines_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
    tag: list[str] = Query(default=[]),
    tag_mode: str = "or",
    status_filter: str = Query("", alias="status"),
    group: str = "",
    limit: int | None = Query(None, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[dict[str, object]]:
    """Same filters as the Machines page: `tag` (repeatable, `tag_mode=and`
    to require all), `status` (online / offline / updates / security / reboot /
    changed / unconfirmed) and `group` (a group id, or `none`). Ordered by
    name; `limit` (max 1000) + `offset` page through a large fleet — without
    `limit`, every matching machine comes back at once, as before."""
    query = (await machines_visible_to(db, user)).options(selectinload(Machine.group))
    query = apply_tag_filter(query, tag, tag_mode if tag_mode == "and" else "or")
    query = apply_group_filter(apply_status_filter(query, status_filter), group)
    query = query.order_by(Machine.name, Machine.id).offset(offset)
    if limit is not None:
        query = query.limit(limit)
    result = await db.execute(query)
    return [machine_to_dict(m) for m in result.scalars().all()]


@router.get("/fleet", dependencies=[view_machines])
async def fleet_overview_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, object]]:
    """The Fleet page's cards as data — every visible, active machine with
    its latest CPU/RAM/disk/temperature/load/containers readings."""
    query = (
        (await machines_visible_to(db, user))
        .options(*without_details(*FLEET_COLUMNS))
        .where(Machine.is_active)
    )
    result = await db.execute(query.order_by(Machine.name))
    rows = await build_fleet_overview(db, list(result.scalars().all()))
    return [row.as_dict() for row in rows]


@router.get("/machines/compare", dependencies=[view_machines])
async def compare_machines_api(
    a: uuid.UUID,
    b: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """What differs between machines `a` and `b`: tracked facts, installed
    packages and systemd services, from what is already stored — the API
    equivalent of the "Compare" page. Package and service lists are not
    capped here. See `app.services.machine_compare`."""
    machines = {m.id: m for m in await visible_machines_by_ids(db, user, [a, b])}
    if a == b or a not in machines or b not in machines:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Machine not found.")
    return machine_compare.as_dict(await machine_compare.compare(db, machines[a], machines[b]))


@router.get("/machines/package-search", dependencies=[view_machines])
async def package_search_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
    q: str = "",
    pkg_source: str = "",
) -> dict[str, object]:
    """Fleet-wide package search — the API equivalent of `GET
    /security/packages`. See that route for the reasoning behind the
    500-row cap. `images` lists the packages inside scanned Docker images
    (name prefix, at least 2 characters); `pkg_source=docker` returns
    only those."""
    if not q.strip():
        return {"results": [], "truncated": False, "images": [], "images_truncated": False}
    visible_ids = (await machines_visible_to(db, user)).with_only_columns(Machine.id)
    hits: list[docker_sbom.Hit] = []
    images_truncated = False
    if pkg_source in ("", "docker"):
        hits, images_truncated = await docker_sbom.search(db, visible_ids, q)
    images = [docker_sbom.hit_as_dict(hit) for hit in hits]
    if pkg_source == "docker":
        return {
            "results": [],
            "truncated": False,
            "images": images,
            "images_truncated": images_truncated,
        }
    query = (
        select(MachinePackage)
        .options(selectinload(MachinePackage.machine))
        .where(
            MachinePackage.name.ilike(f"%{q.strip()}%"),
            MachinePackage.machine_id.in_(visible_ids),
        )
    )
    if pkg_source in {source.value for source in PackageSource}:
        query = query.where(MachinePackage.source == PackageSource(pkg_source))
    query = query.order_by(MachinePackage.name).limit(_PACKAGE_SEARCH_LIMIT + 1)
    result = await db.execute(query)
    results = list(result.scalars().all())
    truncated = len(results) > _PACKAGE_SEARCH_LIMIT
    results = results[:_PACKAGE_SEARCH_LIMIT]
    return {
        "results": [package_to_dict(p, include_machine=True) for p in results],
        "truncated": truncated,
        "images": images,
        "images_truncated": images_truncated,
    }


@router.get("/machines/config/export", dependencies=[view_machines])
async def export_machine_config_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> MachineConfigExport:
    """The API equivalent of `GET /machines/config/export?format=json` — see
    `app.services.machine_config`'s module docstring for exactly what's
    included/excluded and why. No CSV variant here (the web UI's is a plain
    download link for a browser; a script consuming this API wants JSON)."""
    return await export_machine_config(db, user)


@router.post("/machines/config/import", dependencies=[manage_machines])
async def import_machine_config_api(
    request: Request, payload: MachineConfigExport, db: AsyncSession = Depends(get_db)
) -> dict[str, object]:
    """The API equivalent of `POST /machines/config/import` — same
    conflict-handling/security policy, see `app.services.machine_config`."""
    result = await import_machine_config(db, payload)
    await log_event(
        db,
        request=request,
        action="machine.config_import",
        summary=result.summary(),
        details=result.to_dict(),
    )
    return result.to_dict()


# The queue of machines that registered themselves. Its routes come before
# `/machines/{machine_id}`, so "pending" is never read as a machine id: the
# first route whose shape fits is taken, the same as for
# `/machines/package-search` and `/machines/config/export` above.


def _pending_machine_to_dict(pending: PendingMachine) -> dict[str, object]:
    return {
        "id": str(pending.id),
        "ip_address": pending.ip_address,
        "reported_hostname": pending.reported_hostname,
        "os_version": pending.os_version,
        "kernel_version": pending.kernel_version,
        "cpu_cores": pending.cpu_cores,
        "ram_bytes": pending.ram_bytes,
        "disks": pending.disks,
        "source_ip": pending.source_ip,
        "created_at": isoformat(pending.created_at),
    }


@router.get("/machines/pending", dependencies=[view_machines])
async def list_pending_machines_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """Machines that announced themselves via `POST /api/inform` and are
    awaiting review — see `app.db.models.pending_machine`'s module
    docstring. Not scoped by machine group: a pending entry isn't a real
    `Machine` yet, so there's nothing to scope against."""
    result = await db.execute(select(PendingMachine).order_by(PendingMachine.created_at.desc()))
    return [_pending_machine_to_dict(p) for p in result.scalars().all()]


@router.post("/machines/pending/{pending_id}/dismiss", dependencies=[manage_machines])
async def dismiss_pending_machine_api(
    request: Request,
    pending_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    pending = await db.get(PendingMachine, pending_id)
    if pending is not None:
        await db.delete(pending)
        await db.commit()
        await log_event(
            db,
            request=request,
            action="machine.pending.dismiss",
            summary=f'Dismissed pending machine "{pending.ip_address}"',
            target_type="pending_machine",
            target_id=pending_id,
            target_label=pending.ip_address,
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/machines/{machine_id}", dependencies=[view_machines])
async def get_machine_api(
    machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """One machine. On top of the list's fields: `runs_on` — the managed
    Proxmox host it is a guest of (`machine_id`, `machine_name`, `vmid`,
    `type`, `status`), null when debcontrol cannot tell — and
    `debcontrol_role`: "host" for the machine debcontrol itself runs on,
    "hypervisor" for the Proxmox host under that one, otherwise null. A
    batch update runs those two last."""
    machine = await get_machine_or_404(machine_id, db, user)
    runs_on = await proxmox_guest_links.visible_host_of(db, user, machine)
    return {
        **machine_to_dict(machine),
        "runs_on": runs_on.as_dict() if runs_on is not None else None,
        # Vendor, model, serial, purchase and warranty; null for a machine
        # known to be virtual.
        "hardware": hardware_inventory.as_dict(machine),
        "debcontrol_role": await self_host.role_of(db, machine),
    }


@router.post("/machines", dependencies=[manage_machines], status_code=status.HTTP_201_CREATED)
async def create_machine_api(
    request: Request, payload: MachineCreate, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    await require_group_in_scope(db, user, payload.group_id)
    machine = Machine(
        name=payload.name,
        ip_address=payload.ip_address,
        port=payload.port,
        username=payload.username,
        auth_method=payload.auth_method,
        secret_encrypted=encrypt_secret(payload.secret) if payload.secret else None,
        group_id=payload.group_id,
        description=payload.description,
        runbook=payload.runbook,
    )
    db.add(machine)
    await db.commit()
    await db.refresh(machine)
    machine = await get_machine_or_404(machine.id, db, user)
    await set_machine_tags(db, machine, payload.tags)
    await db.commit()
    machine = await get_machine_or_404(machine.id, db, user)

    await log_event(
        db,
        request=request,
        action="machine.create",
        summary=f'Created machine "{machine.name}" ({machine.ip_address})',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    return machine_to_dict(machine)


@router.put("/machines/{machine_id}", dependencies=[manage_machines])
async def update_machine_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: MachineUpdate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    await require_group_in_scope(db, user, payload.group_id)

    connection_target_changed = (
        payload.ip_address != machine.ip_address or payload.port != machine.port
    )

    machine.name = payload.name
    machine.ip_address = payload.ip_address
    machine.port = payload.port
    machine.username = payload.username
    machine.auth_method = payload.auth_method
    machine.group_id = payload.group_id
    machine.description = payload.description
    machine.runbook = payload.runbook
    machine.is_active = payload.is_active
    await set_machine_tags(db, machine, payload.tags)

    if payload.auth_method == AuthMethod.PASSWORD:
        if payload.secret:
            machine.secret_encrypted = encrypt_secret(payload.secret)
    else:
        machine.secret_encrypted = None

    if connection_target_changed:
        machine.host_key_fingerprint = None
        machine.host_key_changed_fingerprint = None
        machine.host_key_changed_at = None
        machine.discovered_hostname = None
        machine.os_version = None
        machine.os_id = None
        machine.kernel_version = None
        machine.cpu_cores = None
        machine.cpu_model = None
        machine.ram_bytes = None
        machine.ram_speed_mhz = None
        machine.disks = None
        machine.facts_updated_at = None

    await db.commit()
    machine = await get_machine_or_404(machine.id, db, user)

    await log_event(
        db,
        request=request,
        action="machine.update",
        summary=f'Updated machine "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"connection_target_changed": connection_target_changed},
    )
    return machine_to_dict(machine)


class _ConfirmDelete(BaseModel):
    """Echoing the target's own name back is the API equivalent of the web
    UI's typed-confirmation page for an irreversible action."""

    confirm_name: str = Field(min_length=1)


@router.delete("/machines/{machine_id}", dependencies=[manage_machines])
async def delete_machine_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _ConfirmDelete,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    machine = await get_machine_or_404(machine_id, db, user)
    if payload.confirm_name.strip() != machine.name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f'"confirm_name" must exactly match the machine\'s name ("{machine.name}").',
        )
    machine_name = machine.name
    await db.delete(machine)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.delete",
        summary=f'Deleted machine "{machine_name}"',
        target_type="machine",
        target_id=machine_id,
        target_label=machine_name,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/machines/{machine_id}/acknowledge", dependencies=[manage_machines])
async def acknowledge_machine_api(
    payload: AcknowledgeRequest,
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Acknowledge a problem on a machine: its notifications are withheld
    until it is reachable again, `hours` pass or the acknowledgement is
    deleted — see `app.services.acknowledgements`."""
    machine = await get_machine_or_404(machine_id, db, user)
    await machine_health.acknowledge(
        db, machine, by=user.username, note=payload.note, hours=payload.hours
    )
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.acknowledge",
        summary=f'Snoozed the problem of "{machine.name}" (REST API)',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"hours": payload.hours, "note": machine.acknowledged_note},
    )
    return {"acknowledgement": acknowledgements.as_dict(machine)}


@router.delete(
    "/machines/{machine_id}/acknowledge",
    dependencies=[manage_machines],
    status_code=status.HTTP_204_NO_CONTENT,
)
async def clear_machine_acknowledgement_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    machine = await get_machine_or_404(machine_id, db, user)
    await machine_health.clear_acknowledgement(db, machine)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.acknowledge.clear",
        summary=f'Ended the snooze of "{machine.name}" (REST API)',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
