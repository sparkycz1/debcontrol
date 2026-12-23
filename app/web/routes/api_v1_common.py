"""What the `api_v1_*.py` routers share: loading a machine or group the
token's account may see, the permissions a route asks for, the JSON shapes
and the confirmation phrases. What the API deliberately leaves out, and why:
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.dependencies import require_api_permission
from app.db.models.machine import Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_package import MachinePackage
from app.db.models.machine_update_run import MachineUpdateRun, UpgradeStrategy
from app.db.models.role import Permission
from app.db.models.user import User
from app.services import acknowledgements
from app.services.access_scope import can_see_group_id, groups_visible_to, machines_visible_to

view_machines = Depends(require_api_permission(Permission.MACHINE_VIEW))
manage_machines = Depends(require_api_permission(Permission.MACHINE_MANAGE))
action_terminal = Depends(require_api_permission(Permission.ACTION_TERMINAL))
view_groups = Depends(require_api_permission(Permission.GROUP_VIEW))
manage_groups = Depends(require_api_permission(Permission.GROUP_MANAGE))
action_updates = Depends(require_api_permission(Permission.ACTION_UPDATES))
action_power = Depends(require_api_permission(Permission.ACTION_POWER))

# Fixed confirmation values an API client must echo back for a destructive
# action — the API equivalent of the web UI's typed-name confirmation page.
# "SELECTED MACHINES"/"ALL MACHINES" mirror the phrases the web UI itself
# uses for the same ad-hoc-selection / "All machines" cases.
BULK_POWER_CONFIRM_PHRASE = "SELECTED MACHINES"
ALL_MACHINES_CONFIRM_PHRASE = "ALL MACHINES"


def as_utc(value: datetime | None) -> datetime | None:
    """A query-string timestamp without an offset is read as UTC."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def isoformat(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def machine_to_dict(machine: Machine) -> dict[str, object]:
    return {
        "id": str(machine.id),
        "name": machine.name,
        "ip_address": machine.ip_address,
        "port": machine.port,
        "username": machine.username,
        "auth_method": machine.auth_method.value,
        "group": machine.group.name if machine.group else None,
        "group_id": str(machine.group_id) if machine.group_id else None,
        "description": machine.description,
        "runbook": machine.runbook,
        "tags": [tag.name for tag in machine.tags],
        "is_active": machine.is_active,
        "is_reachable": machine.is_reachable,
        "last_ping_at": isoformat(machine.last_ping_at),
        "acknowledgement": acknowledgements.as_dict(machine),
        # The overall health after snoozes and reachability (ok / info /
        # warning / critical, null = not evaluated yet); the problems
        # themselves: GET /api/v1/machines/{id}/health.
        "health_status": machine.health_status,
        "host_key_fingerprint": machine.host_key_fingerprint,
        "ssh_certificate": machine.ssh_certificate,
        # A host certificate from debcontrol's CA installed on the machine
        # (null = none); renewed automatically before it runs out.
        "host_certificate_path": machine.host_certificate_path,
        "host_certificate_expires_at": isoformat(machine.host_certificate_expires_at),
        "os_version": machine.os_version,
        "pve_version": machine.pve_version,
        "kernel_version": machine.kernel_version,
        "cpu_architecture": machine.cpu_architecture,
        "cpu_model": machine.cpu_model,
        "cpu_cores": machine.cpu_cores,
        "ram_bytes": machine.ram_bytes,
        "ram_speed_mhz": machine.ram_speed_mhz,
        "uptime_seconds": machine.uptime_seconds,
        "process_count": machine.process_count,
        "reboot_required": machine.reboot_required,
        "upgradable_count": machine.upgradable_count,
        "security_upgradable_count": machine.security_upgradable_count,
        "flatpak_upgradable_count": machine.flatpak_upgradable_count,
        "snap_upgradable_count": machine.snap_upgradable_count,
        "apt_upgradable_packages": machine.apt_upgradable_packages,
        "apt_held_packages": machine.apt_held_packages,
        "updates_check_error": machine.updates_check_error,
        "host_key_changed_fingerprint": machine.host_key_changed_fingerprint,
        "host_key_changed_at": isoformat(machine.host_key_changed_at),
        "flatpak_upgradable_packages": machine.flatpak_upgradable_packages,
        "snap_upgradable_packages": machine.snap_upgradable_packages,
        "updates_checked_at": isoformat(machine.updates_checked_at),
        "packages_updated_at": isoformat(machine.packages_updated_at),
    }


def group_to_dict(group: MachineGroup) -> dict[str, object]:
    return {
        "id": str(group.id),
        "name": group.name,
        "description": group.description,
        "machine_count": len(group.machines),
    }


def package_to_dict(pkg: MachinePackage, *, include_machine: bool = False) -> dict[str, object]:
    data: dict[str, object] = {
        "id": str(pkg.id),
        "machine_id": str(pkg.machine_id),
        "source": pkg.source.value,
        "name": pkg.name,
        "version": pkg.version,
        "held": pkg.held,
    }
    if include_machine:
        data["machine_name"] = pkg.machine.name if pkg.machine else None
    return data


def update_run_to_dict(run: MachineUpdateRun) -> dict[str, object]:
    return {
        "id": str(run.id),
        "machine_id": str(run.machine_id),
        "batch_id": str(run.batch_id) if run.batch_id else None,
        "strategy": run.strategy.value,
        "status": run.status.value,
        "output": run.output,
        "error": run.error,
        # Not the raw snapshot (a full package list per run is a lot to hand
        # back for something most callers only need as a yes/no) — just
        # whether "Roll back this update" is available for this run.
        "has_package_snapshot": run.package_snapshot is not None,
        "rollback_of_run_id": str(run.rollback_of_run_id) if run.rollback_of_run_id else None,
        # The Proxmox snapshot taken before this run, if one was asked for
        # and the machine is a recognised guest (`note` says why not).
        "snapshot": {
            "requested": run.snapshot_before,
            "name": run.snapshot_name,
            "host_machine_id": str(run.snapshot_host_id) if run.snapshot_host_id else None,
            "vmid": run.snapshot_vmid,
            "type": run.snapshot_type,
            "note": run.snapshot_note,
            "rolled_back_at": isoformat(run.snapshot_rolled_back_at),
        },
        # Its wave in a rolling/canary batch (null = all at once).
        "rollout_position": run.rollout_position,
        # The health gate (app.services.update_health_gate): outcome is
        # same / worse / unknown, or null (not asked for, or not over yet);
        # `diff` names what got worse.
        "health_gate": {
            "requested": run.health_gate,
            "outcome": run.health_outcome,
            "diff": (run.health_after or {}).get("diff"),
        },
        "started_at": isoformat(run.started_at),
        "finished_at": isoformat(run.finished_at),
        "created_at": isoformat(run.created_at),
    }


async def get_machine_or_404(machine_id: uuid.UUID, db: AsyncSession, user: User) -> Machine:
    """Scoped exactly like the web UI's equivalent helper — a token whose
    account is restricted to specific machine groups gets a 404, not a 403
    and certainly not the data, for anything outside them. This API is "a
    second door into the same house, not a looser one" (see the module
    docstring), and that applies to visibility scoping too."""
    query = await machines_visible_to(db, user)
    result = await db.execute(
        query.options(selectinload(Machine.group))
        .where(Machine.id == machine_id)
        # A route that waited for a background job reloads the machine to
        # show what the job wrote — without this the session would hand back
        # the object it already holds, with the values from before the job.
        .execution_options(populate_existing=True)
    )
    machine = result.scalar_one_or_none()
    if machine is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Machine not found.")
    return machine


async def get_group_or_404(group_id: uuid.UUID, db: AsyncSession, user: User) -> MachineGroup:
    query = await groups_visible_to(db, user)
    result = await db.execute(
        query.options(selectinload(MachineGroup.machines)).where(MachineGroup.id == group_id)
    )
    group = result.scalar_one_or_none()
    if group is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Group not found.")
    return group


async def require_group_in_scope(
    db: AsyncSession, user: User, group_id: uuid.UUID | None
) -> None:
    """A restricted account may only file a machine into a group it can see
    — ungrouped included, since an ungrouped machine would be invisible to
    its own creator. A 403 rather than a 404: the caller submitted this
    group id itself, so there is nothing left to conceal."""
    if not await can_see_group_id(db, user, group_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail='"group_id" must name a machine group this account has access to.',
        )


async def visible_machines(db: AsyncSession, user: User) -> list[Machine]:
    """Every machine this token's account can see — what "All machines"
    means for it. Same reasoning as the web UI's `_all_visible_machines`."""
    result = await db.execute(await machines_visible_to(db, user))
    return list(result.scalars().all())


# The underscore is part of the published OpenAPI schema name, so it stays.
class _UpdatesTrigger(BaseModel):
    strategy: UpgradeStrategy
    # Have Proxmox snapshot each machine that is a recognised guest of a
    # managed Proxmox host first; a guest whose snapshot fails is not
    # updated. Machines that are not such guests are updated as usual.
    snapshot_before: bool = False
    # Compare failed units / running containers / endpoint checks before and
    # after (app.services.update_health_gate); worse stops the rollout.
    health_gate: bool = False
    # Batches only (a group, all machines; ignored for one machine):
    # all_at_once / canary (one machine first, then the rest) / one_by_one.
    rollout: Literal["all_at_once", "canary", "one_by_one"] = "all_at_once"
