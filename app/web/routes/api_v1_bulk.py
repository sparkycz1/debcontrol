"""REST API for bulk actions on a selection of machines (the machine list's check boxes).

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_update_run import UpgradeStrategy
from app.db.models.user import User
from app.db.session import get_db
from app.services.access_scope import visible_machines_by_ids
from app.services.machine_actions import (
    send_power_to_machines,
    trigger_check_updates,
    trigger_updates,
)
from app.services.machine_grouping import assign_machines_to_group
from app.services.machine_tags import (
    add_tags_to_machines,
    normalize_tag_names,
    remove_tags_from_machines,
)
from app.ssh.power import PowerAction
from app.web.routes.api_v1_common import (
    BULK_POWER_CONFIRM_PHRASE,
    action_power,
    action_updates,
    manage_machines,
    require_group_in_scope,
)

router = APIRouter(prefix="/api/v1")


class _BulkMachineIds(BaseModel):
    machine_ids: list[uuid.UUID] = Field(min_length=1)


class _BulkUpdatesTrigger(_BulkMachineIds):
    strategy: UpgradeStrategy
    snapshot_before: bool = False
    # Compare failed units / running containers / endpoint checks before and
    # after (app.services.update_health_gate); worse stops the rollout.
    health_gate: bool = False
    # all_at_once / canary (one machine first, then the rest) / one_by_one.
    rollout: Literal["all_at_once", "canary", "one_by_one"] = "all_at_once"


class _BulkPowerAction(_BulkMachineIds):
    action: PowerAction
    confirm: str = Field(
        min_length=1,
        description=f'Must be exactly "{BULK_POWER_CONFIRM_PHRASE}" to confirm.',
    )


class _BulkTags(_BulkMachineIds):
    tags: list[str] = Field(min_length=1)

    @field_validator("tags")
    @classmethod
    def _normalize_tags(cls, value: list[str]) -> list[str]:
        return normalize_tag_names(value)


async def _get_machines_by_ids(
    machine_ids: list[uuid.UUID], db: AsyncSession, user: User
) -> list[Machine]:
    """Submitted ids, minus anything outside this account's scope — dropped
    silently, same as the web UI's bulk endpoints."""
    return await visible_machines_by_ids(db, user, machine_ids)


@router.post("/machines/bulk/check-updates", dependencies=[action_updates])
async def bulk_check_updates_api(
    request: Request, payload: _BulkMachineIds, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    skipped = await trigger_check_updates(machines)
    await log_event(
        db,
        request=request,
        action="machines.bulk.updates.check",
        summary=f"Checked for updates on {len(machines)} selected machine(s)",
        details={"machine_count": len(machines), "skipped": skipped},
    )
    return {"machine_count": len(machines), "skipped": skipped}


@router.post("/machines/bulk/updates", dependencies=[action_updates])
async def bulk_trigger_updates_api(
    request: Request, payload: _BulkUpdatesTrigger, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    batch_id, skipped = await trigger_updates(
        db,
        machines,
        payload.strategy,
        snapshot_before=payload.snapshot_before,
        health_gate=payload.health_gate,
        rolling=payload.rollout == "one_by_one",
        canary=payload.rollout == "canary",
    )
    await log_event(
        db,
        request=request,
        action="machines.bulk.updates.run",
        summary=(
            f'Triggered {payload.strategy.value.replace("_", "-")} on '
            f"{len(machines)} selected machine(s)"
        ),
        details={"strategy": payload.strategy.value, "batch_id": str(batch_id), "skipped": skipped},
    )
    return {"batch_id": str(batch_id), "skipped": skipped}


@router.post("/machines/bulk/power", dependencies=[action_power])
async def bulk_power_action_api(
    request: Request, payload: _BulkPowerAction, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    if payload.confirm.strip() != BULK_POWER_CONFIRM_PHRASE:
        await log_event(
            db,
            request=request,
            action=f"machines.bulk.power.{payload.action.value}",
            summary=(
                f"Blocked {payload.action.value} on {len(payload.machine_ids)} selected "
                "machine(s): confirmation mismatch"
            ),
            outcome=AuditOutcome.DENIED,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f'"confirm" must be exactly "{BULK_POWER_CONFIRM_PHRASE}".',
        )
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    skipped = await send_power_to_machines(machines, payload.action)
    await log_event(
        db,
        request=request,
        action=f"machines.bulk.power.{payload.action.value}",
        summary=f"Sent {payload.action.value} to {len(machines)} selected machine(s)",
        details={"skipped": skipped},
    )
    return {"machine_count": len(machines), "skipped": skipped}


class _BulkGroup(_BulkMachineIds):
    # `null` = take the machines out of any group.
    group_id: uuid.UUID | None = None


@router.post("/machines/bulk/group", dependencies=[manage_machines])
async def bulk_assign_group_api(
    request: Request, payload: _BulkGroup, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Move every machine in `payload.machine_ids` into `payload.group_id`
    (or out of any group with `null`) — the machine list's bulk "Move to
    group". Same scope rule as a single machine's group: a restricted
    account gets a 403 for a group it can't see, or for `null`."""
    await require_group_in_scope(db, user, payload.group_id)
    group = await db.get(MachineGroup, payload.group_id) if payload.group_id else None
    if payload.group_id and group is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Group not found.")
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    moved = assign_machines_to_group(machines, group)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machines.bulk.group.assign",
        summary=(
            f'Moved {len(moved)} selected machine(s) to group "{group.name}"'
            if group
            else f"Removed {len(moved)} selected machine(s) from their group"
        ),
        target_type="machine_group" if group else None,
        target_id=group.id if group else None,
        target_label=group.name if group else None,
        details={
            "group": group.name if group else None,
            "machines": [m.name for m in moved],
            "unchanged_count": len(machines) - len(moved),
        },
    )
    return {
        "group_id": str(group.id) if group else None,
        "moved": [str(m.id) for m in moved],
        "unchanged_count": len(machines) - len(moved),
    }


@router.post("/machines/bulk/tags/add", dependencies=[manage_machines])
async def bulk_add_tags_api(
    request: Request, payload: _BulkTags, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Add `payload.tags` to every machine in `payload.machine_ids`, leaving
    each machine's other tags untouched — the API equivalent of the machine
    list's bulk "Add tags" button."""
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    await add_tags_to_machines(db, [m.id for m in machines], payload.tags)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machines.bulk.tags.add",
        summary=(
            f'Added tag(s) {", ".join(payload.tags)} to {len(machines)} selected machine(s)'
        ),
        details={"tags": payload.tags, "machine_count": len(machines)},
    )
    return {"machine_count": len(machines), "tags": payload.tags}


@router.post("/machines/bulk/tags/remove", dependencies=[manage_machines])
async def bulk_remove_tags_api(
    request: Request, payload: _BulkTags, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Remove `payload.tags` from every machine in `payload.machine_ids` —
    a no-op for any machine that didn't have a given tag, never an error."""
    machines = await _get_machines_by_ids(payload.machine_ids, db, user)
    await remove_tags_from_machines(db, [m.id for m in machines], payload.tags)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machines.bulk.tags.remove",
        summary=(
            f'Removed tag(s) {", ".join(payload.tags)} from {len(machines)} selected machine(s)'
        ),
        details={"tags": payload.tags, "machine_count": len(machines)},
    )
    return {"machine_count": len(machines), "tags": payload.tags}
