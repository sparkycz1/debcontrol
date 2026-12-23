"""REST API for machine groups, the actions on a whole group or on all machines, and
update batches.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.user import User
from app.db.session import get_db
from app.schemas.machine_group import MachineGroupCreate
from app.services import update_batches
from app.services.access_scope import can_see_machine, groups_visible_to, is_restricted
from app.services.machine_actions import (
    send_power_to_machines,
    trigger_check_updates,
    trigger_updates,
)
from app.ssh.power import PowerAction
from app.web.routes.api_v1_common import (
    ALL_MACHINES_CONFIRM_PHRASE,
    _UpdatesTrigger,
    action_power,
    action_updates,
    get_group_or_404,
    group_to_dict,
    isoformat,
    machine_to_dict,
    manage_groups,
    update_run_to_dict,
    view_groups,
    view_machines,
    visible_machines,
)

router = APIRouter(prefix="/api/v1")


@router.get("/machine-groups", dependencies=[view_groups])
async def list_machine_groups_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    query = (await groups_visible_to(db, user)).options(selectinload(MachineGroup.machines))
    result = await db.execute(query)
    return [group_to_dict(g) for g in result.scalars().all()]


@router.post(
    "/machine-groups", dependencies=[manage_groups], status_code=status.HTTP_201_CREATED
)
async def create_machine_group_api(
    request: Request, payload: MachineGroupCreate, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    # A restricted account creating a group would create something it can't
    # then see (a new group is in nobody's grant set). Refusing is clearer
    # than silently handing back a group that vanishes on the next request.
    if await is_restricted(db, user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This account is restricted to specific machine groups and can't "
                "create new ones."
            ),
        )
    group = MachineGroup(name=payload.name, description=payload.description)
    db.add(group)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f'A group named "{payload.name}" already exists.',
        ) from None
    group = await get_group_or_404(group.id, db, user)
    await log_event(
        db,
        request=request,
        action="group.create",
        summary=f'Created group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
    )
    return group_to_dict(group)


# Both registered before `/machine-groups/{group_id}`: "batches" would
# otherwise be read as a group id.
@router.get("/machine-groups/batches", dependencies=[view_machines])
async def update_batch_list_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The newest update batches of more than one machine, newest first,
    with the number of runs in each state — the API equivalent of the
    "Update batches" page. Only the runs on machines this account can see
    are counted."""
    batches = await update_batches.recent_batches(db, user)
    return {
        "batches": [
            {
                "batch_id": str(batch.batch_id),
                "started_at": isoformat(batch.started_at),
                "strategy": batch.strategy.value,
                **batch.counts.as_dict(),
            }
            for batch in batches
        ]
    }


@router.get("/machine-groups/batches/{batch_id}", dependencies=[view_machines])
async def update_batch_detail_api(
    batch_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    # Restricted to this account's own machines, so a batch that straddles
    # the boundary (an unrestricted admin's "All machines" run) reports only
    # the part this account can see.
    runs = await update_batches.visible_batch_runs(db, user, batch_id)
    if not runs:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found.")
    return {
        "batch_id": str(batch_id),
        **update_batches.count_runs(runs).as_dict(),
        "runs": [update_run_to_dict(r) for r in runs],
    }


@router.post("/machine-groups/batches/{batch_id}/retry", dependencies=[action_updates])
async def retry_update_batch_api(
    request: Request,
    batch_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Run a finished batch again on the machines where it failed: a new
    batch with the same strategy and reboot choice (rolling again if the
    first one was). 409 while the batch is still running, or when nothing
    in it failed."""
    try:
        new_batch_id, skipped = await update_batches.retry_failed(db, user, batch_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found."
        ) from exc
    except update_batches.BatchNotFinishedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="The batch is still running."
        ) from exc
    except update_batches.NothingFailedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="No run of this batch failed."
        ) from exc
    await log_event(
        db,
        request=request,
        action="update_batch.retry",
        summary="Ran an update batch again on the machines where it failed",
        details={
            "batch_id": str(new_batch_id),
            "retry_of_batch_id": str(batch_id),
            "skipped": skipped,
        },
    )
    return {"batch_id": str(new_batch_id), "skipped": skipped}


@router.get("/machine-groups/{group_id}", dependencies=[view_groups])
async def get_machine_group_api(
    group_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    return group_to_dict(await get_group_or_404(group_id, db, user))


@router.get("/machine-groups/{group_id}/members", dependencies=[view_groups])
async def list_group_members_api(
    group_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    group = await get_group_or_404(group_id, db, user)
    return [machine_to_dict(m) for m in group.machines]


@router.put("/machine-groups/{group_id}", dependencies=[manage_groups])
async def update_machine_group_api(
    request: Request,
    group_id: uuid.UUID,
    payload: MachineGroupCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    group = await get_group_or_404(group_id, db, user)
    group.name = payload.name
    group.description = payload.description
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f'A group named "{payload.name}" already exists.',
        ) from None
    group = await get_group_or_404(group.id, db, user)
    await log_event(
        db,
        request=request,
        action="group.update",
        summary=f'Updated group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
    )
    return group_to_dict(group)


@router.delete("/machine-groups/{group_id}", dependencies=[manage_groups])
async def delete_machine_group_api(
    request: Request, group_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    group = await get_group_or_404(group_id, db, user)
    group_name = group.name
    for machine in group.machines:
        machine.group_id = None
    await db.delete(group)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="group.delete",
        summary=f'Deleted group "{group_name}"',
        target_type="machine_group",
        target_id=group_id,
        target_label=group_name,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class _GroupMachineId(BaseModel):
    machine_id: uuid.UUID


@router.post("/machine-groups/{group_id}/machines", dependencies=[manage_groups])
async def add_machine_to_group_api(
    request: Request,
    group_id: uuid.UUID,
    payload: _GroupMachineId,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    group = await get_group_or_404(group_id, db, user)
    machine = await db.get(Machine, payload.machine_id)
    # Out-of-scope reads as missing, so membership editing can't be used to
    # discover (or quietly reassign) a machine this account can't see.
    if machine is None or not await can_see_machine(db, user, machine):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Machine not found.")
    machine.group_id = group.id
    await db.commit()
    await log_event(
        db,
        request=request,
        action="group.machine.add",
        summary=f'Added "{machine.name}" to group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
        details={"machine_id": str(machine.id), "machine_name": machine.name},
    )
    return {"ok": True}


@router.delete("/machine-groups/{group_id}/machines/{machine_id}", dependencies=[manage_groups])
async def remove_machine_from_group_api(
    request: Request,
    group_id: uuid.UUID,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    await get_group_or_404(group_id, db, user)
    machine = await db.get(Machine, machine_id)
    if (
        machine is not None
        and machine.group_id == group_id
        and await can_see_machine(db, user, machine)
    ):
        machine.group_id = None
        await db.commit()
        await log_event(
            db,
            request=request,
            action="group.machine.remove",
            summary=f'Removed "{machine.name}" from group',
            target_type="machine_group",
            target_id=group_id,
            details={"machine_id": str(machine.id), "machine_name": machine.name},
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/machine-groups/all/updates", dependencies=[action_updates])
async def trigger_all_machines_update_api(
    request: Request,
    payload: _UpdatesTrigger,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machines = await visible_machines(db, user)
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
        action="all_machines.updates.run",
        summary=f"Triggered {payload.strategy.value.replace('_', '-')} on all machines",
        target_type="all_machines",
        details={"strategy": payload.strategy.value, "batch_id": str(batch_id), "skipped": skipped},
    )
    return {"batch_id": str(batch_id), "skipped": skipped}


@router.post("/machine-groups/all/check-updates", dependencies=[action_updates])
async def trigger_all_check_updates_api(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    skipped = await trigger_check_updates(await visible_machines(db, user))
    await log_event(
        db,
        request=request,
        action="all_machines.updates.check",
        summary="Checked for updates on all machines",
        target_type="all_machines",
        details={"skipped": skipped},
    )
    return {"skipped": skipped}


class _AllMachinesPowerAction(BaseModel):
    action: PowerAction
    confirm: str = Field(
        min_length=1, description=f'Must be exactly "{ALL_MACHINES_CONFIRM_PHRASE}" to confirm.'
    )


@router.post("/machine-groups/all/power", dependencies=[action_power])
async def all_power_action_api(
    request: Request,
    payload: _AllMachinesPowerAction,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    if payload.confirm.strip() != ALL_MACHINES_CONFIRM_PHRASE:
        await log_event(
            db,
            request=request,
            action=f"all_machines.power.{payload.action.value}",
            summary=f"Blocked {payload.action.value} on all machines: confirmation mismatch",
            outcome=AuditOutcome.DENIED,
            target_type="all_machines",
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f'"confirm" must be exactly "{ALL_MACHINES_CONFIRM_PHRASE}".',
        )
    machines = await visible_machines(db, user)
    skipped = await send_power_to_machines(machines, payload.action)
    await log_event(
        db,
        request=request,
        action=f"all_machines.power.{payload.action.value}",
        summary=f"Sent {payload.action.value} to all machines",
        target_type="all_machines",
        details={"skipped": skipped},
    )
    return {"ok": True, "skipped": skipped}


@router.post("/machine-groups/{group_id}/updates", dependencies=[action_updates])
async def trigger_group_update_api(
    request: Request,
    group_id: uuid.UUID,
    payload: _UpdatesTrigger,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    group = await get_group_or_404(group_id, db, user)
    batch_id, skipped = await trigger_updates(
        db,
        group.machines,
        payload.strategy,
        snapshot_before=payload.snapshot_before,
        health_gate=payload.health_gate,
        rolling=payload.rollout == "one_by_one",
        canary=payload.rollout == "canary",
    )
    await log_event(
        db,
        request=request,
        action="group.updates.run",
        summary=f'Triggered {payload.strategy.value.replace("_", "-")} on group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
        details={"strategy": payload.strategy.value, "batch_id": str(batch_id), "skipped": skipped},
    )
    return {"batch_id": str(batch_id), "skipped": skipped}


@router.post("/machine-groups/{group_id}/check-updates", dependencies=[action_updates])
async def trigger_group_check_updates_api(
    request: Request, group_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    group = await get_group_or_404(group_id, db, user)
    skipped = await trigger_check_updates(group.machines)
    await log_event(
        db,
        request=request,
        action="group.updates.check",
        summary=f'Checked for updates on group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
        details={"skipped": skipped},
    )
    return {"skipped": skipped}


class _GroupPowerAction(BaseModel):
    action: PowerAction
    confirm_name: str = Field(min_length=1)


@router.post("/machine-groups/{group_id}/power", dependencies=[action_power])
async def group_power_action_api(
    request: Request,
    group_id: uuid.UUID,
    payload: _GroupPowerAction,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    group = await get_group_or_404(group_id, db, user)
    if payload.confirm_name.strip() != group.name:
        await log_event(
            db,
            request=request,
            action=f"group.power.{payload.action.value}",
            summary=(
                f'Blocked {payload.action.value} on group "{group.name}": '
                "confirmation mismatch"
            ),
            outcome=AuditOutcome.DENIED,
            target_type="machine_group",
            target_id=group.id,
            target_label=group.name,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f'"confirm_name" must exactly match the group\'s name ("{group.name}").',
        )
    skipped = await send_power_to_machines(group.machines, payload.action)
    await log_event(
        db,
        request=request,
        action=f"group.power.{payload.action.value}",
        summary=f'Sent {payload.action.value} to group "{group.name}"',
        target_type="machine_group",
        target_id=group.id,
        target_label=group.name,
        details={"skipped": skipped},
    )
    return {"ok": True, "skipped": skipped}
