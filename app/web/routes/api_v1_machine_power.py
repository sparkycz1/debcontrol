"""REST API for a machine's power (restart, shut down, wake on LAN) and actions on its
containers.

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
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.user import User
from app.db.session import get_db
from app.services import docker_jobs
from app.ssh.containers import CONTAINER_ACTIONS
from app.ssh.logs import is_container_name_valid
from app.ssh.power import PowerAction
from app.tasks import container_jobs
from app.tasks.command_jobs import send_machine_power_command, wake_machine
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import action_power, get_machine_or_404, manage_machines

router = APIRouter(prefix="/api/v1")


@router.post("/machines/{machine_id}/docker/check-images", dependencies=[manage_machines])
async def check_image_updates_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Run the Docker image update check now; returns `{image: status}`."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    try:
        async_result = container_jobs.check_machine_image_updates.delay(str(machine.id))
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 150)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The check did not finish in time."
    except Exception as exc:
        error = str(exc)
    await log_event(
        db,
        request=request,
        action="machine.docker.check_images",
        summary=f'Checked Docker image updates on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    await db.refresh(machine)
    return {
        "ok": True,
        "images": machine.docker_image_updates or {},
        "check": machine.docker_image_check,
    }


@router.post(
    "/machines/{machine_id}/containers/{container}/{action}", dependencies=[action_power]
)
async def container_action_api(
    request: Request,
    machine_id: uuid.UUID,
    container: str,
    action: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Start/stop/restart/pause/unpause one Docker container — the API
    equivalent of the Docker tab's container actions, same `action.power`
    permission. Pausing debcontrol's own container is refused (409)."""
    machine = await get_machine_or_404(machine_id, db, user)
    if action not in CONTAINER_ACTIONS or not is_container_name_valid(container):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request.")
    if action == "pause":
        try:
            await docker_jobs.check_container(db, machine, container)
        except docker_jobs.ProtectedError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="debcontrol runs in this container."
            ) from None
    app_settings = await get_or_create_app_settings(db)

    output = ""
    error: str | None = None
    try:
        async_result = container_jobs.run_container_action_task.delay(
            str(machine.id), action=action, container=container
        )
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 90)
        if isinstance(result, dict):
            if result.get("ok"):
                output = str(result.get("output") or "")
            else:
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The command did not finish in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action=f"machine.container.{action}",
        summary=f'Container "{container}" {action} on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"container": container, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True, "output": output}


@router.post("/machines/{machine_id}/wake", dependencies=[action_power])
async def wake_machine_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Send a Wake-on-LAN packet for this machine through another managed
    machine on its network (`relay` in the answer). 409 when there is no
    way to: the machine's network card is not known yet, or no reachable
    managed machine shares its network. A sent packet is not a woken
    machine — watch `is_reachable`."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    relay = ""
    try:
        result = await task_answer(
            wake_machine.delay(str(machine.id)),
            timeout=app_settings.ssh_connect_timeout + 90,
        )
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
        elif isinstance(result, dict):
            relay = str(result.get("relay") or "")
    except CeleryTimeoutError:
        error = "Timed out waiting for the relay machine."
    await log_event(
        db,
        request=request,
        action="machine.power.wake",
        summary=(
            f'Sent a Wake-on-LAN packet for "{machine.name}"'
            if error is None
            else f'Could not send a Wake-on-LAN packet for "{machine.name}"'
        ),
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"relay": relay, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=error)
    return {"ok": True, "relay": relay}


class _PowerAction(BaseModel):
    action: PowerAction
    confirm_name: str = Field(min_length=1)


@router.post("/machines/{machine_id}/power", dependencies=[action_power])
async def machine_power_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _PowerAction,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    if payload.confirm_name.strip() != machine.name:
        await log_event(
            db,
            request=request,
            action=f"machine.power.{payload.action.value}",
            summary=f'Blocked {payload.action.value} on "{machine.name}": confirmation mismatch',
            outcome=AuditOutcome.DENIED,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f'"confirm_name" must exactly match the machine\'s name ("{machine.name}").',
        )
    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before sending power commands.",
        )
    send_machine_power_command.delay(str(machine.id), payload.action.value)
    await log_event(
        db,
        request=request,
        action=f"machine.power.{payload.action.value}",
        summary=f'Sent {payload.action.value} to "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    return {"ok": True}
