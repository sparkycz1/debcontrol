"""Start, stop and restart of a container, and the check for newer images.
The rest of Docker is in `app.tasks.docker_jobs`."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.services import docker_daemon, docker_host_check, image_versions
from app.services import docker_inventory_snapshot as inventory_snapshot
from app.services.live_updates import KIND_DOCKER, publish_fleet_event
from app.ssh.containers import ContainerActionError, run_container_action
from app.ssh.credentials import resolve_machine_credential
from app.ssh.docker_host import read_host as read_docker_host
from app.ssh.docker_inventory import read_inventory as read_docker_inventory
from app.ssh.exceptions import SSHConnectionError
from app.ssh.image_updates import ImageCheckError, check_images, is_docker_hub
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS
from app.tasks.monitoring_jobs import sample_machine_monitoring
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


async def _run_container_action(
    machine_id: str, *, action: str, container: str = "", containers: list[str] | None = None
) -> dict[str, Any]:
    """Start/stop/restart (or remove) one container or several at once
    (app.ssh.containers), then enqueue a fresh monitoring sample so the
    Docker tab's container table shows the new state without waiting for
    the next sweep."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await run_container_action(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                action=action,
                container=container,
                containers=containers,
            )
        except ContainerActionError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("run_container_action failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    sample_machine_monitoring.delay(machine_id)
    return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.run_container_action",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_container_action_task(
    machine_id: str, *, action: str, container: str = "", containers: list[str] | None = None
) -> dict[str, Any]:
    return asyncio.run(
        _run_container_action(
            machine_id, action=action, container=container, containers=containers
        )
    )


def _image_check_record(
    *, error: str | None, reasons: dict[str, str] | None = None, images: list[str] | None = None
) -> dict[str, Any]:
    """`Machine.docker_image_check`: how the last check went."""
    reasons = reasons or {}
    return {
        "at": datetime.now(UTC).isoformat(),
        "ok": error is None,
        "error": error[:500] if error else None,
        "reasons": dict(reasons),
        "rate_limited": sum(1 for reason in reasons.values() if reason == "rate_limited"),
        "hub_requests": sum(
            1
            for image in images or []
            if is_docker_hub(image) and reasons.get(image) not in ("pinned", "local")
        ),
    }


async def _check_machine_image_updates(machine_id: str) -> dict[str, Any]:
    """Compare every running image's local digest with its registry digest
    (app.ssh.image_updates) and store the result on the machine, with why
    any image could not be compared (`Machine.docker_image_check`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        # Private registry logins first (only where one is missing or
        # changed), so images from them can be checked too.
        from app.tasks.docker_extras import reconcile_logins

        try:
            await reconcile_logins(session, machine, secret, app_settings.ssh_connect_timeout)
        except Exception:
            logger.warning("Registry logins failed for %s", machine.name, exc_info=True)
            await session.rollback()
            await session.refresh(machine)

        try:
            statuses, declared, reasons = await check_images(
                machine, secret, app_settings.ssh_connect_timeout
            )
        except (ImageCheckError, SSHConnectionError) as exc:
            if isinstance(exc, SSHConnectionError):
                logger.warning("check_machine_image_updates failed for %s: %s", machine.name, exc)
            # Remembered, so the hourly sweep doesn't retry it every hour
            # and the Docker tab can say what went wrong.
            machine.docker_image_check = _image_check_record(error=str(exc))
            await session.commit()
            return {"ok": False, "error": str(exc)}

        machine.docker_image_updates = dict(statuses)
        # Which newer version exists: the versions the images declare, and
        # the newer tags in their (public) registry. Best effort — the
        # statuses above stand without it.
        try:
            machine.docker_image_versions = (
                await image_versions.describe(
                    {image: declared.get(image, {}) for image in statuses}
                )
            ) or None
        except Exception:
            logger.warning("Image version lookup failed for %s", machine.name, exc_info=True)
        machine.docker_images_checked_at = datetime.now(UTC)
        machine.docker_image_check = _image_check_record(
            error=None, reasons=reasons, images=list(statuses)
        )
        # The Docker host check rides along (Docker → Host).
        try:
            host = await read_docker_host(machine, secret, app_settings.ssh_connect_timeout)
            machine.docker_host_check = docker_host_check.evaluate(host, machine)
            docker_daemon.note_daemon_start(machine)
        except Exception as exc:
            logger.warning("Docker host check failed for %s: %s", machine.name, exc)
            machine.docker_host_check = docker_host_check.failed(str(exc) or type(exc).__name__)
        # And the images, volumes, networks and projects the fleet pages list.
        try:
            inventory = await read_docker_inventory(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                sections=inventory_snapshot.SECTIONS,
            )
            inventory_changed = inventory_snapshot.store(
                machine, inventory.as_dict(), inventory_snapshot.SECTIONS
            )
        except Exception as exc:
            inventory_changed = False
            logger.warning("Docker inventory read failed for %s: %s", machine.name, exc)
        await session.commit()
        if inventory_changed:
            await publish_fleet_event(KIND_DOCKER)
        return {"ok": True, "updates": sum(1 for s in statuses.values() if s == "update")}


@celery_app.task(
    name="app.tasks.jobs.check_machine_image_updates",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_image_updates(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_image_updates(machine_id))


# A machine is due a little before its interval is up, so the hourly sweep
# doesn't push each check an hour later every time.
_IMAGE_CHECK_SLACK = timedelta(minutes=10)


def _image_check_last_at(machine: Machine) -> datetime | None:
    """When the machine's images were last checked, successfully or not."""
    candidates: list[datetime] = []
    if machine.docker_images_checked_at is not None:
        candidates.append(machine.docker_images_checked_at)
    at = (machine.docker_image_check or {}).get("at")
    if isinstance(at, str):
        with contextlib.suppress(ValueError):
            candidates.append(datetime.fromisoformat(at))
    aware = [c if c.tzinfo else c.replace(tzinfo=UTC) for c in candidates]
    return max(aware) if aware else None


async def _check_all_machine_image_updates() -> None:
    """Hourly fan-out over machines where Docker is readable and whose
    last check is older than Settings → Checks & retention's image check
    interval (`docker_image_check_interval_hours`) — never awaited inline,
    one task per machine."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        interval = timedelta(hours=app_settings.docker_image_check_interval_hours)
        due_before = datetime.now(UTC) - interval + _IMAGE_CHECK_SLACK
        result = await session.execute(
            select(Machine)
            .options(*without_details(Machine.docker_image_check))
            .where(
                Machine.is_active,
                Machine.host_key_fingerprint.is_not(None),
                Machine.docker_status == "ok",
            )
        )
        machine_ids = [
            machine.id
            for machine in result.scalars().all()
            if (last := _image_check_last_at(machine)) is None or last <= due_before
        ]
    for machine_id in machine_ids:
        check_machine_image_updates.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.check_all_machine_image_updates")
def check_all_machine_image_updates() -> None:
    asyncio.run(_check_all_machine_image_updates())
