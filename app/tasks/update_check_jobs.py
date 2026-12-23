"""Around an update without running one: which updates are waiting, the
preview, holding a package and its changelog."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import Machine
from app.db.models.machine_update_run import UpgradeStrategy
from app.services import background_problems, config_drift, machine_health
from app.services.live_updates import KIND_UPDATES, publish_machine_event
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.updates import check_updates, fetch_changelog, preview_update, set_package_hold
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS, UPDATE_TASK_TIME_LIMIT_SECONDS
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


@background_problems.track("updates")
async def _check_machine_updates(machine_id: str) -> dict[str, Any]:
    """Dry-run: refresh the apt cache and record how many apt packages,
    flatpak apps, and snaps are upgradable, without installing anything.
    apt requires root/sudo, same as `run_machine_update`; flatpak/snap
    listing never does — see `app.ssh.updates`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await check_updates(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("check_machine_updates failed for %s: %s", machine.name, exc)
            machine.updates_check_error = str(exc)[:1024]
            await session.commit()
            await publish_machine_event(machine_id, KIND_UPDATES)
            return {"ok": False, "error": str(exc)}

        machine.updates_checked_at = datetime.now(UTC)
        # flatpak/snap listing runs independently of the apt step in the
        # remote script, so their counts/lists are meaningful even when
        # apt's own refresh below failed — record them either way.
        machine.flatpak_upgradable_count = result.flatpak_upgradable_count
        machine.snap_upgradable_count = result.snap_upgradable_count
        machine.flatpak_upgradable_packages = [dict(p) for p in result.flatpak_upgradable_packages]
        machine.snap_upgradable_packages = [dict(p) for p in result.snap_upgradable_packages]
        if result.held_packages is not None:
            machine.apt_held_packages = result.held_packages

        if result.exit_status == 0:
            machine.updates_check_error = None
            previous_packages = machine.apt_upgradable_packages
            machine.upgradable_count = result.upgradable_count
            machine.security_upgradable_count = result.security_upgradable_count
            upgradable = [dict(p) for p in result.apt_upgradable_packages]
            machine.apt_upgradable_packages = upgradable
            await session.commit()
            await config_drift.record_new_security_updates(
                session,
                machine,
                config_drift.new_security_packages(
                    previous_packages, upgradable
                ),
            )
            await machine_health.refresh(session, machine)
            await publish_machine_event(machine_id, KIND_UPDATES)
            return {"ok": True}

        # `apt-get update` itself failed (commonly: no passwordless sudo
        # configured for this machine yet) — record that we tried and when,
        # but leave the apt counts/list as "unknown" rather than implying 0
        # updates.
        machine.upgradable_count = None
        machine.security_upgradable_count = None
        machine.apt_upgradable_packages = None
        error = f"apt-get update exited with status {result.exit_status}."
        # apt's own last lines say why (an unreachable mirror, an expired
        # key, no sudo) — kept so the Updates tab can show them.
        tail = "\n".join(result.output.strip().splitlines()[-6:])
        machine.updates_check_error = f"{error}\n{tail}".strip()[:1024]
        await session.commit()
        await machine_health.refresh(session, machine)
        await publish_machine_event(machine_id, KIND_UPDATES)
        logger.warning("check_machine_updates failed for %s: %s", machine.name, error)
        return {"ok": False, "error": error}


@celery_app.task(
    name="app.tasks.jobs.check_machine_updates",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_updates(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_updates(machine_id))


async def _set_machine_package_hold(machine_id: str, package: str, hold: bool) -> dict[str, Any]:
    """`apt-mark hold`/`unhold` one package, then keep
    `Machine.apt_held_packages` in step with the result right away (the
    next update check refreshes it from the machine anyway)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        secret = await resolve_machine_credential(machine, session)
        try:
            result = await set_package_hold(
                machine,
                secret,
                package,
                hold=hold,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("set_machine_package_hold failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}
        if result.exit_status != 0:
            return {"ok": False, "error": result.output.strip()[-500:] or "apt-mark failed."}
        held = set(machine.apt_held_packages or [])
        if hold:
            held.add(package)
        else:
            held.discard(package)
        machine.apt_held_packages = sorted(held)
        await session.commit()
        await publish_machine_event(machine_id, KIND_UPDATES)
        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.set_machine_package_hold",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_machine_package_hold(machine_id: str, package: str, hold: bool) -> dict[str, Any]:
    return asyncio.run(_set_machine_package_hold(machine_id, package, hold))


async def _view_package_changelog(machine_id: str, package: str) -> dict[str, Any]:
    """The changelog of one pending apt update since the installed version
    (`app.ssh.updates.fetch_changelog`) — read-only, nothing stored."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        installed = next(
            (
                str(p.get("current_version") or "") or None
                for p in machine.apt_upgradable_packages or []
                if p.get("name") == package
            ),
            None,
        )
        secret = await resolve_machine_credential(machine, session)
        try:
            text = await fetch_changelog(
                machine,
                secret,
                package,
                installed_version=installed,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("view_package_changelog failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "changelog": text, "installed_version": installed}


@celery_app.task(
    name="app.tasks.jobs.view_package_changelog",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_package_changelog(machine_id: str, package: str) -> dict[str, Any]:
    return asyncio.run(_view_package_changelog(machine_id, package))


async def _preview_machine_update(machine_id: str, strategy: str) -> dict[str, Any]:
    """Dry-run preview for the manual "Run update" flow
    (`GET /machines/{id}/updates/preview` in `app/web/routes/machines.py`):
    simulate the exact update sequence with apt's `-s` flag and report what
    would be installed/upgraded and, especially, what `autoremove` would
    remove — without changing anything on the machine. Nothing is persisted
    to the `Machine` row here (unlike `check_machine_updates` above) — this
    is a one-off, ephemeral view for whoever's looking at the preview page
    right now, not a fact worth keeping around after they navigate away."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await preview_update(
                machine,
                secret,
                UpgradeStrategy(strategy),
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("preview_machine_update failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    if result.exit_status != 0:
        error = f"apt-get update exited with status {result.exit_status} while previewing."
        logger.warning("preview_machine_update failed for %s: %s", machine.name, error)
        return {"ok": False, "error": error}

    return {
        "ok": True,
        "to_install_or_upgrade": [dict(p) for p in result.to_install_or_upgrade],
        "to_remove": [dict(p) for p in result.to_remove],
    }


@celery_app.task(
    name="app.tasks.jobs.preview_machine_update",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def preview_machine_update(machine_id: str, strategy: str) -> dict[str, Any]:
    return asyncio.run(_preview_machine_update(machine_id, strategy))


async def _check_all_machine_updates() -> None:
    """Periodic sweep scheduling an update check for every machine with a
    pinned host key — same fan-out pattern (and the same
    `FACTS_REFRESH_INTERVAL_SECONDS` Beat cadence) as
    `_refresh_all_machine_facts`, for the same reason: this only enqueues, it
    never awaits the checks inline, so one slow/unreachable/misconfigured
    machine can't hold up the rest.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        check_machine_updates.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.check_all_machine_updates")
def check_all_machine_updates() -> None:
    asyncio.run(_check_all_machine_updates())
