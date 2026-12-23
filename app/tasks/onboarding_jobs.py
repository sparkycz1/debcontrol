"""Preparing a machine (`app.ssh.onboarding`) and checking that it has what
debcontrol needs (`app.ssh.readiness`)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import AuthMethod, Machine
from app.db.models.notification_rule import NotificationEventType
from app.services import background_problems
from app.services.notifications import notify
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.identity import get_or_create_identity
from app.ssh.onboarding import ONBOARD_SUCCESS_MARKER, ONBOARD_USERNAME, build_onboarding_command
from app.ssh.readiness import DIRECT_FIX_COMMAND, missing_requirements
from app.ssh.readiness import check_machine_readiness as run_readiness_probes
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


# The onboarding script does a handful of local operations (useradd, a few
# file writes) plus one `apt-get update && apt-get install` — give it more
# headroom than the plain-local-commands push above.
_ONBOARDING_EXTRA_SECONDS = 90


async def _run_machine_onboarding(machine_id: str) -> dict[str, Any]:
    """Prepares a freshly-added, not-yet-managed machine for debcontrol —
    see `app.ssh.onboarding` for exactly what the script does and why this
    isn't a real `ansible-playbook` invocation.

    Connects using the *currently stored* credential — the one-time root
    (or root-equivalent) login the operator entered when adding this
    machine (`POST /machines`, same as any other machine — see
    `app.web.routes.machines.run_onboarding_endpoint`), since the whole
    point is to bootstrap a machine that has nothing configured for
    debcontrol's own shared identity yet. On success, switches the machine
    over to that identity (`username="debcontrol"`, `auth_method=SSH_KEY`,
    clearing the stored one-time secret) so every other feature (updates,
    terminal, power, ...) treats it exactly like any other SSH_KEY machine
    from then on — there is no separate "onboarded" flag to track.

    Requires a pinned host key fingerprint first, same as every other
    real connection this app makes — onboarding a machine is not an
    exception to "no trust on first use."
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)
        identity = await get_or_create_identity(session)
        script = build_onboarding_command(identity.public_key)

        try:
            result = await run_command(
                machine,
                secret,
                script,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _ONBOARDING_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_machine_onboarding failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0 or ONBOARD_SUCCESS_MARKER not in result.output:
            return {
                "ok": False,
                "error": (
                    f"Setup script exited {result.exit_status}: "
                    f"{result.output or '(no output)'}"
                ),
            }

        machine.username = ONBOARD_USERNAME
        machine.auth_method = AuthMethod.SSH_KEY
        machine.secret_encrypted = None
        await session.commit()

        await notify(session, NotificationEventType.MACHINE_ONBOARDED, machine=machine)

        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.run_machine_onboarding",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_machine_onboarding(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_run_machine_onboarding(machine_id))


@background_problems.track("readiness")
async def _check_machine_readiness(machine_id: str) -> dict[str, Any]:
    """Runs `app.ssh.readiness`'s probes against one machine and stores the
    result on it (`Machine.readiness_checked_at`/`readiness_missing`) —
    not returned for its own sake to a caller blocking on this task's
    result the way most other tasks here are; every caller either fires
    this and forgets it (right after a host key is confirmed) or reloads
    the machine from the DB afterward (the "Re-check" button, the
    onboarding-with-credential route)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await run_readiness_probes(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("check_machine_readiness failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        machine.readiness_missing = missing_requirements(result)
        machine.readiness_checked_at = datetime.now(UTC)
        await session.commit()

        return {"ok": True, "missing": machine.readiness_missing}


@celery_app.task(
    name="app.tasks.jobs.check_machine_readiness",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_readiness(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_readiness(machine_id))


async def _fix_root_readiness(machine_id: str) -> dict[str, Any]:
    """Installs `ncurses-term` directly, using the machine's own
    already-configured credential — the readiness banner's "Install now"
    button for a machine that's connected as root (see
    `app.web.routes.machines.fix_readiness_directly_endpoint`, the only
    caller). No fresh credential, no sudoers file, no new user: every
    *other* readiness requirement is a sudo grant a root account never
    needs (`app.ssh.readiness`'s module docstring), so this is the only
    thing left for a root-connected machine to actually fix. Re-runs the
    readiness probes afterward either way, so the banner reflects reality
    even if the install itself failed (no network, no matching package)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)
        try:
            await run_command(
                machine,
                secret,
                DIRECT_FIX_COMMAND,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + 30,
            )
        except SSHConnectionError as exc:
            logger.warning("fix_root_readiness failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    return await _check_machine_readiness(machine_id)


@celery_app.task(
    name="app.tasks.jobs.fix_root_readiness",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def fix_root_readiness(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_fix_root_readiness(machine_id))


async def _refresh_all_machine_readiness() -> None:
    """Periodic sweep re-running the post-onboarding readiness check
    (`app.ssh.readiness`) for every machine with a pinned host key — same
    fan-out pattern and cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) as
    `_refresh_all_machine_services`.

    Before this existed, `check_machine_readiness` only ever ran once,
    right after a host key was first trusted (or on an explicit "Re-check"/
    "Run initial setup" click) — so `Machine.readiness_missing` could go
    stale forever: ncurses-term or a sudoers grant removed by a later
    `apt-get autoremove` or a hand-edited sudoers file would never be
    reflected in the Overview banner unless someone happened to click
    "Re-check" again. This closes that gap the same way facts/packages/
    services already avoid it — a periodic sweep, not just an on-demand
    action.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        check_machine_readiness.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_readiness")
def refresh_all_machine_readiness() -> None:
    asyncio.run(_refresh_all_machine_readiness())
