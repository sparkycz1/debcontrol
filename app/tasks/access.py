"""Celery tasks for who gets onto the machines and what runs there on a
schedule (`app.services.machine_access`): one reading per machine, the
sweep that starts them, taking an SSH key off a machine, and the daily
purge. Tests call the underscore-prefixed coroutines directly.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import asyncssh
from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import Machine
from app.db.models.machine_access import MachineAccess, SshKeyRemoval
from app.services import background_problems, machine_access
from app.ssh import access, accounts
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.pool import machine_connection
from app.ssh.shell import output_text
from app.tasks.celery_app import celery_app
from app.tasks.runner import run_in_worker_loop

_COMMAND_SECONDS = 60
_TIME_LIMIT_SECONDS = 420
_REMOVE_SECONDS = 60


@background_problems.track("access")
async def _read_machine_access(machine_id: str) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        state = await session.get(MachineAccess, machine.id)
        logins_since, cron_since = machine_access.read_from(state)
        command = access.build_command(logins_since=logins_since, cron_since=cron_since)
        secret = await resolve_machine_credential(machine, session)
        try:
            async with machine_connection(machine, secret, settings.ssh_connect_timeout) as conn:
                result = await conn.run(command, check=False, timeout=_COMMAND_SECONDS)
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc)}
        await machine_access.record(session, machine, output_text(result))
        return {"ok": True}


@celery_app.task(name="app.tasks.access.read_machine_access", time_limit=_TIME_LIMIT_SECONDS)
def read_machine_access(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_read_machine_access(machine_id))


async def _read_all_machine_access() -> int:
    """Start a reading of every machine that answers. Returns how many."""
    async with db_session.AsyncSessionLocal() as session:
        settings = await get_or_create_app_settings(session)
        if not settings.access_checks_enabled:
            return 0
        ids = (
            await session.scalars(
                select(Machine.id).where(
                    Machine.host_key_fingerprint.is_not(None), Machine.is_reachable.is_not(False)
                )
            )
        ).all()
    for machine_id in ids:
        read_machine_access.delay(str(machine_id))
    return len(ids)


@celery_app.task(name="app.tasks.access.read_all_machine_access")
def read_all_machine_access() -> int:
    return asyncio.run(_read_all_machine_access())


async def _remove_ssh_key(removal_id: str) -> str:
    """Take the key of one `SshKeyRemoval` out of every account of its
    machine that has it. Returns the outcome."""
    async with db_session.AsyncSessionLocal() as session:
        removal = await session.get(SshKeyRemoval, uuid.UUID(removal_id))
        if removal is None or removal.status != "pending":
            return "skipped"
        removal.status, removal.error = await _take_key_off(session, removal)
        removal.finished_at = datetime.now(UTC)
        await session.commit()
        machine_id, status = str(removal.machine_id), removal.status
    if status in ("removed", "not_there"):
        read_machine_access.delay(machine_id)
    return status


async def _take_key_off(session: Any, removal: SshKeyRemoval) -> tuple[str, str | None]:
    # Asked again here: the key may have become debcontrol's own since.
    if removal.fingerprint in await machine_access.own_fingerprints(session):
        return "protected", None
    settings = await get_or_create_app_settings(session)
    machine = await session.get(Machine, removal.machine_id)
    state = await session.get(MachineAccess, removal.machine_id)
    if machine is None or not machine.host_key_fingerprint:
        return "unreachable", "No pinned host key fingerprint yet."
    places, blob = [], ""
    for account in (state.accounts if state else None) or []:
        for key in account["keys"]:
            if key["fingerprint"] == removal.fingerprint:
                places.append((account["name"], account["home"]))
                blob = key["blob"]
    if not places:
        return "not_there", None
    secret = await resolve_machine_credential(machine, session)
    try:
        result = await run_command(
            machine,
            secret,
            accounts.build_remove_command(blob, places),
            settings.ssh_connect_timeout,
            _REMOVE_SECONDS,
        )
    except (SSHConnectionError, TimeoutError, ValueError) as exc:
        return "unreachable", str(exc)
    outcomes = accounts.parse_remove_output(result.output)
    for user, _home in places:
        outcomes.setdefault(user, "write_failed")
    # The worst one names the outcome; which account it was goes with it.
    for status in ("write_failed", "no_access"):
        failed = [user for user, outcome in outcomes.items() if outcome == status]
        if failed:
            return status, ", ".join(failed)
    return ("removed" if "removed" in outcomes.values() else "not_there"), None


@celery_app.task(name="app.tasks.access.remove_ssh_key", time_limit=_TIME_LIMIT_SECONDS)
def remove_ssh_key(removal_id: str) -> str:
    return asyncio.run(_remove_ssh_key(removal_id))


async def _purge_old_logins() -> int:
    async with db_session.AsyncSessionLocal() as session:
        settings = await get_or_create_app_settings(session)
        return await machine_access.purge(
            session, settings.ssh_login_retention_days, datetime.now(UTC)
        )


@celery_app.task(name="app.tasks.access.purge_old_logins")
def purge_old_logins() -> int:
    return asyncio.run(_purge_old_logins())
