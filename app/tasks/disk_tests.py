"""Celery tasks for S.M.A.R.T. self-tests (`app.services.disk_tests`): the
hourly sweep and starting one test. Tests call the underscore-prefixed
coroutines directly.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.disk import Disk
from app.db.models.machine import Machine
from app.services import disk_tests
from app.ssh import smart
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.shell import with_root_shim
from app.tasks.celery_app import celery_app

_COMMAND_SECONDS = 60
_TIME_LIMIT_SECONDS = 420


async def _start_disk_test(disk_id: str, kind: str, by: str | None = None) -> dict[str, Any]:
    """Start a "short" or "long" test. `by`: who asked for it, None for a
    regular one."""
    async with db_session.AsyncSessionLocal() as session:
        settings = await get_or_create_app_settings(session)
        disk = await session.get(Disk, uuid.UUID(disk_id))
        machine = await session.get(Machine, disk.machine_id) if disk and disk.machine_id else None
        if disk is None or machine is None or not disk.device:
            return {"ok": False, "error": "The disk is not in a machine."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if (disk.tests or {}).get("pending"):
            return {"ok": False, "error": "A test of this disk is under way."}
        secret = await resolve_machine_credential(machine, session)
        try:
            result = await run_command(
                machine,
                secret,
                with_root_shim(smart.self_test_command(disk.device, disk.serial, kind)),
                settings.ssh_connect_timeout,
                _COMMAND_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            if by is not None:
                # Whoever pressed the button should see why nothing happens.
                await session.refresh(disk, with_for_update=True)
                disk_tests.not_started(disk, str(exc))
                await session.commit()
            return {"ok": False, "error": str(exc)}
        state, reason = smart.parse_self_test_output(result.output)
        now = datetime.now(UTC)
        # The connection took a while: another start may have come first.
        await session.refresh(disk, with_for_update=True)
        if state == "started":
            disk_tests.started(disk, kind, by, now)
        elif state == "refused":
            disk_tests.refused(disk, reason or "smartctl refused", now)
        elif by is not None:
            disk_tests.not_started(disk, f"{disk.device} is another disk now.")
        await session.commit()
        if state == "changed":
            return {"ok": False, "error": f"{disk.device} is another disk now."}
        return {"ok": state == "started", "error": reason or None}


@celery_app.task(name="app.tasks.disk_tests.start_disk_test", time_limit=_TIME_LIMIT_SECONDS)
def start_disk_test(disk_id: str, kind: str, by: str | None = None) -> dict[str, Any]:
    return asyncio.run(_start_disk_test(disk_id, kind, by))


async def _start_due_disk_tests() -> int:
    """The next due disk of every machine that answers. Returns how many
    tests were asked for."""
    async with db_session.AsyncSessionLocal() as session:
        every = disk_tests.intervals(await get_or_create_app_settings(session))
        if not every:
            return 0
        disks = (
            await session.scalars(
                select(Disk)
                .join(Machine, Machine.id == Disk.machine_id)
                .where(
                    Machine.host_key_fingerprint.is_not(None), Machine.is_reachable.is_not(False)
                )
            )
        ).all()
        due = [
            (str(disk.id), kind)
            for disk, kind in disk_tests.next_due(disks, every, datetime.now(UTC))
        ]
    for disk_id, kind in due:
        start_disk_test.delay(disk_id, kind)
    return len(due)


@celery_app.task(name="app.tasks.disk_tests.start_due_disk_tests")
def start_due_disk_tests() -> int:
    return asyncio.run(_start_due_disk_tests())
