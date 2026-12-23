"""Reading logs of one machine: the journal, a log file, a container's log
and the listing of a log directory. Nothing read is stored."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from app.core.app_settings import get_or_create_app_settings
from app.core.timezones import display_zone
from app.db import session as db_session
from app.db.models.machine import Machine
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.logs import (
    LogAccessError,
    filter_own_sessions,
    format_journal_entry,
    list_directory,
    view_docker_logs,
    view_file,
    view_journal,
)
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS

logger = logging.getLogger(__name__)


async def _view_machine_journal(
    machine_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    """The Logs tab's default view — no persistence, a fresh read-only SSH
    round trip every time (see `app.ssh.logs`'s module docstring for the
    permission-tier reasoning).

    Returns `output` (the lines as text, times in the instance's `TZ`),
    `entries` (the same lines with their journal priority, for coloring)
    and `hidden` — how many lines `hide_own` dropped as debcontrol's own
    SSH logins (`app.ssh.logs.filter_own_sessions`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            entries, own_uid, own_address = await view_journal(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                lines=lines,
                search=search,
                since=since,
                until=until,
                priority=priority,
                unit=unit,
                boot=boot,
            )
        except SSHConnectionError as exc:
            logger.warning("view_machine_journal failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        hidden = 0
        if hide_own:
            entries, hidden = filter_own_sessions(
                entries, own_uid=own_uid, own_address=own_address, username=machine.username
            )
        zone = display_zone()
        rendered = [
            {"text": format_journal_entry(entry, zone), "priority": entry.priority}
            for entry in entries
        ]
        return {
            "ok": True,
            "output": "\n".join(str(row["text"]) for row in rendered),
            "entries": rendered,
            "hidden": hidden,
        }


@celery_app.task(
    name="app.tasks.jobs.view_machine_journal",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_journal(
    machine_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_journal(
            machine_id,
            lines=lines,
            search=search,
            since=since,
            until=until,
            priority=priority,
            unit=unit,
            boot=boot,
            hide_own=hide_own,
        )
    )


async def _view_machine_log_file(
    machine_id: str, *, path: str, lines: int, search: str, level: str = ""
) -> dict[str, Any]:
    """The Logs tab's "view a file" mode — restricted to `LOG_FILE_ALLOWED_
    PATHS`, checked inside `view_file` itself (never reaches the machine at
    all for a disallowed path)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await view_file(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                path=path,
                lines=lines,
                search=search,
                level=level,
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("view_machine_log_file failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.view_machine_log_file",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_log_file(
    machine_id: str, *, path: str, lines: int, search: str, level: str = ""
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_log_file(machine_id, path=path, lines=lines, search=search, level=level)
    )


async def _view_machine_docker_logs(
    machine_id: str,
    *,
    container: str,
    lines: int,
    search: str,
    since: str,
    until: str,
    level: str = "",
) -> dict[str, Any]:
    """The Logs tab's Docker mode — one container's `docker logs`, same
    no-persistence live round trip as the journal/file modes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await view_docker_logs(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                container=container,
                lines=lines,
                search=search,
                since=since,
                until=until,
                level=level,
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("view_machine_docker_logs failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.view_machine_docker_logs",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_docker_logs(
    machine_id: str,
    *,
    container: str,
    lines: int,
    search: str,
    since: str,
    until: str,
    level: str = "",
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_docker_logs(
            machine_id,
            container=container,
            lines=lines,
            search=search,
            since=since,
            until=until,
            level=level,
        )
    )


async def _browse_machine_log_directory(machine_id: str, *, path: str) -> dict[str, Any]:
    """The Logs tab's "browse" picker — list what's directly inside an
    allowed directory instead of requiring the exact file path to already be
    known. Same `LOG_FILE_ALLOWED_PATHS` restriction as `view_file`, checked
    inside `list_directory` itself (never reaches the machine at all for a
    disallowed path)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            entries = await list_directory(
                machine, secret, app_settings.ssh_connect_timeout, path=path
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("browse_machine_log_directory failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "entries": [{"name": n, "is_dir": d} for n, d in entries]}


@celery_app.task(
    name="app.tasks.jobs.browse_machine_log_directory",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def browse_machine_log_directory(machine_id: str, *, path: str) -> dict[str, Any]:
    return asyncio.run(_browse_machine_log_directory(machine_id, path=path))
