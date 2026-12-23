"""The Celery task behind a log search (`app.services.log_search`): one task
asks all the machines, many at a time. Tests and the AI tools call
`_search_logs` directly.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

import asyncssh
from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.services import log_search
from app.ssh import logs as ssh_logs
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.pool import machine_connection
from app.ssh.shell import with_root_shim
from app.tasks.celery_app import celery_app
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)

_AT_ONCE = 25
# What has not answered by then is reported as such: a person is waiting.
SEARCH_SECONDS = 45
_COMMAND_SECONDS = 30
_MAX_MESSAGE_CHARS = 2000

# Why a machine is missing from the results (`logs.search.problem.<code>`).
UNREACHABLE = "unreachable"
NO_HOST_KEY = "no_host_key"
NO_ACCESS = "no_access"
NO_JOURNAL = "no_journal"
TOO_SLOW = "too_slow"
FAILED = "failed"

# What journalctl says on stderr when it left something out. Its exit status
# doesn't tell: 1 also means that nothing matched.
_COMPLAINTS = (
    ("insufficient permissions", NO_ACCESS),
    # Only the account's own journal was searched, not the system's.
    ("not seeing messages from other users", NO_ACCESS),
    ("No journal files were found", NO_JOURNAL),
    ("Compiled without pattern matching", FAILED),
    ("Failed to ", FAILED),
)


@dataclass
class _Found:
    """What one machine answered; `problem` says why it is incomplete."""

    entries: list[ssh_logs.JournalEntry] = field(default_factory=list)
    problem: str | None = None
    # It has more matches than it may add.
    full: bool = False


def _output(value: object) -> str:
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value or "")


async def _read(
    machine: Machine, secret: str | None, command: str, connect_timeout: int
) -> _Found:
    try:
        async with machine_connection(machine, secret, connect_timeout) as conn:
            result = await conn.run(with_root_shim(command), check=False, timeout=_COMMAND_SECONDS)
    except TimeoutError, asyncssh.TimeoutError:
        return _Found(problem=TOO_SLOW)
    except SSHConnectionError, asyncssh.Error, OSError:
        return _Found(problem=UNREACHABLE)
    entries, own_uid, own_address = ssh_logs.parse_journal_json(_output(result.stdout))
    problem = NO_JOURNAL if result.exit_status == 127 else None
    if problem is None:
        complaint = _output(result.stderr)
        problem = next((code for text, code in _COMPLAINTS if text in complaint), None)
    if problem is None and not entries and result.exit_status not in (0, 1):
        problem = FAILED
    kept, _ = ssh_logs.filter_own_sessions(
        entries, own_uid=own_uid, own_address=own_address, username=machine.username
    )
    return _Found(kept, problem, len(entries) >= log_search.MAX_LINES_PER_MACHINE)


async def _search_logs(
    machine_ids: list[str], *, text: str, unit: str, priority: str, since: int, until: int
) -> dict[str, Any]:
    """`lines` oldest first, each with its `machine_id`, time (`at_us`,
    microseconds since 1970), `source`, `message` and `priority`;
    `problems`: machine id → why it is missing or incomplete; `cut`: the machines with
    more matches than they may add; `more`: whether older lines were left
    out of the whole."""
    async with db_session.AsyncSessionLocal() as session:
        connect_timeout = (await get_or_create_app_settings(session)).ssh_connect_timeout
        machines = (
            await session.scalars(
                select(Machine)
                .options(*without_details(Machine.secret_encrypted))
                .where(Machine.id.in_([uuid.UUID(m) for m in machine_ids]))
            )
        ).all()
        problems: dict[str, str] = {}
        asked: list[tuple[Machine, str | None]] = []
        for machine in machines:
            if not machine.host_key_fingerprint:
                problems[str(machine.id)] = NO_HOST_KEY
            elif machine.is_reachable is False:
                problems[str(machine.id)] = UNREACHABLE
            else:
                try:
                    secret = await resolve_machine_credential(machine, session)
                except Exception:
                    # One unreadable credential must not cost the others' answers.
                    logger.exception("Log search: no credential for %s", machine.name)
                    problems[str(machine.id)] = FAILED
                else:
                    asked.append((machine, secret))
    command = ssh_logs.build_journal_command(
        lines=log_search.MAX_LINES_PER_MACHINE,
        search=log_search.journal_pattern(text),
        since=f"@{since}",
        until=f"@{until}",
        priority=priority,
        unit=unit,
        structured=True,
    )
    lines: list[dict[str, Any]] = []
    cut: list[str] = []
    more = False
    slots = asyncio.Semaphore(_AT_ONCE)

    async def ask(machine: Machine, secret: str | None) -> None:
        nonlocal more
        async with slots:
            found = await _read(machine, secret, command, connect_timeout)
        machine_id = str(machine.id)
        if found.problem:
            problems[machine_id] = found.problem
        if found.full:
            cut.append(machine_id)
        lines.extend(
            {
                "machine_id": machine_id,
                "at_us": entry.timestamp_us or 0,
                "source": entry.identifier,
                "message": entry.message[:_MAX_MESSAGE_CHARS],
                "priority": entry.priority,
            }
            for entry in found.entries
        )
        # Only the newest are kept, so hundreds of machines don't pile up.
        if len(lines) > log_search.MAX_LINES:
            more = True
            lines.sort(key=lambda line: line["at_us"])
            del lines[: -log_search.MAX_LINES]

    tasks = {
        asyncio.create_task(ask(machine, secret)): str(machine.id) for machine, secret in asked
    }
    if tasks:
        _, late = await asyncio.wait(tasks, timeout=SEARCH_SECONDS)
        for task in late:
            task.cancel()
            problems[tasks[task]] = TOO_SLOW
        await asyncio.gather(*tasks, return_exceptions=True)
        # A failure nobody expected must not look like "nothing found".
        for task, machine_id in tasks.items():
            if task not in late and (error := task.exception()) is not None:
                logger.error("Searching the logs of %s failed", machine_id, exc_info=error)
                problems[machine_id] = FAILED
    lines.sort(key=lambda line: line["at_us"])
    return {"lines": lines, "problems": problems, "cut": cut, "more": more}


@celery_app.task(name="app.tasks.log_search.search_logs", time_limit=SEARCH_SECONDS + 30)
def search_logs(
    machine_ids: list[str], *, text: str, unit: str, priority: str, since: int, until: int
) -> dict[str, Any]:
    return run_in_worker_loop(
        _search_logs(
            machine_ids, text=text, unit=unit, priority=priority, since=since, until=until
        )
    )
