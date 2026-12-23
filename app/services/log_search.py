"""One search through the systemd journals of several machines (Logs, the
REST API, the AI assistant and external AI clients).

Nothing is stored: `app.tasks.log_search` asks every chosen machine at once
over SSH (`journalctl`, read-only) and puts the matching lines in one list
by time. Who may: `action.terminal`, the permission the Logs tab of a single
machine needs, and only for the machines the account can see. Each search
is audited (`logs.search`): what was looked for and where, never what was
found.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.user import User
from app.services.access_scope import machines_visible_to
from app.ssh import logs as ssh_logs
from app.web.machine_search import machine_search_clause

# One search reads at most this many machines, so that it answers while
# somebody waits for it.
MAX_MACHINES = 200
# How many lines are shown, and how many one machine may add to them.
MAX_LINES = 1000
MAX_LINES_PER_MACHINE = 500
MAX_TEXT_LENGTH = 200
MAX_MACHINE_TERMS = 20

RANGES: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(days=1),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
DEFAULT_RANGE = "1h"

# What the priority choice offers; journalctl shows it and everything worse.
PRIORITIES = ("err", "warning", "notice", "info")


@dataclass(frozen=True)
class Query:
    text: str
    unit: str
    priority: str
    since: datetime
    until: datetime

    @property
    def is_empty(self) -> bool:
        """Nothing narrows it down: that would be every line of every
        machine."""
        return not (self.text or self.unit or self.priority)

    def as_task_arguments(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "unit": self.unit,
            "priority": self.priority,
            "since": int(self.since.timestamp()),
            "until": int(self.until.timestamp()),
        }

    def as_audit_details(self) -> dict[str, Any]:
        details: dict[str, Any] = {
            "since": self.since.isoformat(timespec="seconds"),
            "until": self.until.isoformat(timespec="seconds"),
        }
        for name in ("text", "unit", "priority"):
            value = getattr(self, name)
            if value:
                details["search" if name == "text" else name] = value
        return details


def make_query(
    text: str,
    unit: str,
    priority: str,
    since: datetime | None,
    until: datetime | None,
    range_key: str = DEFAULT_RANGE,
    now: datetime | None = None,
) -> Query:
    """`since` and `until` when both are given in the right order, else the
    `range_key` preset up to now. An unknown unit or priority is dropped."""
    now = now or datetime.now(UTC)
    if since is None or until is None or since >= until:
        until = now
        since = now - RANGES.get(range_key, RANGES[DEFAULT_RANGE])
    return Query(
        text=" ".join(text.split())[:MAX_TEXT_LENGTH],
        unit=ssh_logs.normalize_unit(unit),
        priority=ssh_logs.normalize_priority(priority),
        since=since,
        until=until,
    )


def journal_pattern(text: str) -> str:
    """`text` for `journalctl --grep`, taken literally: that option wants a
    regular expression, and a person looking for "failed (code=1)" does
    not. In small letters it matches any case, as journalctl does it."""
    return re.escape(text)


async def choose_machines(
    db: AsyncSession,
    user: User,
    *,
    group_id: uuid.UUID | None = None,
    names: str = "",
    machine_ids: Sequence[uuid.UUID] = (),
) -> tuple[list[Machine], bool]:
    """(the machines to search, by name; whether there were more than
    `MAX_MACHINES`). `names`: parts of names, addresses or tags separated by
    commas, any of which is enough."""
    query = (await machines_visible_to(db, user)).where(Machine.is_active.is_(True))
    if group_id is not None:
        query = query.where(Machine.group_id == group_id)
    terms = [term for part in names.split(",") if (term := part.strip())][:MAX_MACHINE_TERMS]
    if terms:
        query = query.where(or_(*(machine_search_clause(term) for term in terms)))
    if machine_ids:
        query = query.where(Machine.id.in_(list(machine_ids)))
    machines = list(
        (
            await db.execute(
                query.options(*without_details()).order_by(Machine.name).limit(MAX_MACHINES + 1)
            )
        ).scalars()
    )
    return machines[:MAX_MACHINES], len(machines) > MAX_MACHINES


def segments(line: str, text: str) -> list[tuple[str, bool]]:
    """`line` cut into (part, whether it matched), for highlighting."""
    if not text:
        return [(line, False)]
    flags = re.IGNORECASE if text == text.lower() else re.NOFLAG
    parts = re.split(f"({re.escape(text)})", line, flags=flags)
    return [(part, index % 2 == 1) for index, part in enumerate(parts) if part]
