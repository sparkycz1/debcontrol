"""What runs on a machine by itself: systemd timers and cron jobs, with
how each went last (pure; the text comes from `app.ssh.access`).

- A **timer** is "failed" when the unit it starts ended badly, "missed"
  when its time passed and nothing started, or when it is enabled but not
  running.
- **cron** keeps no results. Its journal says when a job started, and that
  it failed only where cron logs that (Debian: `EXTRA_OPTS="-L 5"`). A job
  is "missed" when its time passed, the machine was up and debcontrol has
  the journal for that time, and nothing started. A job never seen to run
  stays "unknown": its lines may not be there for other reasons.
- Scripts in `/etc/cron.daily` and the like are listed without a state.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from croniter import croniter

from app.ssh.access import NO_ACCESS, READ_OK, Clock

PROBLEM_STATES = ("failed", "missed")
# How late a job may start before it counts as missed.
GRACE = timedelta(minutes=15)
MAX_JOBS = 500

_ALIASES = {
    "@hourly": "0 * * * *",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0",
    "@monthly": "0 0 1 * *",
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
}
_FIELDS = re.compile(r"((?:[\d*A-Za-z,/~-]+\s+){4}[\d*A-Za-z,/~-]+)\s+(.+)")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*=")
_LOG = re.compile(r"(\d{9,11}\.\d{1,6}) \S+ (?:CRON|crond?)\[(\d+)\]: \((\S+)\) (.*)", re.DOTALL)
_LOG_CMD = re.compile(r"CMD \((.*)\)")
_LOG_FAILED = re.compile(r"error \(grandchild #(\d+) failed with exit status (\d+)\)")


@dataclass(frozen=True)
class CronRun:
    at: datetime
    user: str
    command: str
    # The exit status when cron logged a failure.
    failed: int | None


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _time(text: str) -> datetime | None:
    """`systemctl show`'s "Wed 2026-12-23 12:00:00 UTC"."""
    parts = text.split()
    if len(parts) != 4 or parts[3] != "UTC":
        return None
    try:
        return datetime.fromisoformat(f"{parts[1]}T{parts[2]}+00:00")
    except ValueError:
        return None


def _units(lines: list[str]) -> list[dict[str, str]]:
    """`systemctl show` output: one block per unit. A property given more
    than once (TimersCalendar) is joined."""
    units: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in [*lines, ""]:
        name, found, value = line.partition("=")
        if not line.strip():
            if current:
                units.append(current)
            current = {}
        elif found:
            current[name] = f"{current[name]}\n{value}" if name in current else value
    return units


def _timer_schedule(unit: dict[str, str]) -> str:
    found = re.findall(r"OnCalendar=([^;}]+)", unit.get("TimersCalendar", ""))
    found += [
        f"{name[2:-4]} {value.strip()}"
        for name, value in re.findall(
            r"(On[A-Za-z]+USec)=([^;}]+)", unit.get("TimersMonotonic", "")
        )
    ]
    return ", ".join(part.strip() for part in found)[:200]


def parse_timers(
    timer_lines: list[str], unit_lines: list[str], now: datetime
) -> list[dict[str, Any]]:
    started = {u.get("Id", ""): u for u in _units(unit_lines)}
    jobs = []
    for timer in _units(timer_lines):
        name = timer.get("Id", "")
        if not name.endswith(".timer"):
            continue
        unit = started.get(timer.get("Unit", ""), {})
        next_at = _time(timer.get("NextElapseUSecRealtime", ""))
        last_at = _time(timer.get("LastTriggerUSec", ""))
        enabled = timer.get("UnitFileState", "") in ("enabled", "enabled-runtime")
        active = timer.get("ActiveState") == "active"
        running = unit.get("ActiveState") in ("activating", "active", "reloading")
        result = unit.get("Result", "success")
        state, detail = "ok", None
        if not active and (not enabled or timer.get("ConditionResult") == "no"):
            state = "off"
        elif result not in ("success", "exec-condition"):
            state = "failed"
            code = unit.get("ExecMainStatus", "0")
            detail = f"{result} ({code})" if code not in ("", "0") else result
        elif not active:
            state, detail = "missed", "timer_stopped"
        elif running:
            state = "running"
        elif next_at is not None and next_at < now - GRACE:
            state = "missed"
        elif last_at is None:
            state = "unknown"
        jobs.append(
            {
                "key": f"timer:{name}",
                "kind": "timer",
                "name": name,
                "description": timer.get("Description", "")[:200],
                "command": timer.get("Unit", "")[:200],
                "user": None,
                "schedule": _timer_schedule(timer),
                "source": None,
                "next_at": _iso(next_at),
                "last_at": _iso(last_at),
                "state": state,
                "detail": detail,
            }
        )
    return jobs


# --- cron --------------------------------------------------------------------


def program_of(command: str) -> str:
    """What a command line runs, without its arguments: those may hold
    passwords, and only an account with a terminal gets to see them.
    `test -x /a && /b --c` runs `b`."""
    for clause in re.split(r"&&|\|\||;", command):
        words = clause.replace("(", " ").replace("{", " ").split()
        while words and (_VARIABLE.match(words[0]) or words[0] in ("if", "then", "exec", "nice")):
            words.pop(0)
        if not words or words[0] in ("test", "[", "[[", "cd", "export", "command", "!", "sleep"):
            continue
        return words[0].rsplit("/", 1)[-1][:80] or "cron"
    return "cron"


def _entry(source: str, line: str, user: str | None) -> tuple[str, str, str] | None:
    """`(schedule, user, command)` of one crontab line. `user` is None for
    a system crontab, whose lines name the account themselves."""
    line = line.strip()
    if not line or line.startswith("#") or _VARIABLE.match(line):
        return None
    if line.startswith("@"):
        schedule, _blank, rest = line.partition(" ") if " " in line else line.partition("\t")
        rest = rest.strip()
    else:
        match = _FIELDS.fullmatch(line)
        if match is None:
            return None
        schedule, rest = " ".join(match[1].split()), match[2].strip()
    if user is None:
        parts = rest.split(None, 1)
        if len(parts) != 2:
            return None
        user, rest = parts
    return schedule, user, rest


def parse_cron(
    system_lines: list[str], crontab_lines: list[str]
) -> list[dict[str, Any]]:
    """Every cron job, without its state (`judge_cron`)."""
    jobs: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(source: str, schedule: str, user: str, command: str, kind: str = "cron") -> None:
        text = f"{source}\n{schedule}\n{user}\n{command}"
        key = f"{kind}:{hashlib.sha256(text.encode()).hexdigest()[:24]}"
        if key in seen or len(jobs) >= MAX_JOBS:
            return
        seen.add(key)
        jobs.append(
            {
                "key": key,
                "kind": kind,
                "name": program_of(command),
                "description": None,
                "command": command[:1000],
                "user": user,
                "schedule": schedule,
                "source": source,
                "next_at": None,
                "last_at": None,
                "state": "unknown",
                "detail": None,
            }
        )

    for line in system_lines:
        if line.startswith("@@SCRIPT@@ "):
            _mark, period, path = line.split(" ", 2)
            add(path.rsplit("/", 1)[0], f"@{period}", "root", path, kind="script")
            continue
        path, found, text = line.partition(":")
        entry = _entry(path, text, None) if found else None
        if entry is not None:
            add(path, *entry)
    for line in crontab_lines:
        if line in (NO_ACCESS, READ_OK):
            continue
        line = line.removeprefix("@@OWN@@")
        path, found, text = line.partition(":")
        user = path.rsplit("/", 1)[-1]
        entry = _entry(path, text, user) if found and user else None
        if entry is not None:
            add(f"crontab {user}", *entry)
    return jobs


def parse_cron_log(lines: list[str]) -> tuple[list[CronRun], float | None]:
    """`(runs, until)`: every job cron started, oldest first, and the
    newest line's time."""
    started: list[tuple[str, datetime, str, str]] = []
    failed: dict[str, int] = {}
    until: float | None = None
    for line in lines:
        match = _LOG.fullmatch(line)
        if match is None:
            continue
        stamp = float(match[1])
        until = stamp if until is None else max(until, stamp)
        if found := _LOG_CMD.fullmatch(match[4]):
            started.append((match[2], datetime.fromtimestamp(stamp, UTC), match[3], found[1]))
        elif found := _LOG_FAILED.fullmatch(match[4]):
            failed[found[1]] = int(found[2])
    return [CronRun(at, user, cmd, failed.get(pid)) for pid, at, user, cmd in started], until


def _times(schedule: str, clock: Clock) -> tuple[datetime, datetime] | None:
    """When the job was last due (with `GRACE` to start) and when it runs
    next. None for `@reboot`, `@every_minute` and what isn't a schedule."""
    expression = _ALIASES.get(schedule.lower(), schedule)
    if expression.startswith("@") or not croniter.is_valid(expression):
        return None
    local = clock.now.astimezone(clock.zone)
    try:
        due = croniter(expression, local - GRACE).get_prev(datetime)
        following = croniter(expression, local).get_next(datetime)
    except ValueError:  # Never fires: 31 February.
        return None
    return due.astimezone(UTC), following.astimezone(UTC)


def _same_command(job: str, logged: str) -> bool:
    """cron logs the command up to an unescaped `%` and cuts a long one."""
    wanted = re.split(r"(?<!\\)%", job, maxsplit=1)[0].strip()
    logged = logged.strip()
    return logged == wanted or (len(logged) >= 200 and wanted.startswith(logged[:200]))


def judge_cron(
    jobs: list[dict[str, Any]],
    runs: list[CronRun],
    previous: dict[str, dict[str, Any]],
    clock: Clock,
    covered_from: datetime | None,
) -> None:
    """Fill in `last_at`, `next_at` and `state` of the cron jobs.
    `previous` holds the last reading's jobs by key; `covered_from` is
    since when debcontrol has cron's journal without a gap (None: it can't
    be read)."""
    for job in jobs:
        if job["kind"] != "cron":
            continue
        before = previous.get(job["key"], {})
        last_at = before.get("last_at")
        state = before.get("state") if before.get("state") == "failed" else None
        detail = before.get("detail") if state else None
        for run in runs:
            if run.user == job["user"] and _same_command(job["command"], run.command):
                last_at = run.at.isoformat()
                state = "failed" if run.failed is not None else "ok"
                detail = f"exit-code ({run.failed})" if run.failed is not None else None
        job["last_at"] = last_at
        times = _times(job["schedule"], clock)
        if times is not None:
            due, next_at = times
            job["next_at"] = next_at.isoformat()
            if (
                last_at is not None
                and covered_from is not None
                and due > covered_from
                and (clock.boot is None or due > clock.boot + timedelta(minutes=5))
                and datetime.fromisoformat(last_at) < due - timedelta(minutes=1)
            ):
                state, detail = "missed", None
        job["state"] = state or ("ok" if last_at else "unknown")
        job["detail"] = detail


def new_problems(
    previous: list[dict[str, Any]] | None, current: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Jobs that are failed or missed now and were not at the last
    reading. Nothing on the first reading."""
    if previous is None:
        return []
    before = {job["key"]: job["state"] for job in previous}
    return [
        job
        for job in current
        if job["state"] in PROBLEM_STATES and before.get(job["key"]) != job["state"]
    ]
