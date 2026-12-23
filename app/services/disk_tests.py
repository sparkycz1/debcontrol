"""S.M.A.R.T. self-tests: a disk checks itself, debcontrol starts the test
and puts the result in the disk's history.

- Regular tests are off until **Settings → Checks & retention → Disks**
  says every how many days (`AppSettings.disk_test_short_days`,
  `disk_test_long_days`). A test can be started by hand at any time.
- `next_due` picks at most one disk per machine at a time: a long test
  reads the whole disk for hours, and a pool must not have all its disks
  busy at once.
- The disk works on by itself. Its test log comes with the facts
  (`app.ssh.smart`), and `finish` reads the result from there: "passed",
  "failed" (critical, sent as a disk warning) or "aborted".
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from app.db.models.app_settings import AppSettings
from app.db.models.disk import Disk

KINDS = ("short", "long")
# A test without a result after this long never brought one.
_GIVE_UP = {"short": timedelta(days=1), "long": timedelta(days=5)}
# A disk (or smartctl) that refused is asked again this much later.
RETRY_REFUSED = timedelta(days=30)

Finding = tuple[str, str, dict[str, Any]]


def _at(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value)) if value else None
    except ValueError:
        return None
    if moment is None:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _head(latest: dict[str, Any] | None) -> list[Any]:
    """What tells the newest entry of the disk's test log from the next."""
    log = ((latest or {}).get("self_test") or {}).get("log") or []
    return [len(log), log[0]] if log else [0, None]


def intervals(settings: AppSettings) -> dict[str, timedelta]:
    """The regular tests that are on, the long one first: it covers what
    the short one does."""
    days = {"long": settings.disk_test_long_days, "short": settings.disk_test_short_days}
    return {kind: timedelta(days=n) for kind, n in days.items() if n}


def due_kind(disk: Disk, every: dict[str, timedelta], now: datetime) -> str | None:
    """Which regular test `disk` should start now."""
    tests = disk.tests or {}
    latest = disk.latest or {}
    test_log = latest.get("self_test")
    if tests.get("pending") or latest.get("missing") or not disk.device:
        return None
    if test_log is None or test_log.get("running"):
        return None
    refused = _at(tests.get("refused_at"))
    if refused is not None and now - refused < RETRY_REFUSED:
        return None
    for kind, interval in every.items():
        last = _at(tests.get(f"{kind}_at"))
        if kind == "short":
            # A long test counts for the short one too.
            others = [t for t in (last, _at(tests.get("long_at"))) if t]
            last = max(others) if others else None
        # An hour of slack: the sweep is hourly, and a weekly test should
        # not move an hour later every week.
        if last is None or now - last >= interval - timedelta(hours=1):
            return kind
    return None


def next_due(
    disks: Iterable[Disk], every: dict[str, timedelta], now: datetime
) -> list[tuple[Disk, str]]:
    """At most one `(disk, kind)` per machine, none where a disk is being
    tested; the disk whose last test is the oldest goes first."""
    by_machine: dict[Any, list[Disk]] = {}
    for disk in disks:
        by_machine.setdefault(disk.machine_id, []).append(disk)
    found = []
    for group in by_machine.values():
        if any(
            (d.tests or {}).get("pending")
            or ((d.latest or {}).get("self_test") or {}).get("running")
            for d in group
        ):
            continue
        never = datetime.min.replace(tzinfo=UTC)
        group.sort(
            key=lambda d: max(_at((d.tests or {}).get(f"{kind}_at")) or never for kind in KINDS)
        )
        for disk in group:
            kind = due_kind(disk, every, now)
            if kind is not None:
                found.append((disk, kind))
                break
    return found


def started(disk: Disk, kind: str, by: str | None, now: datetime) -> None:
    tests = {k: v for k, v in (disk.tests or {}).items() if not k.startswith("refused")}
    disk.tests = {
        **tests,
        f"{kind}_at": now.isoformat(),
        "pending": {
            "kind": kind,
            "started_at": now.isoformat(),
            "by": by,
            "before": _head(disk.latest),
        },
    }


def refused(disk: Disk, reason: str, now: datetime) -> None:
    disk.tests = {
        **(disk.tests or {}), "refused_at": now.isoformat(), "refused": reason[:500]
    }


def not_started(disk: Disk, reason: str) -> None:
    """The machine did not answer, say: shown, but a regular test does not
    wait `RETRY_REFUSED` because of it."""
    disk.tests = {**(disk.tests or {}), "refused": reason[:500]}


def finish(disk: Disk, current: dict[str, Any], now: datetime) -> list[Finding]:
    """Compare a new reading with the test under way: `(kind, severity,
    detail)` of the disk event when it is done."""
    tests = disk.tests or {}
    pending = tests.get("pending")
    if not pending:
        return []
    kind = str(pending.get("kind"))
    reading = current.get("self_test") or {}
    log = reading.get("log") or []
    if not reading.get("running") and log and _head(current) != pending.get("before"):
        entry = next((row for row in log if row.get("kind") == kind), log[0])
        status = str(entry.get("status"))
    elif now - (_at(pending.get("started_at")) or now) > _GIVE_UP.get(kind, _GIVE_UP["long"]):
        status = "no_result"
    else:
        return []
    disk.tests = {
        **{k: v for k, v in tests.items() if k != "pending"},
        "last": {"kind": kind, "status": status, "at": now.isoformat()},
    }
    severity = "critical" if status == "failed" else "info"
    return [(f"test_{status}", severity, {"test": kind})]


VIEW_DEFAULTS: dict[str, Any] = {
    "pending": None, "short_at": None, "long_at": None, "last": None,
    "refused_at": None, "refused": None,
}


def view(disk: Disk) -> dict[str, Any]:
    """`Disk.tests` for the page and the API, with the disk's own word on a
    running test."""
    reading = (disk.latest or {}).get("self_test") or {}
    pending = (disk.tests or {}).get("pending")
    return {
        **VIEW_DEFAULTS,
        **(disk.tests or {}),
        "pending": {k: v for k, v in pending.items() if k != "before"} if pending else None,
        "supported": bool((disk.latest or {}).get("self_test")),
        "running": bool(reading.get("running")),
        "remaining_percent": reading.get("remaining_percent"),
        "log": reading.get("log") or [],
    }
