"""What needs attention: every open problem of the fleet in one list, worst
first, the same problem on several machines as one entry with the action
that deals with it. Read by the Dashboard's "Needs attention" section, the
Health page and `GET /api/v1/attention`; nothing here is stored.

Where the entries come from:

- each machine's health problems (`app.services.machine_health`): warnings
  and critical ones that are not snoozed. These already cover updates,
  reboots, disks, containers, backups and unreachable machines;
- endpoint checks that are down, and certificates and domains about to
  expire
  (`app.services.endpoint_checks`), unless acknowledged;
- debcontrol itself: a failed automatic backup or a failed upkeep of the
  configuration backups, background jobs that crashed, and forwarded
  addresses believed from anyone (`app.services.proxy_trust`) — only for an
  account with `settings.view`.

An action is offered only to an account whose permissions allow it; every
other one is a link to the page that explains the problem.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.app_settings import AppSettings
from app.db.models.background_problem import BackgroundProblem
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import Machine
from app.db.models.role import Permission
from app.db.models.user import User
from app.i18n import DEFAULT_LOCALE_CODE, get_locale, translate
from app.services import acknowledgements, machine_health, proxy_trust
from app.services.access_scope import allowed_group_ids
from app.services.machine_health import Finding, HealthView

# How many entries the Dashboard shows before "show all".
DASHBOARD_LIMIT = 8
PAGE_SIZE = 50
# How many machines one entry lists by name; the rest is only counted.
MAX_LISTED = 200
MAX_GROUP_LENGTH = 100


@dataclass(frozen=True)
class Action:
    """The one thing offered next to an entry. `post` = a form (with
    `fields`) asked about first (`confirm`, an i18n key), else a link."""

    label: str
    url: str
    post: bool = False
    fields: tuple[tuple[str, str], ...] = ()
    confirm: str | None = None


@dataclass(frozen=True)
class Target:
    """One machine (or check) an entry is about, with its own wording."""

    name: str
    url: str
    message: str
    params: dict[str, Any] = field(default_factory=dict)
    machine_id: uuid.UUID | None = None
    check_id: uuid.UUID | None = None
    # `Finding.key`, for snoozing just this one.
    key: str | None = None


@dataclass
class Entry:
    group: str
    severity: str
    category: str
    # i18n keys: the problem in general, used once several share the entry.
    title: str
    targets: list[Target]
    action: Action | None = None

    @property
    def machine_count(self) -> int:
        return len({t.machine_id or t.check_id or t.name for t in self.targets})

    @property
    def single(self) -> Target | None:
        return self.targets[0] if len(self.targets) == 1 else None

    @property
    def snoozable(self) -> bool:
        return any(t.machine_id or t.check_id for t in self.targets)


def group_of(finding: Finding) -> str:
    return f"{finding.severity}:{finding.message}"


def _finding_target(machine: Machine, finding: Finding) -> Target:
    base = f"/machines/{machine.id}"
    url = f"{base}/{finding.tab}" if finding.tab else f"{base}#health-panel"
    if finding.message.startswith("container_") and finding.params.get("name"):
        url = f"{base}/docker/containers/{quote(str(finding.params['name']), safe='')}"
    elif finding.message == "host_key_changed":
        url = f"{base}#host-key-panel"
    return Target(
        name=machine.name,
        url=url,
        message=f"health.finding.{finding.message}",
        params=finding.params,
        machine_id=machine.id,
        key=finding.key,
    )


# Where the Machines list shows everything one entry is about.
_LIST_LINKS = {
    "security_updates": "/security/updates",
    "reboot_required": "/machines?status=reboot",
    "unreachable": "/machines?status=offline",
    "image_vulnerabilities": "/security/containers",
    "audit_findings": "/security/audit",
    "config_backup_failed": "/backup/machines",
    "config_backup_stale": "/backup/machines",
    "smart_failed": "/disks",
    "disk_wear": "/disks",
    "disk_risk_high": "/disks",
    "disk_risk_elevated": "/disks",
}


def _action_for(message: str, targets: list[Target], user: User) -> Action | None:
    if len({t.machine_id for t in targets}) > 1:
        link = _LIST_LINKS.get(message)
        return Action("attention.action.show_all", link) if link else None
    target = targets[0]
    base = f"/machines/{target.machine_id}"
    if message == "security_updates" and user.has_permission(Permission.ACTION_UPDATES):
        return Action(
            "attention.action.install_security",
            f"{base}/updates",
            post=True,
            fields=(("strategy", "security"),),
            confirm="attention.confirm.install_security",
        )
    if message == "reboot_required" and user.has_permission(Permission.ACTION_POWER):
        # Its own page: the machine's name has to be typed there.
        return Action("attention.action.reboot", f"{base}/power/reboot")
    if message in ("config_backup_failed", "config_backup_stale") and user.has_permission(
        Permission.MACHINE_MANAGE
    ):
        return Action("attention.action.back_up", f"{base}/backup", post=True)
    if message == "unit_failed" and user.has_permission(Permission.ACTION_TERMINAL):
        unit = quote(str(target.params.get("unit") or ""), safe="")
        return Action("attention.action.show_log", f"{base}/logs?source=journal&unit={unit}")
    return Action("attention.action.open", target.url)


def entries_of(machines: Iterable[tuple[Machine, HealthView]], user: User) -> list[Entry]:
    """The machines' problems, grouped by what is wrong."""
    grouped: dict[str, Entry] = {}
    for machine, view in machines:
        for finding in view.active:
            if finding.severity == "info":
                continue
            key = group_of(finding)
            entry = grouped.get(key)
            if entry is None:
                entry = grouped[key] = Entry(
                    group=key,
                    severity=finding.severity,
                    category=finding.category,
                    title=f"attention.problem.{finding.message}",
                    targets=[],
                )
            entry.targets.append(_finding_target(machine, finding))
    for key, entry in grouped.items():
        entry.targets.sort(key=lambda t: t.name.lower())
        entry.action = _action_for(key.partition(":")[2], entry.targets, user)
    return list(grouped.values())


def _check_entry(check: EndpointCheck, user: User, now: datetime) -> Entry | None:
    url = f"/checks/{check.id}"
    if acknowledgements.is_active(check, now):
        return None
    if check.last_ok is False:
        action = (
            Action("attention.action.check_again", f"{url}/run", post=True)
            if user.has_permission(Permission.MACHINE_MANAGE)
            else Action("attention.action.open", url)
        )
        return Entry(
            group=f"check:{check.id}",
            severity="critical",
            category="check",
            title="attention.check_down",
            targets=[
                Target(
                    name=check.name,
                    url=url,
                    message="attention.check_down",
                    params={"error": check.last_error or "?"},
                    check_id=check.id,
                )
            ],
            action=action,
        )
    is_domain = check.kind == "domain"
    expires = check.domain_expires_at if is_domain else check.cert_expires_at
    if expires is None:
        return None
    expires = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
    if expires > now + timedelta(days=check.cert_warn_days):
        return None
    days = (expires - now).days
    # A domain past its date is a failed check, listed above.
    message = (
        "attention.domain_expiring"
        if is_domain
        else "attention.certificate_expired"
        if days < 0
        else "attention.certificate_expiring"
    )
    return Entry(
        group=f"check:{check.id}",
        severity="critical" if days < 7 else "warning",
        category="domain" if is_domain else "certificate",
        title=message,
        targets=[
            Target(
                name=check.name, url=url, message=message, params={"count": days},
                check_id=check.id,
            )
        ],
        action=Action("attention.action.open", url),
    )


async def _check_entries(db: AsyncSession, user: User, now: datetime) -> list[Entry]:
    checks = (
        await db.execute(select(EndpointCheck).where(EndpointCheck.enabled.is_(True)))
    ).scalars()
    return [entry for check in checks if (entry := _check_entry(check, user, now)) is not None]


async def _app_entries(db: AsyncSession) -> list[Entry]:
    """debcontrol's own upkeep."""
    entries: list[Entry] = []

    def add(group: str, title: str, url: str, params: dict[str, Any]) -> None:
        entries.append(
            Entry(
                group=f"app:{group}",
                severity="warning",
                category="app",
                title=title,
                targets=[Target(name="debcontrol", url=url, message=title, params=params)],
                action=Action("attention.action.open", url),
            )
        )

    settings = (await db.execute(select(AppSettings).limit(1))).scalar_one_or_none()
    if settings is not None:
        if settings.auto_backup_enabled and settings.auto_backup_last_error:
            add("backup", "attention.app_backup_failed", "/backup",
                {"error": settings.auto_backup_last_error[:200]})
        if settings.config_backup_maintenance_error:
            add("config_backup", "attention.config_backup_upkeep_failed", "/backup/machines",
                {"error": settings.config_backup_maintenance_error[:200]})
    crashed = (
        await db.execute(
            select(func.count())
            .select_from(BackgroundProblem)
            .where(
                BackgroundProblem.resolved_at.is_(None), BackgroundProblem.machine_id.is_(None)
            )
        )
    ).scalar_one()
    if proxy_trust.find() is not None:
        add("proxy_trust", "attention.proxy_trust", "/health/problems#proxy-trust", {})
    if crashed:
        add("jobs", "attention.jobs_failing", "/health/problems", {"count": crashed})
    return entries


def _rank(entry: Entry) -> tuple[int, int, str]:
    return (-machine_health.rank(entry.severity), -entry.machine_count, entry.group)


async def listing(
    db: AsyncSession,
    user: User,
    *,
    machines: list[tuple[Machine, HealthView]] | None = None,
) -> list[Entry]:
    """Everything that needs attention and that `user` may see, worst
    first. `machines`: `machine_health.worst_machines(limit=0)`, when the
    caller has it already."""
    if not user.has_permission(Permission.MACHINE_VIEW):
        return []
    if machines is None:
        scope = await allowed_group_ids(db, user)
        machines = await machine_health.worst_machines(db, scope, limit=0)
    entries = entries_of(machines, user)
    entries += await _check_entries(db, user, datetime.now(UTC))
    if user.has_permission(Permission.SETTINGS_VIEW):
        entries += await _app_entries(db)
    return sorted(entries, key=_rank)


async def snooze_group(
    db: AsyncSession,
    group: str,
    *,
    group_ids: AbstractSet[uuid.UUID] | None,
    hours: int | None,
    by: str,
    note: str | None,
) -> list[Machine]:
    """Snooze the problem `group` ("warning:reboot_required") on every
    machine that has it now and that `group_ids` allows. The machines it
    was snoozed on; the caller commits."""
    done: list[Machine] = []
    for machine, view in await machine_health.worst_machines(db, group_ids, limit=0):
        keys = [f.key for f in view.active if group_of(f) == group]
        for key in keys:
            await machine_health.snooze(db, machine, key, hours=hours, by=by, note=note)
        if keys:
            done.append(machine)
    return done


# --- Text and the REST API ---------------------------------------------------


def target_text(target: Target, locale_code: str | None = None) -> str:
    locale = get_locale(locale_code or DEFAULT_LOCALE_CODE)
    return translate(locale, target.message, **target.params)


def as_dict(entry: Entry, locale_code: str | None = None) -> dict[str, Any]:
    locale = get_locale(locale_code or DEFAULT_LOCALE_CODE)
    single = entry.single
    return {
        "group": entry.group,
        "severity": entry.severity,
        "category": entry.category,
        "text": target_text(single, locale_code) if single else translate(locale, entry.title),
        "machine_count": len({t.machine_id for t in entry.targets if t.machine_id}),
        "targets": [
            {
                "name": t.name,
                "machine_id": str(t.machine_id) if t.machine_id else None,
                "check_id": str(t.check_id) if t.check_id else None,
                "key": t.key,
                "text": target_text(t, locale_code),
            }
            for t in entry.targets
        ],
    }
