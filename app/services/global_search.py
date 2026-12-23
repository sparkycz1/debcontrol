"""One search box for the whole app (the header's search field, `/search`,
`GET /api/v1/search`).

Looks for the query in the names (and a few other identifying fields) of
machines (and their addresses), machine groups, disks (model, serial
number), Docker containers (name, image) and stacks, Proxmox guests (name,
VMID, IP addresses), endpoint checks, scheduled tasks, runbooks,
notification rules, users and settings (`app.services.settings_index`),
and returns links to them, grouped by kind.
First come **actions** (`ACTIONS`): "add a machine", "run a tune-up",
"new scheduled task"... — each a link to the page where that is done
(never the deed itself: a GET never changes anything), offered only to
an account with the permission the action needs. They are what the
command palette (Ctrl+K, `static/js/command-palette.js`) lists first. Each kind is
searched only for an account that could open its list page anyway — the
same permission — and machines and groups are scope-filtered exactly like
their own lists (`app.services.access_scope`), so the search never shows
something the account could not otherwise see.

A plain `ILIKE '%q%'` per kind, a handful of rows each: fine at the fleet
sizes this app targets, and nothing to keep in sync with the data.
Containers, stacks and guests live in JSON columns of the machine they run
on: the database first narrows the machines to those whose JSON contains
the text at all (a cast to text and `ILIKE`), then Python picks the
matching entries out of just those.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from sqlalchemy import String, cast, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models.disk import Disk
from app.db.models.docker import DockerStack
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.notification_rule import NotificationRule
from app.db.models.role import Permission
from app.db.models.runbook import Runbook
from app.db.models.scheduled_task import ScheduledTask
from app.db.models.user import User
from app.i18n import get_locale, translate
from app.services.access_scope import groups_visible_to, machines_visible_to
from app.services.disk_history import visible_disks_query
from app.services.settings_index import find as find_settings
from app.services.settings_index import plain
from app.web.machine_search import machine_search_clause

MIN_QUERY_LENGTH = 2
MAX_QUERY_LENGTH = 100
PER_KIND_LIMIT = 8


@dataclass(frozen=True)
class SearchHit:
    label: str
    detail: str
    href: str


@dataclass
class SearchGroup:
    # "machines", "groups", ... — also the i18n key suffix (`search.kind.*`).
    kind: str
    hits: list[SearchHit] = field(default_factory=list)
    # More matched than are shown; `more_href` is the kind's own filtered
    # list when it has one.
    has_more: bool = False
    more_href: str | None = None


@dataclass(frozen=True)
class Action:
    # `search.action.<key>` is its label, `search.action.<key>_detail` the
    # line under it; `words` are more English words it is found by.
    key: str
    href: str
    # Any one of these is enough; empty = every signed-in account.
    permissions: tuple[Permission, ...]
    words: str = ""


ACTIONS: tuple[Action, ...] = (
    Action("add_machine", "/machines/new", (Permission.MACHINE_MANAGE,), "new create server host"),
    Action("import_machines", "/machines/import", (Permission.MACHINE_MANAGE,), "csv bulk"),
    Action("add_group", "/machine-groups/new", (Permission.GROUP_MANAGE,), "new create"),
    Action("update_fleet", "/machine-groups", (Permission.ACTION_UPDATES,), "upgrade apt all"),
    Action("security_updates", "/security/updates", (Permission.MACHINE_VIEW,), "cve patch"),
    Action("tune_up", "/health/tune-up", (Permission.ACTION_UPDATES,), "komplet maintenance clean"),
    Action("problems", "/health/problems", (Permission.MACHINE_VIEW,), "errors failures"),
    Action("tasks", "/tasks", (Permission.MACHINE_VIEW,), "jobs running queue progress"),
    Action("security_audit", "/security/audit", (Permission.MACHINE_VIEW,), "lynis hardening"),
    Action("ssh_logins", "/security/logins", (Permission.MACHINE_VIEW,), "who signed in failed"),
    Action("ssh_keys", "/security/access", (Permission.MACHINE_VIEW,), "authorized keys sudo"),
    Action("scheduled_jobs", "/health/jobs", (Permission.MACHINE_VIEW,), "timers cron systemd"),
    Action("power", "/health/power", (Permission.MACHINE_VIEW,), "electricity energy kwh cost"),
    Action("log_search", "/logs", (Permission.ACTION_TERMINAL,), "journal grep syslog error"),
    Action("network_scan", "/machines/discover", (Permission.MACHINE_MANAGE,), "subnet find ssh"),
    Action("add_check", "/checks/new", (Permission.MACHINE_MANAGE,), "endpoint http uptime"),
    Action("add_schedule", "/scheduling/new", (Permission.SCHEDULING_MANAGE,), "cron task plan"),
    Action(
        "add_maintenance",
        "/scheduling/maintenance/new",
        (Permission.NOTIFICATION_MANAGE,),
        "window silence mute",
    ),
    Action("add_rule", "/notifications/rules/new", (Permission.NOTIFICATION_MANAGE,), "alert"),
    Action("add_runbook", "/runbooks/new", (Permission.ACTION_TERMINAL,), "script playbook"),
    Action("terminals", "/terminals", (Permission.ACTION_TERMINAL,), "ssh shell console"),
    Action("docker_images", "/docker/images", (Permission.MACHINE_VIEW,), "container image"),
    Action("add_registry", "/docker/registries/new", (Permission.ACTION_TERMINAL,), "docker login"),
    Action("backup_machines", "/backup/machines", (Permission.MACHINE_VIEW,), "restic config"),
    Action("ai_chat", "/ai", (Permission.AI_ACCESS,), "assistant chat llm"),
    Action("add_user", "/users/new", (Permission.USER_MANAGE,), "account person"),
    Action("audit_log", "/audit", (Permission.AUDIT_VIEW,), "history log who"),
    Action("settings", "/settings", (Permission.SETTINGS_VIEW,), "configuration options"),
    Action("account", "/account", (), "profile password language theme totp"),
    Action("api_docs", "/api", (), "rest swagger token"),
)


def actions_for(user: User, query: str) -> list[SearchHit]:
    """The actions `user` may take whose label, description (in the
    account's language or English) or extra words contain `query`."""
    locale = get_locale(user.locale, default=get_settings().default_locale)
    english = get_locale("en")
    hits: list[SearchHit] = []
    for action in ACTIONS:
        if action.permissions and not any(user.has_permission(p) for p in action.permissions):
            continue
        label = translate(locale, f"search.action.{action.key}")
        detail = translate(locale, f"search.action.{action.key}_detail")
        haystack = " ".join(
            (label, detail, translate(english, f"search.action.{action.key}"), action.words)
        )
        if all(word in plain(haystack) for word in plain(query).split()):
            hits.append(SearchHit(label, detail, action.href))
    return hits


def normalize(query: str) -> str:
    return " ".join(query.split())[:MAX_QUERY_LENGTH]


def _like(query: str) -> str:
    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _matches(query: str, *values: Any) -> bool:
    needle = query.lower()
    return any(needle in str(value).lower() for value in values if value is not None)


def _cut(rows: list[SearchHit]) -> tuple[list[SearchHit], bool]:
    return rows[:PER_KIND_LIMIT], len(rows) > PER_KIND_LIMIT


async def search(db: AsyncSession, user: User, query: str) -> list[SearchGroup]:
    """Matches for `query`, one group per kind the account may see, in the
    order of the main navigation. Empty for a query shorter than
    `MIN_QUERY_LENGTH`; groups with no match are left out."""
    query = normalize(query)
    if len(query) < MIN_QUERY_LENGTH:
        return []
    like = _like(query)
    limit = PER_KIND_LIMIT + 1
    groups: list[SearchGroup] = []

    def add(kind: str, hits: list[SearchHit], more_href: str | None = None) -> None:
        shown, has_more = _cut(hits)
        if shown:
            groups.append(SearchGroup(kind, shown, has_more, more_href if has_more else None))

    add("actions", actions_for(user, query))

    if user.has_permission(Permission.MACHINE_VIEW):
        machines = (
            await db.execute(
                (await machines_visible_to(db, user))
                .where(machine_search_clause(query))
                .order_by(Machine.name)
                .limit(limit)
            )
        ).scalars()
        add(
            "machines",
            [SearchHit(m.name, m.ip_address, f"/machines/{m.id}") for m in machines],
            f"/machines?q={quote(query)}",
        )

    if user.has_permission(Permission.GROUP_VIEW):
        machine_groups = (
            await db.execute(
                (await groups_visible_to(db, user))
                .where(MachineGroup.name.ilike(like, escape="\\"))
                .order_by(MachineGroup.name)
                .limit(limit)
            )
        ).scalars()
        add(
            "groups",
            [
                SearchHit(g.name, g.description or "", f"/machine-groups/{g.id}")
                for g in machine_groups
            ],
        )

    if user.has_permission(Permission.MACHINE_VIEW):
        disks = (
            await db.execute(
                (await visible_disks_query(db, user))
                .where(
                    or_(
                        Disk.serial.ilike(like, escape="\\"),
                        Disk.model.ilike(like, escape="\\"),
                    )
                )
                .order_by(Disk.machine_name, Disk.device)
                .limit(limit)
            )
        ).scalars()
        add(
            "disks",
            [
                SearchHit(
                    d.model,
                    " · ".join(x for x in (d.serial, d.machine_name, d.device) if x),
                    f"/disks/{d.id}",
                )
                for d in disks
            ],
        )
        await _docker_and_guests(db, user, query, like, limit, add)

    if user.has_permission(Permission.MACHINE_VIEW):
        checks = (
            await db.execute(
                select(EndpointCheck)
                .where(
                    or_(
                        EndpointCheck.name.ilike(like, escape="\\"),
                        EndpointCheck.target.ilike(like, escape="\\"),
                    )
                )
                .order_by(EndpointCheck.name)
                .limit(limit)
            )
        ).scalars()
        add("checks", [SearchHit(c.name, c.target, f"/checks/{c.id}") for c in checks])

    if user.has_permission(Permission.SCHEDULING_VIEW):
        tasks = (
            await db.execute(
                select(ScheduledTask)
                .where(ScheduledTask.name.ilike(like, escape="\\"))
                .order_by(ScheduledTask.name)
                .limit(limit)
            )
        ).scalars()
        add(
            "scheduled_tasks",
            [SearchHit(t.name, t.cron_expression, f"/scheduling/{t.id}/edit") for t in tasks],
        )

    can_run = user.has_permission(Permission.RUNBOOK_RUN)
    if can_run or user.has_permission(Permission.ACTION_TERMINAL):
        runbooks = (
            await db.execute(
                select(Runbook)
                .where(
                    or_(
                        Runbook.name.ilike(like, escape="\\"),
                        Runbook.description.ilike(like, escape="\\"),
                    )
                )
                .order_by(Runbook.name)
                .limit(limit)
            )
        ).scalars()
        add(
            "runbooks",
            [
                SearchHit(
                    r.name,
                    r.description or "",
                    f"/runbooks/{r.id}/run" if can_run else f"/runbooks/{r.id}/edit",
                )
                for r in runbooks
            ],
        )

    if user.has_permission(Permission.NOTIFICATION_VIEW):
        rules = (
            await db.execute(
                select(NotificationRule)
                .where(NotificationRule.name.ilike(like, escape="\\"))
                .order_by(NotificationRule.name)
                .limit(limit)
            )
        ).scalars()
        add(
            "notification_rules",
            [
                SearchHit(r.name, r.description or "", f"/notifications/rules/{r.id}/edit")
                for r in rules
            ],
        )

    if user.has_permission(Permission.USER_MANAGE):
        users = (
            await db.execute(
                select(User)
                .where(
                    or_(
                        User.username.ilike(like, escape="\\"),
                        User.display_name.ilike(like, escape="\\"),
                        User.email.ilike(like, escape="\\"),
                    )
                )
                .order_by(User.username)
                .limit(limit)
            )
        ).scalars()
        add(
            "users",
            [
                SearchHit(u.username, u.display_name or u.email or "", f"/users/{u.id}/edit")
                for u in users
            ],
        )

    add(
        "settings",
        [SearchHit(f.label, f.place, f.href) for f in find_settings(user, query)],
        f"/settings?q={quote(query)}" if user.has_permission(Permission.SETTINGS_VIEW) else None,
    )

    return groups


async def _docker_and_guests(
    db: AsyncSession,
    user: User,
    query: str,
    like: str,
    limit: int,
    add: Callable[[str, list[SearchHit], str | None], None],
) -> None:
    """Containers, stacks and Proxmox guests (module docstring: JSON on the
    machine, narrowed in the database, picked out here)."""
    visible = await machines_visible_to(db, user)
    containers: list[SearchHit] = []
    projects: dict[tuple[str, str], SearchHit] = {}
    docker_rows = (
        await db.execute(
            visible.with_only_columns(
                Machine.id,
                Machine.name,
                Machine.docker_containers,
                Machine.docker_inventory["projects"].label("projects"),
                maintain_column_froms=True,
            )
            .where(
                Machine.docker_status == "ok",
                or_(
                    cast(Machine.docker_containers, String).ilike(like, escape="\\"),
                    cast(Machine.docker_inventory, String).ilike(like, escape="\\"),
                ),
            )
            .order_by(Machine.name)
        )
    ).all()
    for machine_id, machine_name, machine_containers, machine_projects in docker_rows:
        base = f"/machines/{machine_id}/docker"
        for container in machine_containers or []:
            if not isinstance(container, dict):
                continue
            name = str(container.get("name") or "")
            if name and len(containers) < limit and _matches(query, name, container.get("image")):
                containers.append(
                    SearchHit(
                        name,
                        f"{machine_name} · {container.get('image') or ''}".rstrip(" ·"),
                        f"{base}/containers/{quote(name, safe='')}",
                    )
                )
            project = str(container.get("compose_project") or "")
            if project and _matches(query, project):
                projects.setdefault(
                    (str(machine_id), project),
                    SearchHit(project, machine_name, f"/docker/stacks?q={quote(project)}"),
                )
        for row in machine_projects if isinstance(machine_projects, list) else []:
            project = str((row or {}).get("name") or "") if isinstance(row, dict) else ""
            if project and _matches(query, project):
                projects.setdefault(
                    (str(machine_id), project),
                    SearchHit(project, machine_name, f"/docker/stacks?q={quote(project)}"),
                )
    add("containers", containers, f"/docker/containers?q={quote(query)}")

    # A stack debcontrol manages opens its own page.
    managed = (
        await db.execute(
            select(DockerStack.id, DockerStack.name, Machine.id, Machine.name)
            .join(Machine, Machine.id == DockerStack.machine_id)
            .where(
                DockerStack.machine_id.in_(visible.with_only_columns(Machine.id)),
                DockerStack.name.ilike(like, escape="\\"),
            )
            .order_by(DockerStack.name)
            .limit(limit)
        )
    ).all()
    for stack_id, stack_name, machine_id, machine_name in managed:
        projects[(str(machine_id), stack_name)] = SearchHit(
            stack_name, machine_name, f"/machines/{machine_id}/docker/stacks/{stack_id}"
        )
    add(
        "stacks",
        sorted(projects.values(), key=lambda hit: (hit.label.lower(), hit.detail.lower())),
        f"/docker/stacks?q={quote(query)}",
    )

    guests: list[SearchHit] = []
    seen: set[tuple[int, str]] = set()
    guest_rows = (
        await db.execute(
            visible.with_only_columns(
                Machine.id,
                Machine.name,
                Machine.pve_guests,
                Machine.pve_guest_details,
                maintain_column_froms=True,
            )
            .where(
                Machine.pve_guests.is_not(None),
                or_(
                    cast(Machine.pve_guests, String).ilike(like, escape="\\"),
                    cast(Machine.pve_guest_details, String).ilike(like, escape="\\"),
                ),
            )
            .order_by(Machine.name)
        )
    ).all()
    for host_id, host_name, host_guests, details in guest_rows:
        for guest in host_guests or []:
            if not isinstance(guest, dict) or not isinstance(guest.get("vmid"), int):
                continue
            vmid = guest["vmid"]
            key = (vmid, str(guest.get("node") or host_id))
            # Every node of a cluster reports the same guests: list one.
            if key in seen or len(guests) >= limit:
                continue
            info = (details or {}).get(str(vmid)) if isinstance(details, dict) else None
            ips = [str(ip) for ip in ((info or {}).get("ips") or [])][:4]
            if _matches(query, guest.get("name"), vmid, *ips):
                seen.add(key)
                kind = "VM" if guest.get("type") == "qemu" else "CT"
                guests.append(
                    SearchHit(
                        str(guest.get("name") or vmid),
                        " · ".join([f"{kind} {vmid}", host_name, *ips]),
                        f"/machines/{host_id}/proxmox/guests/{vmid}",
                    )
                )
    add("guests", guests, None)
