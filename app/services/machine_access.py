"""Who gets onto the machines and what runs there on a schedule: takes in
what `app.ssh.access` read, says what is new, and answers the pages and
the REST API.

- **Logins**: every SSH login becomes an `SshLogin`, failed attempts are
  added up per day and address. A login from an address the machine has not
  seen before sends `machine.login_new_address`. debcontrol's own logins
  (its account, its address and its key) are left out.
- **Accounts and keys**: a key or a sudo right that came or went is a
  change in the machine's history (`app.services.config_drift`) with that
  page's notification.
- **Jobs**: a timer or cron job that failed or did not run sends
  `machine.scheduled_job_problem`, once, when it happens.

The first reading of a machine only says how things are: no notification.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.db.models.machine import Machine
from app.db.models.machine_access import (
    MachineAccess,
    SshFailedLogin,
    SshKeyRemoval,
    SshLogin,
)
from app.db.models.notification_rule import NotificationEventType
from app.db.models.ssh_identity import SINGLETON_ID, SSHIdentity
from app.db.models.user import User
from app.services import config_drift
from app.services.access_scope import machines_visible_to
from app.services.config_drift import FieldChange
from app.services.notifications import notify
from app.ssh import access, accounts, logins, timers

# Addresses kept one by one per machine and reading; the rest are added up
# under "".
MAX_FAILED_ADDRESSES = 200
_MAX_USERNAMES = 5
# Lines of a notification.
_MAX_LISTED = 20
# cron logs a failure when the job ends: the journal is read this far back
# again, to have the start the failure belongs to.
_CRON_OVERLAP = timedelta(hours=6)


async def own_fingerprints(db: AsyncSession) -> set[str]:
    """debcontrol's own keys: the one it signs in with, the one prepared
    to replace it, and its certificate authority."""
    identity = await db.get(SSHIdentity, SINGLETON_ID)
    if identity is None:
        return set()
    found = (identity.fingerprint, identity.pending_fingerprint, identity.ca_fingerprint)
    return {fingerprint for fingerprint in found if fingerprint}


def read_from(state: MachineAccess | None) -> tuple[float, float]:
    """From when on (Unix time) sshd's and cron's journal is wanted."""
    if state is None:
        return 0.0, 0.0
    cron = (_aware(state.checked_at) - _CRON_OVERLAP).timestamp() if state.jobs else 0.0
    return state.logins_until or 0.0, cron


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def record(
    db: AsyncSession, machine: Machine, output: str, now: datetime | None = None
) -> None:
    """Store one reading of `machine` and send what is new. Commits."""
    now = now or datetime.now(UTC)
    sections = access.split_sections(output)
    clock = access.Clock(sections["CLOCK"])
    # Locked: a reading started by hand must not take the same lines in
    # that the sweep's is just storing.
    state = await db.get(
        MachineAccess, machine.id, with_for_update=True, populate_existing=True
    )
    if state is None:
        state = MachineAccess(machine_id=machine.id, checked_at=now)
        db.add(state)

    fresh = await _record_logins(db, machine, state, sections["LOGINS"], clock, now)
    changes = _record_accounts(state, sections)
    problems = _record_jobs(state, sections, clock, now)
    state.checked_at = now
    await db.commit()

    if fresh:
        await notify(
            db,
            NotificationEventType.LOGIN_NEW_ADDRESS,
            machine=machine,
            context={
                "addresses": ", ".join(dict.fromkeys(login.address for login in fresh)),
                "details": _listed(
                    f"{login.at:%Y-%m-%d %H:%M} UTC  {login.username}  "
                    f"{login.address}  ({login.method})"
                    for login in fresh
                ),
            },
        )
    await config_drift.record_fact_changes(db, machine, changes, now)
    if problems:
        await notify(
            db,
            NotificationEventType.SCHEDULED_JOB_PROBLEM,
            machine=machine,
            context={
                "jobs": ", ".join(job["name"] for job in problems[:_MAX_LISTED]),
                "details": _listed(_describe_job(job) for job in problems),
            },
        )


def _listed(lines: Iterable[str]) -> str:
    rows = list(lines)
    shown = rows[:_MAX_LISTED]
    if len(rows) > _MAX_LISTED:
        shown.append(f"… (+{len(rows) - _MAX_LISTED})")
    return "\n".join(shown)


def _describe_job(job: dict[str, Any]) -> str:
    who = f", {job['user']}" if job.get("user") else ""
    detail = job.get("detail")
    why = f": {detail}" if detail and detail != "timer_stopped" else ""
    if detail == "timer_stopped":
        why = ": the timer is not running"
    return f"{job['name']} ({job['schedule'] or job['kind']}{who}) {job['state']}{why}"


# --- Logins ------------------------------------------------------------------


async def _record_logins(
    db: AsyncSession,
    machine: Machine,
    state: MachineAccess,
    lines: list[str],
    clock: access.Clock,
    now: datetime,
) -> list[SshLogin]:
    """Store the new logins and failed attempts. Returns the logins from an
    address this machine has not seen."""
    state.logins_readable = access.readable(lines)
    log = logins.parse(lines, after=state.logins_until or 0.0)
    # A machine whose clock ran ahead must not hide its logins once the
    # clock is right again.
    limit = (clock.now + timedelta(minutes=5)).timestamp()
    if state.logins_until is not None and state.logins_until > limit:
        state.logins_until = clock.now.timestamp()
    if log.until is not None:
        state.logins_until = min(max(log.until, state.logins_until or 0.0), limit)
    first_reading = state.logins_since is None
    if first_reading and state.logins_readable:
        state.logins_since = now

    own = await own_fingerprints(db)
    known = set(
        (
            await db.scalars(
                select(SshLogin.network).where(SshLogin.machine_id == machine.id).distinct()
            )
        ).all()
    )
    fresh: list[SshLogin] = []
    for login in log.logins:
        if (
            login.username == machine.username
            and login.address == clock.own_address
            and (login.key_fingerprint is None or login.key_fingerprint in own)
        ):
            continue
        network = logins.network_of(login.address)
        row = SshLogin(
            machine_id=machine.id,
            at=login.at,
            username=login.username,
            address=login.address,
            network=network,
            method=login.method,
            key_fingerprint=login.key_fingerprint,
            new_address=not first_reading and network not in known,
        )
        known.add(network)
        db.add(row)
        if row.new_address:
            fresh.append(row)
    await _record_failures(db, machine, log.failures)
    return fresh


async def _record_failures(
    db: AsyncSession, machine: Machine, failures: list[logins.Failures]
) -> None:
    if not failures:
        return
    days: dict[tuple[date, str], logins.Failures] = {}
    for index, failure in enumerate(failures):
        address = failure.address if index < MAX_FAILED_ADDRESSES else ""
        entry = days.setdefault(
            (failure.last_at.date(), address), logins.Failures(address)
        )
        entry.count += failure.count
        entry.last_at = max(entry.last_at, failure.last_at)
        entry.usernames.update(failure.usernames)
    rows = {
        (row.day, row.address): row
        for row in (
            await db.scalars(
                select(SshFailedLogin).where(
                    SshFailedLogin.machine_id == machine.id,
                    SshFailedLogin.day.in_({day for day, _address in days}),
                    SshFailedLogin.address.in_({address for _day, address in days}),
                )
            )
        ).all()
    }
    for (day, address), entry in days.items():
        names = [name for name, _count in entry.usernames.most_common(_MAX_USERNAMES)]
        row = rows.get((day, address))
        if row is None:
            db.add(
                SshFailedLogin(
                    machine_id=machine.id,
                    day=day,
                    address=address,
                    count=entry.count,
                    last_at=entry.last_at,
                    usernames=names,
                )
            )
        else:
            row.count += entry.count
            row.last_at = max(_aware(row.last_at), entry.last_at)
            row.usernames = list(dict.fromkeys([*names, *(row.usernames or [])]))[:_MAX_USERNAMES]


# --- Accounts ----------------------------------------------------------------


def _keys_of(rows: list[dict[str, Any]]) -> dict[str, str]:
    """`{"account fingerprint": "account: comment type SHA256:..."}`."""
    return {
        f"{account['name']} {key['fingerprint']}": (
            f"{account['name']}: {key['comment'] or '—'} ({key['type']} {key['fingerprint']})"
        )
        for account in rows
        for key in account["keys"]
    }


def _sudo_by_rule(rows: list[dict[str, Any]]) -> dict[str, str | None]:
    return {
        account["name"]: account["sudo"]
        for account in rows
        if account["uid"] != 0 and not account["sudo_group"]
    }


def account_changes(
    before: list[dict[str, Any]] | None, after: list[dict[str, Any]]
) -> list[FieldChange]:
    """Keys and sudo rights that came or went. Members of the sudo group
    are followed with the facts already (`admin_users`): only what a
    sudoers line gives beside that is said here."""
    if before is None:
        return []
    changes = []
    old_keys, new_keys = _keys_of(before), _keys_of(after)
    gone = [text for name, text in old_keys.items() if name not in new_keys]
    came = [text for name, text in new_keys.items() if name not in old_keys]
    if gone or came:
        changes.append(FieldChange("ssh_keys", _listed(gone) or None, _listed(came) or None))
    old_sudo = _sudo_by_rule(before)
    new_sudo = _sudo_by_rule(after)
    lost = [f"{n} ({s})" for n, s in old_sudo.items() if s and new_sudo.get(n) != s]
    got = [f"{n} ({s})" for n, s in new_sudo.items() if s and old_sudo.get(n) != s]
    if lost or got:
        changes.append(FieldChange("sudo_rights", _listed(lost) or None, _listed(got) or None))
    return changes


def _record_accounts(state: MachineAccess, sections: dict[str, list[str]]) -> list[FieldChange]:
    found, complete = accounts.parse(sections)
    if not found:
        return []  # Nothing could be read: keep what is known.
    # Reading more (or less) than last time is not a change on the machine.
    comparable = state.accounts is not None and state.accounts_complete == complete
    changes = account_changes(state.accounts, found) if comparable else []
    state.accounts = found
    state.accounts_complete = complete
    return changes


# --- Timers and cron ---------------------------------------------------------


def _record_jobs(
    state: MachineAccess, sections: dict[str, list[str]], clock: access.Clock, now: datetime
) -> list[dict[str, Any]]:
    found = timers.parse_timers(sections["TIMERS"], sections["TIMERUNITS"], clock.now)
    cron = timers.parse_cron(sections["CRON"], sections["CRONTABS"])
    runs, _until = timers.parse_cron_log(sections["CRONLOG"])
    state.cron_readable = access.readable(sections["CRONLOG"])
    if not state.cron_readable:
        state.cron_covered_from = None
    elif (
        state.cron_covered_from is None
        or now - _aware(state.checked_at) > access.CRON_WINDOW - timedelta(minutes=5)
    ):
        state.cron_covered_from = clock.now - access.CRON_WINDOW
    previous = state.jobs
    timers.judge_cron(
        cron,
        runs,
        {job["key"]: job for job in previous or []},
        clock,
        _aware(state.cron_covered_from) if state.cron_covered_from else None,
    )
    jobs = found + cron
    state.jobs = jobs
    return timers.new_problems(previous, jobs)


# --- Reading -----------------------------------------------------------------


async def _visible_ids(
    db: AsyncSession, user: User, machine_id: uuid.UUID | None
) -> Any:
    query = (await machines_visible_to(db, user)).with_only_columns(Machine.id)
    return query.where(Machine.id == machine_id) if machine_id else query


@dataclass(frozen=True)
class LoginRow:
    login: SshLogin
    machine_name: str


def _like(text: str) -> str:
    escaped = text.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


async def list_logins(
    db: AsyncSession,
    user: User,
    *,
    since: datetime,
    machine_id: uuid.UUID | None = None,
    query: str = "",
    new_only: bool = False,
    limit: int = 200,
) -> tuple[list[LoginRow], bool]:
    """`(rows, more)`: SSH logins newest first, on machines `user` sees."""
    wanted = (
        select(SshLogin, Machine.name)
        .join(Machine, Machine.id == SshLogin.machine_id)
        .where(
            SshLogin.at >= since,
            SshLogin.machine_id.in_(await _visible_ids(db, user, machine_id)),
        )
        .order_by(SshLogin.at.desc(), SshLogin.id.desc())
        .limit(limit + 1)
    )
    if new_only:
        wanted = wanted.where(SshLogin.new_address)
    if query.strip():
        text = _like(query)
        wanted = wanted.where(
            or_(
                SshLogin.username.ilike(text, escape="\\"),
                SshLogin.address.ilike(text, escape="\\"),
                Machine.name.ilike(text, escape="\\"),
                SshLogin.key_fingerprint == query.strip(),
            )
        )
    rows = [LoginRow(login, name) for login, name in (await db.execute(wanted)).all()]
    return rows[:limit], len(rows) > limit


@dataclass
class FailedRow:
    machine_id: uuid.UUID
    machine_name: str
    count: int
    addresses: int
    last_at: datetime
    # The addresses with the most attempts: (address, count).
    top: list[tuple[str, int]] = field(default_factory=list)


_TOP_ADDRESSES = 3


async def list_failed(
    db: AsyncSession, user: User, *, since: datetime, machine_id: uuid.UUID | None = None
) -> list[FailedRow]:
    """Failed attempts per machine since that day, most first."""
    by_address = (
        select(
            SshFailedLogin.machine_id.label("machine_id"),
            SshFailedLogin.address.label("address"),
            func.sum(SshFailedLogin.count).label("attempts"),
            func.max(SshFailedLogin.last_at).label("last_at"),
        )
        .where(
            SshFailedLogin.day >= since.date(),
            SshFailedLogin.machine_id.in_(await _visible_ids(db, user, machine_id)),
        )
        .group_by(SshFailedLogin.machine_id, SshFailedLogin.address)
        .subquery()
    )
    rank = (
        func.row_number()
        .over(partition_by=by_address.c.machine_id, order_by=by_address.c.attempts.desc())
        .label("rank")
    )
    machine = by_address.c.machine_id
    ranked = select(
        by_address,
        rank,
        func.sum(by_address.c.attempts).over(partition_by=machine).label("total"),
        func.count().over(partition_by=machine).label("addresses"),
        func.max(by_address.c.last_at).over(partition_by=machine).label("latest"),
    ).subquery()
    result = await db.execute(
        select(ranked, Machine.name)
        .join(Machine, Machine.id == ranked.c.machine_id)
        .where(ranked.c.rank <= _TOP_ADDRESSES)
        .order_by(ranked.c.total.desc(), Machine.name, ranked.c.rank)
    )
    rows: dict[uuid.UUID, FailedRow] = {}
    for row in result.all():
        entry = rows.setdefault(
            row.machine_id,
            FailedRow(row.machine_id, row.name, int(row.total), row.addresses, row.latest),
        )
        if row.address:
            entry.top.append((row.address, int(row.attempts)))
    return list(rows.values())


async def machine_summary(db: AsyncSession, machine_id: uuid.UUID) -> dict[str, Any]:
    """The panel on a machine's Security tab: `machine_id` is one the
    caller may see."""
    state = await db.get(MachineAccess, machine_id)
    since = datetime.now(UTC) - timedelta(days=7)
    failed = await db.scalar(
        select(func.sum(SshFailedLogin.count)).where(
            SshFailedLogin.machine_id == machine_id, SshFailedLogin.day >= since.date()
        )
    )
    recent = await db.scalars(
        select(SshLogin)
        .where(SshLogin.machine_id == machine_id)
        .order_by(SshLogin.at.desc())
        .limit(5)
    )
    rows = (state.accounts if state else None) or []
    jobs = (state.jobs if state else None) or []
    return {
        "state": state,
        "logins": list(recent.all()),
        "failed": int(failed or 0),
        "accounts": len(rows),
        "keys": len({key["fingerprint"] for account in rows for key in account["keys"]}),
        "jobs": len(jobs),
        "job_problems": sum(1 for job in jobs if job["state"] in timers.PROBLEM_STATES),
    }


@dataclass(frozen=True)
class StateRow:
    machine_id: uuid.UUID
    machine_name: str
    state: MachineAccess | None


async def states(
    db: AsyncSession,
    user: User,
    machine_id: uuid.UUID | None = None,
    *,
    want: Literal["accounts", "jobs"] = "accounts",
) -> list[StateRow]:
    """Every machine `user` sees with its last reading, by name. Of the
    two large lists only the one in `want` is loaded; the other raises
    when touched."""
    unwanted = MachineAccess.jobs if want == "accounts" else MachineAccess.accounts
    rows = await db.execute(
        select(Machine.id, Machine.name, MachineAccess)
        .outerjoin(MachineAccess, MachineAccess.machine_id == Machine.id)
        .where(Machine.id.in_(await _visible_ids(db, user, machine_id)))
        .order_by(func.lower(Machine.name))
        .options(defer(unwanted, raiseload=True))
    )
    return [StateRow(*row) for row in rows.all()]


@dataclass
class Place:
    machine_id: uuid.UUID
    machine_name: str
    account: str
    sudo: str | None
    options: bool


@dataclass
class KeyRow:
    fingerprint: str
    type: str
    # The comments it carries, most often the same everywhere.
    comments: list[str]
    # debcontrol's own: never removed from here.
    own: bool
    authority: bool
    places: list[Place] = field(default_factory=list)

    @property
    def machines(self) -> int:
        return len({place.machine_id for place in self.places})


def keys_by_fingerprint(rows: Sequence[StateRow], own: set[str]) -> list[KeyRow]:
    """Every SSH key and where it opens an account; the one in the most
    places first."""
    found: dict[str, KeyRow] = {}
    for row in rows:
        for account in (row.state.accounts if row.state else None) or []:
            for key in account["keys"]:
                entry = found.setdefault(
                    key["fingerprint"],
                    KeyRow(
                        key["fingerprint"], key["type"], [],
                        key["fingerprint"] in own, bool(key["authority"]),
                    ),
                )
                if key["comment"] and key["comment"] not in entry.comments:
                    entry.comments.append(key["comment"])
                entry.places.append(
                    Place(
                        row.machine_id, row.machine_name, account["name"],
                        account["sudo"], bool(key["options"]),
                    )
                )
    return sorted(
        found.values(), key=lambda k: (-len(k.places), (k.comments or ["~"])[0].lower())
    )


@dataclass(frozen=True)
class JobRow:
    machine_id: uuid.UUID
    machine_name: str
    job: dict[str, Any]


_STATE_ORDER = ("failed", "missed", "running", "ok", "unknown", "off")
JOB_FILTERS = ("problem", *_STATE_ORDER)


def list_jobs(rows: Sequence[StateRow], state: str = "", query: str = "") -> list[JobRow]:
    """Timers and cron jobs of `rows`, what is wrong first. `state` is one
    of `JOB_FILTERS`."""
    text = query.strip().lower()
    found = []
    for row in rows:
        for job in (row.state.jobs if row.state else None) or []:
            if state == "problem" and job["state"] not in timers.PROBLEM_STATES:
                continue
            if state not in ("", "problem") and job["state"] != state:
                continue
            if text and not any(
                text in str(value or "").lower()
                for value in (job["name"], job["description"], job["user"], row.machine_name)
            ):
                continue
            found.append(JobRow(row.machine_id, row.machine_name, job))
    return sorted(
        found,
        key=lambda r: (_STATE_ORDER.index(r.job["state"]), r.machine_name.lower(), r.job["name"]),
    )


# --- Taking a key off --------------------------------------------------------


class KeyNotRemovableError(Exception):
    """`reason`: "own" (debcontrol's own key) or "unknown" (no such key on
    the chosen machines)."""

    def __init__(self, reason: str) -> None:
        super().__init__(
            "This is debcontrol's own key: removing it would lock debcontrol out."
            if reason == "own"
            else "None of these machines has that key."
        )
        self.reason = reason


async def request_key_removal(
    db: AsyncSession, user: User, fingerprint: str, machine_ids: set[uuid.UUID] | None
) -> list[SshKeyRemoval]:
    """One `SshKeyRemoval` per machine (all that have the key when
    `machine_ids` is None) that `user` sees and that has it. Commits; the
    caller starts `app.tasks.access.remove_ssh_key` for each."""
    if fingerprint in await own_fingerprints(db):
        raise KeyNotRemovableError("own")
    keys = keys_by_fingerprint(await states(db, user), set())
    key = next((k for k in keys if k.fingerprint == fingerprint), None)
    chosen = {
        place.machine_id
        for place in (key.places if key else [])
        if machine_ids is None or place.machine_id in machine_ids
    }
    if key is None or not chosen:
        raise KeyNotRemovableError("unknown")
    now = datetime.now(UTC)
    removals = [
        SshKeyRemoval(
            fingerprint=fingerprint,
            comment=key.comments[0] if key.comments else None,
            machine_id=machine_id,
            requested_by=user.username,
            requested_at=now,
            status="pending",
        )
        for machine_id in chosen
    ]
    db.add_all(removals)
    await db.commit()
    return removals


@dataclass(frozen=True)
class RemovalRow:
    removal: SshKeyRemoval
    machine_name: str


async def list_removals(
    db: AsyncSession, user: User, fingerprint: str = "", limit: int = 200
) -> list[RemovalRow]:
    query = (
        select(SshKeyRemoval, Machine.name)
        .join(Machine, Machine.id == SshKeyRemoval.machine_id)
        .where(SshKeyRemoval.machine_id.in_(await _visible_ids(db, user, None)))
        .order_by(SshKeyRemoval.requested_at.desc(), Machine.name)
        .limit(limit)
    )
    if fingerprint:
        query = query.where(SshKeyRemoval.fingerprint == fingerprint)
    return [RemovalRow(removal, name) for removal, name in (await db.execute(query)).all()]


async def purge(db: AsyncSession, retention_days: int | None, now: datetime) -> int:
    """Delete logins and failed attempts past the retention. Commits."""
    if not retention_days:
        return 0
    cutoff = now - timedelta(days=retention_days)
    deleted = 0
    for statement in (
        delete(SshLogin).where(SshLogin.at < cutoff),
        delete(SshFailedLogin).where(SshFailedLogin.day < cutoff.date()),
    ):
        result = await db.execute(statement)
        deleted += int(getattr(result, "rowcount", 0) or 0)
    await db.commit()
    return deleted
