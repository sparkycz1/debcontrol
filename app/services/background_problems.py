"""What went wrong in the background: why, since when, how often.

Each periodic collector (facts, packages, services, readiness, update
check, monitoring sample) reports its outcome through `track`: a failure
opens (or bumps) a `BackgroundProblem` for that machine and source, the
next success closes it. A Celery task that crashes outright is recorded
by `record_task_failure` (the worker's `task_failure` signal) and closed by
`note_task_success` when the same task next finishes (`task_success`).

Not everything gets a next success: a job is not started again, a machine
is no longer watched, a browser stops reporting. So a problem that has not
happened again for `QUIET_DAYS` closes by itself (`purge`, once a day), and
a person can close one by hand (`close`). Closing only tidies up: a problem
that is still there opens again the next time it happens.

The **Health → Problems** page and `GET /api/v1/background-problems` list
them; closed ones are purged after `RETENTION_DAYS`.

Recording never raises: a broken bookkeeping write must not cost the job
it is reporting on.
"""

from __future__ import annotations

import functools
import logging
import re
import time
import uuid
from collections.abc import Callable, Coroutine, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import session as db_session
from app.db.models.background_problem import (
    CLOSED_MANUAL,
    CLOSED_QUIET,
    CLOSED_SUCCESS,
    QUIET_DAYS,
    RETENTION_DAYS,
    BackgroundProblem,
)
from app.db.models.machine import Machine

logger = logging.getLogger(__name__)

SOURCES = (
    "facts", "packages", "services", "readiness", "updates", "monitoring", "monitoring_slow",
    "access",
)
KINDS = ("timeout", "connection", "auth", "host_key", "error", "csp")
# A Content-Security-Policy violation a browser reported
# (`app.web.routes.csp_report`): source `csp:<directive>`, no machine.
# Nothing "succeeds" to close one, only quiet days or a person do.
CSP_SOURCE_PREFIX = "csp:"
TASK_SOURCE_PREFIX = "task:"
# How long a worker process trusts its list of tasks with an open problem.
# A task that crashed in another process less than this ago may miss one
# success; the one after it closes the problem.
_OPEN_TASKS_TTL_SECONDS = 60.0
_DRIVER_CLASS = re.compile(r"\(sqlalchemy\.dialects\.[\w.]+\) ")
# Not a breakage: a machine that was never set up for SSH yet.
_NOT_A_PROBLEM = ("no pinned host key", "machine not found")


def classify(message: str) -> str:
    """The kind of failure, from its message."""
    text = message.lower()
    if "did not finish in time" in text or "timed out" in text or "timeout" in text:
        return "timeout"
    if "host key" in text:
        return "host_key"
    if "auth" in text or "permission denied" in text or "password" in text:
        return "auth"
    if (
        "connect" in text
        or "refused" in text
        or "unreachable" in text
        or "no route" in text
        or "reset by peer" in text
    ):
        return "connection"
    return "error"


async def record(
    db: AsyncSession,
    machine_id: uuid.UUID | None,
    source: str,
    message: str,
    now: datetime | None = None,
    *,
    kind: str | None = None,
) -> None:
    """Open or bump the problem for (machine, source). Commits. `kind`
    defaults to what `classify` reads from the message."""
    now = now or datetime.now(UTC)
    message = (message or "Unknown error.").strip()[:1000] or "Unknown error."
    query = select(BackgroundProblem).where(
        BackgroundProblem.source == source[:128],
        BackgroundProblem.resolved_at.is_(None),
        BackgroundProblem.machine_id == machine_id
        if machine_id is not None
        else BackgroundProblem.machine_id.is_(None),
    )
    problem = (await db.execute(query.limit(1))).scalar_one_or_none()
    if problem is None:
        db.add(
            BackgroundProblem(
                machine_id=machine_id,
                source=source[:128],
                kind=kind or classify(message),
                message=message,
                count=1,
                first_at=now,
                last_at=now,
            )
        )
    else:
        problem.count = (problem.count or 0) + 1
        problem.last_at = now
        problem.message = message
        problem.kind = kind or classify(message)
    await db.commit()


async def resolve(
    db: AsyncSession, machine_id: uuid.UUID, source: str, now: datetime | None = None
) -> None:
    """Close the open problem for (machine, source), if any. Commits only
    when there was one (the partial index makes the usual "none" cheap)."""
    result = await db.execute(
        update(BackgroundProblem)
        .where(
            BackgroundProblem.machine_id == machine_id,
            BackgroundProblem.source == source,
            BackgroundProblem.resolved_at.is_(None),
        )
        .values(resolved_at=now or datetime.now(UTC), closed_by=CLOSED_SUCCESS)
        .execution_options(synchronize_session=False)
    )
    if getattr(result, "rowcount", 0):
        await db.commit()
    else:
        await db.rollback()


async def note(machine_id: str, source: str, outcome: dict[str, Any] | BaseException) -> None:
    """Open, bump or close the problem for (machine, source) from one
    outcome, in a session of its own. Never raises."""
    try:
        mid = uuid.UUID(machine_id)
    except ValueError, TypeError:
        return
    try:
        async with db_session.AsyncSessionLocal() as db:
            if isinstance(outcome, BaseException):
                await record(db, mid, source, str(outcome) or type(outcome).__name__)
            elif outcome.get("ok"):
                await resolve(db, mid, source)
            else:
                message = str(outcome.get("error") or "")
                if any(skip in message.lower() for skip in _NOT_A_PROBLEM):
                    return
                if await db.get(Machine, mid) is None:
                    return
                await record(db, mid, source, message)
    except Exception:
        logger.warning("Could not record the %s outcome for %s", source, machine_id, exc_info=True)


type _Outcome = Coroutine[Any, Any, dict[str, Any]]


def track[**P](source: str) -> Callable[[Callable[P, _Outcome]], Callable[P, _Outcome]]:
    """Decorate a collector `async def _x(machine_id: str, ...) -> {"ok": ...}`
    so its outcome opens or closes the machine's problem for `source`."""

    def wrap(
        func: Callable[P, _Outcome],
    ) -> Callable[P, _Outcome]:
        @functools.wraps(func)
        async def inner(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any]:
            machine_id = str(args[0] if args else kwargs.get("machine_id", ""))
            try:
                outcome = await func(*args, **kwargs)
            except Exception as exc:
                await note(machine_id, source, exc)
                raise
            if isinstance(outcome, dict):
                await note(machine_id, source, outcome)
            return outcome

        return inner

    return wrap


def _machine_of(args: Iterable[Any], kwargs: dict[str, Any]) -> uuid.UUID | None:
    for value in [*args, kwargs.get("machine_id")]:
        if isinstance(value, uuid.UUID):
            return value
        if isinstance(value, str) and len(value) == 36:
            try:
                return uuid.UUID(value)
            except ValueError:
                continue
    return None


def _task_source(task_name: str) -> str:
    return f"{TASK_SOURCE_PREFIX}{task_name}"[:128]


@dataclass
class _OpenTasks:
    """The `task:` sources with an open problem, as this worker process last
    read them, so a task that succeeds (thousands an hour) costs no query."""

    sources: frozenset[str] = frozenset()
    read_at: float | None = None

    def fresh(self) -> bool:
        return (
            self.read_at is not None
            and time.monotonic() - self.read_at < _OPEN_TASKS_TTL_SECONDS
        )


_open_tasks = _OpenTasks()


def may_close(task_name: str) -> bool:
    """Whether a success of this task is worth a look at the database: its
    list of open problems is old, or has this task on it."""
    return not _open_tasks.fresh() or _task_source(task_name) in _open_tasks.sources


async def note_task_success(
    task_name: str, args: Iterable[Any], kwargs: dict[str, Any]
) -> None:
    """A Celery task finished: close what its earlier crash opened, for the
    same machine, or the one of no machine. Never raises."""
    source = _task_source(task_name)
    try:
        async with db_session.AsyncSessionLocal() as db:
            machine_id = _machine_of(args, kwargs)
            await db.execute(
                update(BackgroundProblem)
                .where(
                    BackgroundProblem.source == source,
                    BackgroundProblem.resolved_at.is_(None),
                    or_(
                        BackgroundProblem.machine_id.is_(None),
                        BackgroundProblem.machine_id == machine_id,
                    )
                    if machine_id is not None
                    else BackgroundProblem.machine_id.is_(None),
                )
                .values(resolved_at=datetime.now(UTC), closed_by=CLOSED_SUCCESS)
                .execution_options(synchronize_session=False)
            )
            await db.commit()
            still_open = await db.execute(
                select(BackgroundProblem.source)
                .where(
                    BackgroundProblem.resolved_at.is_(None),
                    BackgroundProblem.source.startswith(TASK_SOURCE_PREFIX),
                )
                .distinct()
            )
            _open_tasks.sources = frozenset(still_open.scalars())
            _open_tasks.read_at = time.monotonic()
    except Exception:
        logger.warning("Could not close the problems of %s", task_name, exc_info=True)


async def record_task_failure(
    task_name: str, exc: BaseException, args: Iterable[Any], kwargs: dict[str, Any]
) -> None:
    """A Celery task that crashed: recorded as `task:<name>`, for its
    machine when its first argument is one."""
    try:
        machine_id = _machine_of(args, kwargs)
        async with db_session.AsyncSessionLocal() as db:
            if machine_id is not None and await db.get(Machine, machine_id) is None:
                machine_id = None
            message = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            await record(db, machine_id, _task_source(task_name), message)
    except Exception:
        logger.warning("Could not record the failure of %s", task_name, exc_info=True)


async def scope_of(db: AsyncSession, user: Any) -> tuple[set[uuid.UUID] | None, bool]:
    """(the machines whose problems `user` may see — None = all; whether the
    ones of no machine, crashed tasks, are shown: `settings.view`)."""
    from app.db.models.permission import Permission
    from app.services.access_scope import is_restricted, machines_visible_to

    machine_ids: set[uuid.UUID] | None = None
    if await is_restricted(db, user):
        visible = await machines_visible_to(db, user)
        machine_ids = set((await db.execute(visible.with_only_columns(Machine.id))).scalars())
    return machine_ids, bool(user.has_permission(Permission.SETTINGS_VIEW))


async def closable_by(db: AsyncSession, user: Any) -> tuple[set[uuid.UUID] | None, bool]:
    """What `user` may close by hand, in the shape of `scope_of`: the
    problems of machines they see with `machine.manage`, the ones of no
    machine with `settings.manage`."""
    from app.db.models.permission import Permission

    machine_ids, _ = await scope_of(db, user)
    if not user.has_permission(Permission.MACHINE_MANAGE):
        machine_ids = set()
    return machine_ids, bool(user.has_permission(Permission.SETTINGS_MANAGE))


@dataclass
class ProblemRow:
    problem: BackgroundProblem
    machine_name: str | None


def _visible(
    machine_ids: set[uuid.UUID] | None, include_fleet: bool
) -> ColumnElement[bool]:
    """The problems of these machines (None = every machine) and, with
    `include_fleet`, the ones of no machine."""
    of_machines = (
        BackgroundProblem.machine_id.is_not(None)
        if machine_ids is None
        else BackgroundProblem.machine_id.in_(machine_ids)
    )
    return or_(of_machines, BackgroundProblem.machine_id.is_(None)) if include_fleet else (
        of_machines
    )


async def listing(
    db: AsyncSession,
    machine_ids: set[uuid.UUID] | None,
    *,
    include_fleet: bool,
    since: datetime | None = None,
    machine_id: uuid.UUID | None = None,
    limit: int = 500,
) -> list[ProblemRow]:
    """Open problems first (newest first), then the ones closed since
    `since` (default 7 days). `machine_ids` None = every machine;
    `include_fleet`: also the ones of no machine (crashed tasks)."""
    since = since or datetime.now(UTC) - timedelta(days=7)
    query = (
        select(BackgroundProblem, Machine.name)
        .outerjoin(Machine, Machine.id == BackgroundProblem.machine_id)
        .where(
            or_(BackgroundProblem.resolved_at.is_(None), BackgroundProblem.resolved_at >= since)
        )
    )
    if machine_id is not None:
        query = query.where(BackgroundProblem.machine_id == machine_id)
    else:
        query = query.where(_visible(machine_ids, include_fleet))
    query = query.order_by(
        BackgroundProblem.resolved_at.is_not(None), BackgroundProblem.last_at.desc()
    ).limit(limit)
    return [ProblemRow(p, name) for p, name in (await db.execute(query)).all()]


async def close(
    db: AsyncSession,
    machine_ids: set[uuid.UUID] | None,
    *,
    include_fleet: bool,
    problem_id: uuid.UUID | None = None,
    machine_id: uuid.UUID | None = None,
) -> list[ProblemRow]:
    """Close by hand the open problem `problem_id`, the open ones of one
    machine, or every open one within the scope (see `listing`). What was
    closed; the caller commits."""
    query = (
        select(BackgroundProblem, Machine.name)
        .outerjoin(Machine, Machine.id == BackgroundProblem.machine_id)
        .where(BackgroundProblem.resolved_at.is_(None), _visible(machine_ids, include_fleet))
    )
    if problem_id is not None:
        query = query.where(BackgroundProblem.id == problem_id)
    if machine_id is not None:
        query = query.where(BackgroundProblem.machine_id == machine_id)
    rows = [ProblemRow(p, name) for p, name in (await db.execute(query)).all()]
    now = datetime.now(UTC)
    for row in rows:
        row.problem.resolved_at = now
        row.problem.closed_by = CLOSED_MANUAL
    return rows


def close_audit(rows: list[ProblemRow], *, via_api: bool = False) -> dict[str, Any]:
    """The audit entry for `close`: what was closed and where, never the
    messages (they can quote a command's output)."""
    where = sorted({r.machine_name for r in rows if r.machine_name})
    first = rows[0]
    summary = (
        f'Closed the problem "{first.problem.source}"'
        + (f' of "{first.machine_name}"' if first.machine_name else "")
        if len(rows) == 1
        else f"Closed {len(rows)} background problems"
    )
    return {
        "action": "background_problem.close",
        "summary": summary + (" (REST API)" if via_api else ""),
        "target_type": "background_problem",
        "details": {
            "count": len(rows),
            "sources": sorted({r.problem.source for r in rows})[:100],
            "machines": where[:100],
        },
    }


def summary_and_details(message: str) -> tuple[str, str]:
    """What went wrong, and the rest to unfold: SQLAlchemy puts the driver's
    class before the reason and the whole statement after it."""
    head, marker, rest = message.partition("[SQL:")
    if not marker or not head.strip():
        return message, ""
    return _DRIVER_CLASS.sub("", head).strip(), marker + rest


async def open_count(db: AsyncSession, machine_id: uuid.UUID) -> int:
    result = await db.execute(
        select(func.count())
        .select_from(BackgroundProblem)
        .where(
            BackgroundProblem.machine_id == machine_id, BackgroundProblem.resolved_at.is_(None)
        )
    )
    return int(result.scalar_one())


def to_dict(row: ProblemRow) -> dict[str, Any]:
    p = row.problem

    def iso(value: datetime | None) -> str | None:
        if value is None:
            return None
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()

    return {
        "id": str(p.id),
        "machine_id": str(p.machine_id) if p.machine_id else None,
        "machine_name": row.machine_name,
        "source": p.source,
        "kind": p.kind,
        "message": p.message,
        "count": p.count,
        "first_at": iso(p.first_at),
        "last_at": iso(p.last_at),
        "resolved_at": iso(p.resolved_at),
        "closed_by": p.closed_by,
        "open": p.resolved_at is None,
    }


async def purge(db: AsyncSession, now: datetime | None = None) -> int:
    """Close problems that have not happened again for `QUIET_DAYS`, then
    delete the ones closed more than `RETENTION_DAYS` ago. Commits."""
    now = now or datetime.now(UTC)
    await db.execute(
        update(BackgroundProblem)
        .where(
            BackgroundProblem.resolved_at.is_(None),
            BackgroundProblem.last_at < now - timedelta(days=QUIET_DAYS),
        )
        .values(resolved_at=now, closed_by=CLOSED_QUIET)
        .execution_options(synchronize_session=False)
    )
    cutoff = now - timedelta(days=RETENTION_DAYS)
    result = await db.execute(
        delete(BackgroundProblem).where(
            BackgroundProblem.resolved_at.is_not(None), BackgroundProblem.resolved_at < cutoff
        )
    )
    await db.commit()
    return int(getattr(result, "rowcount", 0) or 0)
