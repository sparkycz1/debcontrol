"""What went wrong in the background: why, since when, how often.

Each periodic collector (facts, packages, services, readiness, update
check, monitoring sample) reports its outcome through `track`: a failure
opens (or bumps) a `BackgroundProblem` for that machine and source, the
next success closes it. A Celery task that crashes outright is recorded
by `record_task_failure` (the worker's `task_failure` signal). The
**Health → Problems** page and `GET /api/v1/background-problems` list
them; closed ones are purged after `RETENTION_DAYS`.

Recording never raises: a broken bookkeeping write must not cost the job
it is reporting on.
"""

from __future__ import annotations

import functools
import logging
import uuid
from collections.abc import Callable, Coroutine, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import session as db_session
from app.db.models.background_problem import RETENTION_DAYS, BackgroundProblem
from app.db.models.machine import Machine

logger = logging.getLogger(__name__)

SOURCES = (
    "facts", "packages", "services", "readiness", "updates", "monitoring", "monitoring_slow",
    "access",
)
KINDS = ("timeout", "connection", "auth", "host_key", "error", "csp")
# A Content-Security-Policy violation a browser reported
# (`app.web.routes.csp_report`): source `csp:<directive>`, no machine.
# Nothing "succeeds" to close one, so it closes by itself once the browser
# has stopped reporting it for `CSP_QUIET_DAYS`.
CSP_SOURCE_PREFIX = "csp:"
CSP_QUIET_DAYS = 7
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
        .values(resolved_at=now or datetime.now(UTC))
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
            await record(db, machine_id, f"task:{task_name}", message)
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


@dataclass
class ProblemRow:
    problem: BackgroundProblem
    machine_name: str | None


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
    elif machine_ids is not None:
        scope = BackgroundProblem.machine_id.in_(machine_ids) if machine_ids else None
        if include_fleet:
            query = query.where(
                or_(scope, BackgroundProblem.machine_id.is_(None))
                if scope is not None
                else BackgroundProblem.machine_id.is_(None)
            )
        elif scope is not None:
            query = query.where(scope)
        else:
            return []
    elif not include_fleet:
        query = query.where(BackgroundProblem.machine_id.is_not(None))
    query = query.order_by(
        BackgroundProblem.resolved_at.is_not(None), BackgroundProblem.last_at.desc()
    ).limit(limit)
    return [ProblemRow(p, name) for p, name in (await db.execute(query)).all()]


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
        "open": p.resolved_at is None,
    }


async def purge(db: AsyncSession, now: datetime | None = None) -> int:
    """Close CSP reports nobody has sent for `CSP_QUIET_DAYS`, then delete
    problems closed more than `RETENTION_DAYS` ago. Commits."""
    now = now or datetime.now(UTC)
    await db.execute(
        update(BackgroundProblem)
        .where(
            BackgroundProblem.source.startswith(CSP_SOURCE_PREFIX),
            BackgroundProblem.resolved_at.is_(None),
            BackgroundProblem.last_at < now - timedelta(days=CSP_QUIET_DAYS),
        )
        .values(resolved_at=now)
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
