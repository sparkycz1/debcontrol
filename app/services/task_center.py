"""Everything debcontrol is doing for you, in one list: system updates,
Docker jobs, tune-ups, configuration backups, security audits, runbooks and
scheduled tasks — running, waiting, finished and failed, each with the page
that shows its output. Read by the **Tasks** page (the icon in the top bar)
and `GET /api/v1/tasks`; nothing here is stored, each kind keeps its own
history.

Only what the account may open anyway: tasks of machines it can see,
runbooks with `runbook.run` or `action.terminal`, scheduled tasks with
`scheduling.view`.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Row, Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.config_backup import ConfigBackupRun
from app.db.models.docker import DockerJob
from app.db.models.machine import Machine
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus
from app.db.models.role import Permission
from app.db.models.runbook import RunbookRun, RunbookRunStatus
from app.db.models.scheduled_task import ScheduledTask
from app.db.models.scheduled_task_run import ScheduledTaskRun, ScheduledTaskRunStatus
from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus
from app.db.models.tune_up import TuneUpRun
from app.db.models.user import User
from app.services.access_scope import allowed_group_ids

VIEWS = ("active", "failed", "all")
KINDS = ("update", "docker", "tune_up", "config_backup", "audit", "runbook", "schedule")
# How far back the finished ones go, and how many one answer lists.
SINCE = timedelta(days=7)
LIMIT = 200

# What each kind calls its states -> the five shown here.
_STATES = {
    "pending": "waiting",
    "running": "running",
    "succeeded": "done",
    "partial": "done",
    "skipped": "done",
    "failed": "failed",
    "blocked": "failed",
    "cancelled": "cancelled",
}
_ORDER = {"running": 0, "waiting": 1}


@dataclass(frozen=True)
class Task:
    kind: str
    id: uuid.UUID
    state: str
    # What exactly: a Docker job's kind, an update's strategy ("" = just the kind).
    detail: str
    # What it acts on besides the machine: a container, a runbook's name.
    target: str
    machine_id: uuid.UUID | None
    machine_name: str | None
    started_by: str | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    url: str

    @property
    def seconds(self) -> float | None:
        """How long it took, or has been running."""
        if self.started_at is None:
            return None
        return max(0.0, ((self.finished_at or datetime.now(UTC)) - self.started_at).total_seconds())

    def as_dict(self) -> dict[str, Any]:
        def iso(value: datetime | None) -> str | None:
            return value.isoformat() if value else None

        return {
            "kind": self.kind,
            "id": str(self.id),
            "state": self.state,
            "detail": self.detail,
            "target": self.target,
            "machine_id": str(self.machine_id) if self.machine_id else None,
            "machine_name": self.machine_name,
            "started_by": self.started_by,
            "error": self.error,
            "created_at": iso(self.created_at),
            "started_at": iso(self.started_at),
            "finished_at": iso(self.finished_at),
            "url": self.url,
        }


@dataclass(frozen=True)
class _Source:
    kind: str
    model: Any
    # The model's own values for the views `active` and `failed`.
    active: tuple[Any, ...]
    failed: tuple[Any, ...]
    # Columns besides the ones every kind has: detail, target, started_by, batch.
    extra: dict[str, Any]
    url: Callable[[Row[Any]], str]

    def query(self, *columns: Any) -> Select[Any]:
        return (
            select(*columns)
            .select_from(self.model)
            .join(Machine, Machine.id == self.model.machine_id)
        )


_TEXT_STATES = (("pending", "running"), ("failed",))

_SOURCES = (
    _Source(
        "update",
        MachineUpdateRun,
        (UpdateRunStatus.PENDING, UpdateRunStatus.RUNNING),
        (UpdateRunStatus.FAILED,),
        {"detail": MachineUpdateRun.strategy},
        lambda r: f"/machines/{r.machine_id}/updates/{r.id}",
    ),
    _Source(
        "docker",
        DockerJob,
        ("pending", "running"),
        ("failed", "blocked"),
        {
            "detail": DockerJob.kind,
            "target": DockerJob.target,
            "started_by": DockerJob.started_by,
        },
        lambda r: f"/machines/{r.machine_id}/docker/jobs/{r.id}",
    ),
    _Source(
        "tune_up",
        TuneUpRun,
        *_TEXT_STATES,
        {"started_by": TuneUpRun.started_by, "batch": TuneUpRun.batch_id},
        lambda r: f"/health/tune-up/{r.batch}",
    ),
    _Source(
        "config_backup",
        ConfigBackupRun,
        *_TEXT_STATES,
        {"started_by": ConfigBackupRun.started_by},
        lambda r: f"/machines/{r.machine_id}/backup",
    ),
    _Source(
        "audit",
        SecurityAudit,
        (SecurityAuditStatus.PENDING, SecurityAuditStatus.RUNNING),
        (SecurityAuditStatus.FAILED,),
        {"started_by": SecurityAudit.started_by},
        lambda r: f"/machines/{r.machine_id}/security",
    ),
    _Source(
        "runbook",
        RunbookRun,
        (RunbookRunStatus.PENDING, RunbookRunStatus.RUNNING),
        (RunbookRunStatus.FAILED,),
        {
            "target": RunbookRun.runbook_name,
            "started_by": RunbookRun.started_by,
            "batch": RunbookRun.batch_id,
        },
        lambda r: f"/runbooks/runs/{r.batch}",
    ),
)


def sees_runbooks(user: User) -> bool:
    return user.has_permission(Permission.RUNBOOK_RUN) or user.has_permission(
        Permission.ACTION_TERMINAL
    )


def _aware(value: datetime | None) -> datetime | None:
    return value if value is None or value.tzinfo else value.replace(tzinfo=UTC)


def _text(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _task(source: _Source, row: Row[Any]) -> Task:
    values = row._mapping
    created = _aware(values["created_at"])
    assert created is not None
    return Task(
        kind=source.kind,
        id=values["id"],
        state=_STATES.get(_text(values["status"]), "running"),
        detail=_text(values.get("detail")),
        target=_text(values.get("target")),
        machine_id=values["machine_id"],
        machine_name=values["machine_name"],
        started_by=values.get("started_by"),
        error=values["error"],
        created_at=created,
        started_at=_aware(values["started_at"]),
        finished_at=_aware(values["finished_at"]),
        url=source.url(row),
    )


async def _of_source(
    db: AsyncSession, source: _Source, view: str, scope: Collection[uuid.UUID] | None, limit: int
) -> list[Task]:
    model = source.model
    query = (
        source.query(
            model.id,
            model.status,
            model.machine_id,
            Machine.name.label("machine_name"),
            model.error,
            model.created_at,
            model.started_at,
            model.finished_at,
            *(column.label(name) for name, column in source.extra.items()),
        )
        # An open one older than this was lost, not still waiting.
        .where(model.created_at >= datetime.now(UTC) - SINCE)
        .order_by(model.created_at.desc())
        .limit(limit)
    )
    if view != "all":
        query = query.where(model.status.in_(source.active if view == "active" else source.failed))
    if scope is not None:
        query = query.where(Machine.group_id.in_(scope))
    return [_task(source, row) for row in (await db.execute(query)).all()]


async def _schedules(db: AsyncSession, user: User, view: str, limit: int) -> list[Task]:
    """Firings of scheduled tasks. They are recorded when they end, so none
    is ever running: what one started is listed as its own task."""
    from app.scheduling.targets import task_within_scope

    query = (
        select(ScheduledTaskRun)
        .options(
            selectinload(ScheduledTaskRun.scheduled_task).selectinload(
                ScheduledTask.target_machine
            ),
            selectinload(ScheduledTaskRun.scheduled_task).selectinload(ScheduledTask.target_group),
        )
        .where(ScheduledTaskRun.created_at >= datetime.now(UTC) - SINCE)
        .order_by(ScheduledTaskRun.created_at.desc())
        .limit(limit)
    )
    if view == "failed":
        query = query.where(ScheduledTaskRun.status == ScheduledTaskRunStatus.FAILED)
    visible: dict[uuid.UUID, bool] = {}
    tasks: list[Task] = []
    for run in (await db.scalars(query)).all():
        schedule = run.scheduled_task
        if schedule.id not in visible:
            visible[schedule.id] = await task_within_scope(db, user, schedule)
        if not visible[schedule.id]:
            continue
        failed = run.status == ScheduledTaskRunStatus.FAILED
        created = _aware(run.created_at)
        assert created is not None
        tasks.append(
            Task(
                kind="schedule",
                id=run.id,
                state="failed" if failed else "done",
                detail="",
                target=schedule.name,
                machine_id=None,
                machine_name=None,
                started_by=None,
                error=run.summary[:1024] if failed else None,
                created_at=created,
                started_at=_aware(run.started_at),
                finished_at=_aware(run.finished_at),
                url=f"/scheduling/{schedule.id}/history",
            )
        )
    return tasks


async def listing(
    db: AsyncSession,
    user: User,
    view: str = "active",
    *,
    kind: str | None = None,
    limit: int = LIMIT,
) -> list[Task]:
    """`active`: running first, then waiting; `failed` and `all`: the last
    seven days, newest first."""
    if not user.has_permission(Permission.MACHINE_VIEW):
        return []
    scope = await allowed_group_ids(db, user)
    tasks: list[Task] = []
    for source in _SOURCES:
        if (kind and source.kind != kind) or (source.kind == "runbook" and not sees_runbooks(user)):
            continue
        tasks += await _of_source(db, source, view, scope, limit)
    if (
        view != "active"
        and kind in (None, "schedule")
        and user.has_permission(Permission.SCHEDULING_VIEW)
    ):
        tasks += await _schedules(db, user, view, limit)
    tasks.sort(key=lambda task: task.created_at, reverse=True)
    if view == "active":
        tasks.sort(key=lambda task: _ORDER.get(task.state, 2))
    return tasks[:limit]


async def active_count(
    db: AsyncSession, scope: Collection[uuid.UUID] | None, *, runbooks: bool
) -> int:
    """How many are running or waiting, for the number on the icon."""
    counts = []
    for source in _SOURCES:
        if source.kind == "runbook" and not runbooks:
            continue
        query = source.query(func.count()).where(
            source.model.status.in_(source.active),
            source.model.created_at >= datetime.now(UTC) - SINCE,
        )
        if scope is not None:
            query = query.where(Machine.group_id.in_(scope))
        counts.append(query.scalar_subquery())
    row = (await db.execute(select(*counts))).one()
    return sum(int(value) for value in row)
