"""What the background jobs share, and how they are written.

The jobs themselves are in the `*_jobs.py` modules next to this one, one per
area, processed by Celery (broker + result backend in Redis). Every one of
them follows the same two-part shape:

- `async def _do_the_thing(...)` — the real work. This app's logic is async
  all the way down (SQLAlchemy's async sessions, asyncssh), so that is where
  it lives.
- `@celery_app.task(name="...") def do_the_thing(...)` — a thin synchronous
  Celery task that does nothing but `asyncio.run(...)` the coroutine above.
  Celery tasks are synchronous; this is the seam between the two worlds, and
  it is deliberately kept to one line so there is never any logic that only
  exists on the sync side. The periodic read-only SSH collectors (facts,
  packages, services, monitoring, readiness, update and image-update
  checks) use `run_in_worker_loop(...)` instead — one event loop kept for
  the worker process's life, so `app.ssh.pool` can keep one SSH connection
  per machine open between checks rather than logging in again each time
  (see `app.tasks.runner`).

Task names are given explicitly and are a stable contract — see
`app.tasks.celery_app`'s module docstring. Many are still called
`app.tasks.jobs.<name>`, after the one module they all used to be in: a
message already waiting in the queue during an upgrade, and the history on
Health → Problems, know a task by that name.

DB sessions are always opened as `db_session.AsyncSessionLocal(...)` through
the module, never via a `from app.db.session import AsyncSessionLocal`
binding: each forked Celery worker child rebuilds that factory after the fork
(again, see `app.tasks.celery_app`), and a name captured at import time would
keep pointing at the parent's connection pool.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.machine import Machine
from app.ssh.credentials import resolve_machine_credential

# Keep stored update output from growing unreasonably large for a very
# chatty apt run — keep the tail, since that's where errors/summaries land.
MAX_STORED_OUTPUT_CHARS = 200_000

# How long a one-shot `run_remote_ssh_command` may run for, on top of the
# connect timeout.
SSH_COMMAND_EXTRA_SECONDS = 60

# Celery's own hard per-task wall-clock kill switches — a process-safety
# ceiling, evaluated once at import time (a `@celery_app.task(time_limit=
# ...)` argument has to be a plain value, not something read from the
# database on each run). Deliberately NOT the operator-facing timeout: that
# is `AppSettings.ssh_connect_timeout`/`.update_timeout_seconds`
# (app/db/models/app_settings.py), read fresh from the database inside
# every task body, so changing it in Settings → Monitoring takes
# effect on the very next run with no restart needed. These two constants
# only answer "how long before Celery kills a task that's still running
# far past any sane configured value" — sized comfortably above the
# maximum each of those two settings can be set to (see that route's own
# validation), never tightened just because an admin configured a shorter
# timeout.
SSH_TASK_TIME_LIMIT_SECONDS = 600
# The nightly clean-ups and the GeoIP download: work whose length
# grows with the history kept, not with one machine's answer.
MAINTENANCE_TASK_TIME_LIMIT_SECONDS = 60 * 60
UPDATE_TASK_TIME_LIMIT_SECONDS = 4 * 60 * 60 + 600  # 4.5 hours


def due_machines[M](
    machines: list[M],
    *,
    last_checked_at: Callable[[M], datetime | None],
    override_seconds: Callable[[M], int | None],
    global_default_seconds: int,
    now: datetime,
) -> list[M]:
    """Filters a sweep's candidate machines down to the ones actually due,
    honoring each machine's own interval override (see `Machine.
    reachability_check_interval_seconds`/`facts_refresh_interval_seconds`)
    on top of the sweep's fixed Celery Beat tick rate. A machine never
    checked yet is always due.

    Generic over `_M` (rather than fixed to `Machine`) purely so
    `tests/test_due_machines.py` can exercise the interval math against a
    plain dataclass, no DB/ORM involved."""
    due: list[M] = []
    for machine in machines:
        last = last_checked_at(machine)
        if last is None:
            due.append(machine)
            continue
        effective_seconds = override_seconds(machine) or global_default_seconds
        if (now - last).total_seconds() >= effective_seconds:
            due.append(machine)
    return due


def as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def machine_and_secret(
    session: AsyncSession, machine_id: str
) -> tuple[Machine, str | None] | str:
    """The machine and its credential, or why there's nothing to connect to."""
    machine = await session.get(Machine, uuid.UUID(machine_id))
    if machine is None:
        return "Machine not found."
    if not machine.host_key_fingerprint:
        return "No pinned host key fingerprint yet."
    return machine, await resolve_machine_credential(machine, session)


def truncate_output(output: str) -> str:
    if len(output) <= MAX_STORED_OUTPUT_CHARS:
        return output
    return "[... output truncated ...]\n" + output[-MAX_STORED_OUTPUT_CHARS:]
