"""Celery application: the app's one and only background task queue.

Run (both handled by docker-compose.yml — the `worker` and `beat` services):

    celery -A app.tasks.celery_app worker --loglevel=info --autoscale=10,2
    celery -A app.tasks.celery_app beat   --loglevel=info

Broker *and* result backend are the same Redis instance the rest of the app
already uses (`REDIS_URL`) — the result backend is not optional here: several
HTTP handlers (see `app/web/routes/machines.py`) enqueue a task and then wait
inline for its return value, which only works if results are actually stored.

Two things in here are less obvious than they look; both are load-bearing.


Fork safety: why the DB engine is rebuilt in every worker child
--------------------------------------------------------------
Celery's default worker pool is `prefork`. The parent process imports the
whole application (this module, the task modules, and through them
`app.db.session`) and *then* forks N child processes. `app/db/session.py`
builds its async engine and session factory as module-level singletons at
import time, so without intervention every forked child would inherit the
exact same asyncpg connection pool — the same already-open TCP sockets to
Postgres — as its siblings and its parent.

That is not a "probably fine" situation. Two processes writing into one
socket interleave their protocol frames; one process closing a connection
yanks it out from under another; asyncpg's own per-connection state (prepared
statement cache, transaction status) becomes a lie in the child that did not
create it. The failure mode is not a clean crash either — it looks like
sporadic `InterfaceError`/`InternalClientError`, results delivered for the
wrong query, or a worker that wedges. And it would be invisible here: the
test suite runs against in-memory SQLite in a single process, so nothing
below would ever reproduce it. It only bites a real deployment.

The `worker_process_init` handler below therefore throws away whatever the
child inherited and constructs a fresh engine and session factory *inside*
each child, after the fork. Every job body reaches the factory through the
module (`db_session.AsyncSessionLocal(...)`, never a `from ... import
AsyncSessionLocal` binding captured at import time) precisely so that this
rebind is actually seen.


Explicit task names
-------------------
Every task is registered with an explicit `name=` rather than Celery's
auto-derived "module.function" default. Beat entries, the `.delay()` call
sites, and any task already sitting in Redis all refer to a task by *name*;
if the name were derived from the file layout, moving or renaming a module
would silently orphan queued messages and beat entries instead of failing
loudly. The names happen to match today's dotted paths, but they are now a
stable contract, not a coincidence.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import sys
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from celery import Celery
from celery.schedules import crontab, schedule
from celery.signals import (
    task_failure,
    task_success,
    worker_before_create_process,
    worker_process_init,
    worker_ready,
)
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

import app.db.models  # noqa: F401 — see the comment on `_bootstrap_interval_settings` below.
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger(__name__)

settings = get_settings()
configure_logging(settings.log_level)

# Built-in fallback for the four interval settings below — used only if the
# database isn't reachable yet at process start (e.g. the very first boot,
# before `alembic upgrade head` has run against a brand new Postgres).
# Matches `AppSettings`'s own column defaults (app/db/models/app_settings.py).
_INTERVAL_SETTING_DEFAULTS: dict[str, int] = {
    "reachability_check_interval_seconds": 60,
    "facts_refresh_interval_seconds": 3600,
    "monitoring_interval_seconds": 120,
    "notification_condition_check_interval_seconds": 60,
}


def _bootstrap_interval_settings() -> dict[str, int]:
    """A synchronous-from-the-caller's-perspective read of the four
    Beat-schedule intervals from `AppSettings` — called by
    `current_interval_seconds` at start and then about once a minute, so
    `SettingInterval` schedules follow the Settings page without a restart.

    This module is imported identically by the web app, every Celery
    worker, and Celery Beat (see the task modules' import of `celery_app`)
    — but only Beat's own schedule actually depends on these three values,
    so only the `celery ... beat` process pays for the database round trip
    this needs; every other import (the web app, a worker, `alembic`, the
    test suite collecting `app.main`) gets the built-in defaults
    immediately with no I/O at all, matching this app's "tests never touch
    a real Postgres" contract. Detected via `sys.argv` rather than a
    dedicated environment variable, since that's already exactly how
    Celery itself is told which role to run as.

    Uses its own throwaway engine (`NullPool`, torn down again immediately)
    rather than `app.db.session`'s module-level one: this runs via
    `asyncio.run()` in the *parent* process before any worker child forks
    (see `_init_worker_process`'s own docstring for why a pooled connection
    and `asyncio.run()`'s own fresh event loop each call don't mix), and
    before that module's own engine may even be usable here.

    Falls back to `_INTERVAL_SETTING_DEFAULTS` — never raises — if the
    database isn't reachable yet, so a fresh, not-yet-migrated instance's
    `beat` container still starts instead of crash-looping; the real
    configured values take effect on the next restart once the database is
    up.

    The `import app.db.models` near the top of this module (before this
    function ever runs, since it's called at module import time below) is
    load-bearing, not decorative: SQLAlchemy configures every mapped
    class's relationships the first time *any one* of them is queried, and
    a relationship using a string/forward-reference annotation (every
    relationship in this codebase, `from __future__ import annotations`)
    needs its target class already registered in the shared declarative
    registry at that exact moment. `AppSettings` itself has no
    relationships, but whichever query path actually triggers this — a
    plain `db.get(AppSettings, ...)` below — still configures every mapper
    SQLAlchemy currently knows about, so a not-yet-imported model
    elsewhere in the app could still blow this up with an unrelated-looking
    `InvalidRequestError` on `beat`'s very first boot after adding it, if
    it happened to be imported after this function's own module-level call
    site. Importing the whole `app.db.models` package explicitly here
    guarantees every model is registered first, rather than depending on
    which particular import path happens to pull each one in.
    """
    if "beat" not in sys.argv:
        return dict(_INTERVAL_SETTING_DEFAULTS)

    async def _fetch() -> dict[str, int]:
        from app.core.app_settings import get_or_create_app_settings

        engine = create_async_engine(settings.database_url, poolclass=NullPool, echo=False)
        try:
            session_factory = async_sessionmaker(
                bind=engine, expire_on_commit=False, autoflush=False
            )
            async with session_factory() as db:
                app_settings = await get_or_create_app_settings(db)
                return {
                    key: getattr(app_settings, key) for key in _INTERVAL_SETTING_DEFAULTS
                }
        finally:
            await engine.dispose()

    try:
        return asyncio.run(_fetch())
    except Exception:
        logger.warning(
            "Could not read background-check intervals from the database "
            "(using the built-in defaults for now) — is the database "
            "reachable and migrated yet?",
            exc_info=True,
        )
        return dict(_INTERVAL_SETTING_DEFAULTS)


# How often Beat re-reads the four intervals above from `AppSettings` while
# it runs — a change on the Settings page (or `PATCH /api/v1/settings`)
# reaches the schedule within this long, no restart needed.
_INTERVAL_REFRESH_SECONDS = 60.0
_interval_cache: dict[str, Any] = {"values": None, "read_at": 0.0}


def current_interval_seconds(setting: str) -> int:
    """`setting`'s current value — re-read from the database at most every
    `_INTERVAL_REFRESH_SECONDS` inside the Beat process, the built-in
    default everywhere else (see `_bootstrap_interval_settings`)."""
    now = time.monotonic()
    values = _interval_cache["values"]
    if values is None or now - _interval_cache["read_at"] >= _INTERVAL_REFRESH_SECONDS:
        values = _bootstrap_interval_settings()
        _interval_cache.update(values=values, read_at=now)
    return int(values[setting])


class SettingInterval(schedule):  # type: ignore[misc]  # celery ships untyped
    """A `timedelta` Beat schedule whose length is an `AppSettings` field,
    re-read while Beat runs (`current_interval_seconds`) instead of fixed
    at process start. Beat asks `is_due`/`remaining_estimate` on every tick,
    so refreshing `run_every` there is enough; a shortened interval applies
    from the next tick, a lengthened one delays the next run accordingly."""

    def __init__(self, setting: str) -> None:
        self.setting = setting
        super().__init__(timedelta(seconds=current_interval_seconds(setting)))

    def _refresh(self) -> None:
        self.run_every = timedelta(seconds=current_interval_seconds(self.setting))

    # Celery's `schedstate` (a plain namedtuple, and Celery is untyped).
    def is_due(self, last_run_at: datetime) -> Any:
        self._refresh()
        return super().is_due(last_run_at)

    def remaining_estimate(self, last_run_at: datetime) -> timedelta:
        self._refresh()
        estimate: timedelta = super().remaining_estimate(last_run_at)
        return estimate

    def __reduce__(self) -> tuple[type[SettingInterval], tuple[str]]:
        # Beat's persistent scheduler pickles entries — rebuild from the
        # setting name, not a frozen interval.
        return (self.__class__, (self.setting,))

    def __repr__(self) -> str:
        return f"<SettingInterval {self.setting}: {self.run_every}>"

celery_app = Celery(
    "debcontrol",
    broker=settings.redis_url,
    backend=settings.redis_url,
    # The modules holding @celery_app.task functions. Listed rather than
    # `autodiscover_tasks()`d: naming them means a broken one fails loudly at
    # worker startup instead of quietly registering nothing. A test fails
    # when a module with a task is missing here. The tasks of the `*_jobs`
    # modules are called `app.tasks.jobs.<name>` (see `app.tasks.common`).
    #
    # This MUST stay a lazy `include=` list rather than plain `import`
    # statements at the bottom of this file: those task modules import (via
    # app.services.machine_actions) app.scheduling.builtin_actions, which
    # imports back into them, so importing them here at module-definition
    # time is a circular import. Celery imports these itself, once, when a
    # worker or beat process boots — after this module is fully loaded.
    include=[
        "app.tasks.command_jobs",
        "app.tasks.log_jobs",
        "app.tasks.container_jobs",
        "app.tasks.endpoint_check_jobs",
        "app.tasks.notification_jobs",
        "app.tasks.ssh_access_jobs",
        "app.tasks.onboarding_jobs",
        "app.tasks.reachability_jobs",
        "app.tasks.inventory_jobs",
        "app.tasks.monitoring_jobs",
        "app.tasks.live_jobs",
        "app.tasks.update_run_jobs",
        "app.tasks.update_check_jobs",
        "app.tasks.security_audit_jobs",
        "app.tasks.retention_jobs",
        "app.tasks.app_jobs",
        "app.tasks.ai_jobs",
        "app.tasks.docker_jobs",
        "app.tasks.docker_extras",
        "app.tasks.tune_up",
        "app.tasks.config_backup",
        "app.tasks.baselines",
        "app.tasks.access",
        "app.tasks.disk_tests",
        "app.tasks.log_search",
        "app.tasks.network_scan",
        "app.scheduling.jobs",
    ],
)

celery_app.conf.update(
    # JSON only — never pickle. Task arguments here are plain strings (UUIDs,
    # enum values) by design, and refusing pickle means a compromised Redis
    # can't hand the worker arbitrary objects to deserialize.
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    # The whole app stores and reasons about timestamps in UTC (see the
    # models); the beat schedule below has to agree, or the daily sweeps
    # would drift with the container's TZ setting.
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    # Default per-task wall-clock ceiling. The three apt-driven tasks
    # (run/check/preview update) legitimately run far longer and override
    # this with `time_limit=UPDATE_TIMEOUT_SECONDS` on their own decorator —
    # see app/tasks/common.py.
    task_time_limit=60,
    # One task at a time per child process. Every job here is a single SSH
    # round trip or a single DB sweep; fetching a second one to sit in a
    # child's memory while the first runs would only make a restart lose
    # more work.
    worker_prefetch_multiplier=1,
    # How long a task's result stays in Redis (the result backend) before
    # Celery expires the key. Celery's own default is 1 day — generous for
    # this app's actual usage: most of the fan-out sweep tasks below
    # (refresh_machine_facts/packages, check_machine_updates, one per
    # machine, every FACTS_REFRESH_INTERVAL_SECONDS) are pure fire-and-forget
    # `.delay()` calls that nothing ever reads the result of; only a handful
    # of web routes actually call `.get(timeout=...)` on one, and always
    # within seconds of enqueueing it. At a fleet size in the hundreds/
    # thousands, a full day's worth of these unread results sitting in Redis
    # is pure waste — one hour is more than enough headroom.
    result_expires=3600,
    # Replace a child after N tasks or once a task leaves it above N KiB
    # resident (Celery checks after each task, so a running task is never
    # cut short). Long-lived Python processes that run a fresh
    # `asyncio.run()` and SSH session per task drift upwards through heap
    # fragmentation; recycling keeps a quiet worker small. See
    # `CELERY_WORKER_MAX_TASKS_PER_CHILD`/`..._MAX_MEMORY_PER_CHILD_MB`.
    worker_max_tasks_per_child=settings.celery_worker_max_tasks_per_child or None,
    worker_max_memory_per_child=(settings.celery_worker_max_memory_per_child_mb * 1024) or None,
)

# --- Periodic work (Celery Beat) ---------------------------------------------
#
# The three fleet sweeps run on a configurable interval taken from
# `AppSettings` (app/db/models/app_settings.py — moved here from environment
# variables), which is why they are `timedelta(...)` schedules rather than
# crontabs.
#
# These intervals are `SettingInterval` schedules: Beat re-reads them from
# the database about once a minute (`current_interval_seconds`), so a change
# on the Settings page takes effect without restarting anything. See
# `_bootstrap_interval_settings` for how each read happens and what it
# falls back to if the database isn't reachable yet.
#
# Beat has no persisted "last run" on a fresh start, so each entry fires once
# shortly after startup on its own — which is exactly the behaviour the old
# queue needed a hand-written "kick off the first sweep" hook to get.
celery_app.conf.beat_schedule = {
    "run-due-endpoint-checks": {
        "task": "app.tasks.jobs.run_due_endpoint_checks",
        "schedule": timedelta(seconds=60),
    },
    # Quiet hours ending and daily summaries of notification rules
    # (app.services.notification_digest) — minute-grained like the times.
    "send-due-notification-digests": {
        "task": "app.tasks.jobs.send_due_notification_digests",
        "schedule": crontab(),
    },
    "check-all-machine-image-updates": {
        "task": "app.tasks.jobs.check_all_machine_image_updates",
        # Hourly; each machine is checked once per Settings -> Checks &
        # retention's `docker_image_check_interval_hours` (24 by default).
        "schedule": crontab(minute=30),
    },
    "forecast-all-machine-disks": {
        "task": "app.tasks.jobs.forecast_all_machine_disks",
        "schedule": crontab(minute=20),
    },
    "ping-all-machines": {
        "task": "app.tasks.jobs.ping_all_machines",
        "schedule": SettingInterval("reachability_check_interval_seconds"),
    },
    "refresh-all-machine-facts": {
        "task": "app.tasks.jobs.refresh_all_machine_facts",
        "schedule": SettingInterval("facts_refresh_interval_seconds"),
    },
    "refresh-all-machine-packages": {
        "task": "app.tasks.jobs.refresh_all_machine_packages",
        "schedule": SettingInterval("facts_refresh_interval_seconds"),
    },
    "check-all-machine-updates": {
        "task": "app.tasks.jobs.check_all_machine_updates",
        "schedule": SettingInterval("facts_refresh_interval_seconds"),
    },
    "refresh-all-machine-services": {
        "task": "app.tasks.jobs.refresh_all_machine_services",
        "schedule": SettingInterval("facts_refresh_interval_seconds"),
    },
    # Was on-demand only (right after a host key was first trusted, or an
    # explicit "Re-check"/"Run initial setup" click) — a requirement that
    # got un-set later (ncurses-term removed by `autoremove`, a sudoers
    # grant edited away) would never surface on its own. Same cadence as
    # the other fleet sweeps above; see app.tasks.onboarding_jobs._refresh_all_machine_readiness.
    "refresh-all-machine-readiness": {
        "task": "app.tasks.jobs.refresh_all_machine_readiness",
        "schedule": SettingInterval("facts_refresh_interval_seconds"),
    },
    "monitor-all-machines": {
        "task": "app.tasks.jobs.monitor_all_machines",
        "schedule": SettingInterval("monitoring_interval_seconds"),
    },
    # Re-evaluates every condition-based notification rule (CPU/RAM/disk/
    # facts thresholds — see app.db.models.notification_condition) against
    # the fleet's latest facts/monitoring data. Runs after the sweeps above
    # write their results, so it reads already-fresh rows rather than
    # triggering new SSH work of its own.
    "evaluate-notification-conditions": {
        "task": "app.tasks.jobs.evaluate_notification_conditions",
        "schedule": SettingInterval("notification_condition_check_interval_seconds"),
    },
    # Cron expressions are minute-grained anyway, so a fixed per-minute tick
    # (rather than a configurable interval) is the natural fit for the
    # scheduler.
    "run-due-scheduled-tasks": {
        "task": "app.scheduling.jobs.run_due_scheduled_tasks",
        "schedule": crontab(),
    },
    # Once a day is plenty for a retention sweep — only *how many days to
    # keep* is configurable (Settings page), not this cadence.
    "purge-old-audit-log-entries": {
        "task": "app.tasks.jobs.purge_old_audit_log_entries",
        "schedule": crontab(hour=3, minute=0),
    },
    # Snapshot before purge, both once daily — order between them doesn't
    # matter (a purge only ever removes rows older than the retention window,
    # never today's brand-new one).
    "record-fleet-snapshot": {
        "task": "app.tasks.jobs.record_fleet_snapshot",
        "schedule": crontab(hour=2, minute=0),
    },
    "purge-old-fleet-snapshots": {
        "task": "app.tasks.jobs.purge_old_fleet_snapshots",
        "schedule": crontab(hour=3, minute=5),
    },
    # Update runs whose task stopped (a worker restart, or debcontrol's own
    # host being the one updated) are picked up again: their job carries on
    # on the machine and is read again (`_reconcile_update_runs`).
    # Docker jobs (app.tasks.docker_jobs): resume the ones nobody follows,
    # start the ones nobody started; Git stacks with auto-sync on.
    "reconcile-docker-jobs": {
        "task": "app.tasks.docker_jobs.reconcile_docker_jobs",
        "schedule": timedelta(seconds=60),
    },
    "poll-git-stacks": {
        "task": "app.tasks.docker_jobs.poll_git_stacks",
        "schedule": timedelta(minutes=5),
    },
    # Stacks with the hourly drift check on (app.tasks.docker_extras).
    "check-stack-drift": {
        "task": "app.tasks.docker_extras.check_all_stack_drift",
        "schedule": crontab(minute=50),
    },
    "purge-old-docker-jobs": {
        "task": "app.tasks.docker_jobs.purge_old_docker_jobs",
        "schedule": crontab(hour=3, minute=25),
    },
    # Accepted container vulnerabilities past their date count again.
    "expire-vulnerability-acceptances": {
        "task": "app.tasks.docker_jobs.expire_vulnerability_acceptances",
        "schedule": crontab(minute=40),
    },
    # Configuration backups (app.services.config_backup): retention
    # (`restic forget --prune`) and a check of the repository, once a day;
    # runs a lost worker left open are closed first.
    "config-backup-maintenance": {
        "task": "app.tasks.config_backup.config_backup_maintenance",
        "schedule": crontab(hour=4, minute=30),
    },
    # Who gets onto each machine and what runs there on a schedule
    # (app.services.machine_access).
    "read-all-machine-access": {
        "task": "app.tasks.access.read_all_machine_access",
        "schedule": timedelta(minutes=10),
    },
    "purge-old-logins": {
        "task": "app.tasks.access.purge_old_logins",
        "schedule": crontab(hour=3, minute=35),
    },
    # Regular S.M.A.R.T. self-tests, when Settings has them on
    # (app.services.disk_tests): the next due disk of each machine.
    "start-due-disk-tests": {
        "task": "app.tasks.disk_tests.start_due_disk_tests",
        "schedule": crontab(minute=10),
    },
    # Each machine's usual behavior (app.services.machine_baseline),
    # learned again from its last four weeks, once a night.
    "learn-machine-baselines": {
        "task": "app.tasks.baselines.learn_all_baselines",
        "schedule": crontab(hour=3, minute=15),
    },
    # Tune-ups ("Komplet", app.tasks.tune_up): a run whose task stopped
    # goes on in a new one, waiting runs start as others finish.
    "reconcile-tune-up-runs": {
        "task": "app.tasks.tune_up.reconcile_tune_up_runs",
        "schedule": timedelta(seconds=120),
    },
    "reconcile-update-runs": {
        "task": "app.tasks.jobs.reconcile_update_runs",
        "schedule": timedelta(seconds=60),
    },
    "fail-stale-update-runs": {
        "task": "app.tasks.jobs.fail_stale_update_runs",
        "schedule": crontab(minute="*/10"),
    },
    "purge-old-machine-update-runs": {
        "task": "app.tasks.jobs.purge_old_machine_update_runs",
        "schedule": crontab(hour=3, minute=10),
    },
    # Host certificates (app.ssh.certificates) running out within 30 days.
    "renew-host-certificates": {
        "task": "app.tasks.jobs.renew_host_certificates",
        "schedule": crontab(hour=4, minute=40),
    },
    "purge-old-terminal-recordings": {
        "task": "app.tasks.jobs.purge_old_terminal_recordings",
        "schedule": crontab(hour=3, minute=12),
    },
    "purge-old-monitoring-samples": {
        "task": "app.tasks.jobs.purge_old_monitoring_samples",
        "schedule": crontab(hour=3, minute=15),
    },
    # History of sensors, disks, containers... a machine no longer has
    # (gone for a day) — app.services.vanished_series.
    "purge-vanished-monitoring-series": {
        "task": "app.tasks.jobs.purge_vanished_monitoring_series",
        "schedule": crontab(hour=3, minute=25),
    },
    # Thins out (not purges — see the task's own docstring) monitoring
    # samples old enough that a chart only ever renders them bucketed
    # anyway. Runs shortly before the purge above so a sample newly past
    # the retention window on the same night is deleted outright rather
    # than downsampled first for no benefit.
    "downsample-old-monitoring-samples": {
        "task": "app.tasks.jobs.downsample_old_monitoring_samples",
        "schedule": crontab(hour=3, minute=12),
    },
    # Off by default (AppSettings.fleet_summary_frequency) — this tick is a
    # cheap no-op check unless an admin opted in. Runs once a day regardless
    # of whether the chosen frequency is "daily" or "weekly": the task
    # itself decides whether today's tick is actually due — see
    # app.tasks.ai_jobs._fleet_summary_due. A later hour than the retention
    # sweeps above so a same-day fleet snapshot/purge has already run.
    "generate-fleet-summary": {
        "task": "app.tasks.ai_jobs.generate_fleet_summary",
        "schedule": crontab(hour=6, minute=0),
    },
    # Cheap when nothing is due: one settings read (see
    # `app.services.auto_backup.is_due`).
    "run-due-app-backup": {
        "task": "app.tasks.jobs.run_due_app_backup",
        "schedule": crontab(minute="*/10"),
    },
    "purge-old-notification-logs": {
        "task": "app.tasks.jobs.purge_old_notification_logs",
        "schedule": crontab(hour=3, minute=25),
    },
    "purge-old-fleet-summaries": {
        "task": "app.tasks.ai_jobs.purge_old_fleet_summaries",
        "schedule": crontab(hour=3, minute=20),
    },
    # Off by default (AppSettings.geoip_enabled) — cheap no-op otherwise,
    # same "task itself decides whether today's tick is actually due"
    # pattern as generate-fleet-summary above (against
    # AppSettings.geoip_refresh_interval_hours here instead of a fixed
    # frequency), so changing the interval takes effect on the very next
    # tick rather than needing a Beat restart.
    "refresh-geoip-database": {
        "task": "app.tasks.jobs.refresh_geoip_database",
        "schedule": crontab(hour=4, minute=0),
    },
}


@worker_before_create_process.connect
def _freeze_parent_heap(**kwargs: Any) -> None:
    """Runs in the worker's parent process just before it forks a child.

    Everything the parent imported (the whole app) is shared with each
    child copy-on-write, but CPython's garbage collector writes into every
    object it scans, so the first collection in a child copies those pages
    and each child ends up with its own full copy of the app. `gc.freeze()`
    moves everything alive now into a generation the collector never
    scans, so those pages stay shared between the parent and all children.
    """
    gc.collect()
    gc.freeze()


@worker_process_init.connect
def _init_worker_process(**kwargs: Any) -> None:
    """Per-forked-child setup. See this module's docstring for the full why.

    Runs in each `prefork` child right after the fork, before it takes its
    first task.
    """
    from app.core import tempdir
    from app.db import session as db_session
    from app.scheduling.builtin_actions import register_builtin_actions

    tempdir.ensure()
    child_settings = get_settings()

    # Rebuild, don't reuse: whatever engine this child inherited from the
    # parent is pointing at sockets the parent (and every sibling) also
    # holds. `dispose()` is deliberately NOT called on the inherited engine
    # — that would close those shared sockets for everyone.
    #
    # `poolclass=NullPool` matters just as much as rebuilding it: every task
    # below runs its own `asyncio.run(...)` (see app/tasks/common.py), which is
    # a brand new event loop each time. A real connection pool would hand a
    # later task a connection opened on an earlier task's (by then closed)
    # loop, and asyncpg blows up with "attached to a different loop" the
    # moment that connection is used — this bit real deployments as
    # intermittent failures on update/refresh/test-connection tasks. NullPool
    # opens a fresh connection per checkout and closes it on checkin, so a
    # connection never outlives the event loop that created it.
    db_session.engine = create_async_engine(
        child_settings.database_url,
        poolclass=NullPool,
        echo=False,
        hide_parameters=True,  # see app/db/session.py
    )
    db_session.AsyncSessionLocal = async_sessionmaker(
        bind=db_session.engine,
        expire_on_commit=False,
        autoflush=False,
    )

    # Populates app.scheduling.actions' registry — must happen before this
    # process evaluates or runs a scheduled task. Idempotent (it returns
    # early if already registered), so doing it here as well as at import
    # time in app.main is harmless.
    register_builtin_actions()

    logger.info("Celery worker process initialised (fresh DB engine).")


# After the worker starts, whatever was waiting in the queue may have gone
# with the old one (Redis restarted along with it when debcontrol's own host
# was updated): update runs that should be under way are queued again. A
# little later than at once, so runs a stopped task was following have gone
# quiet long enough to count as abandoned (`_HEARTBEAT_STALE_SECONDS`).
_RECONCILE_AFTER_START_SECONDS = 150


@worker_ready.connect
def _reconcile_after_start(**kwargs: Any) -> None:
    celery_app.send_task(
        "app.tasks.jobs.reconcile_update_runs",
        kwargs={"after_restart": True},
        countdown=_RECONCILE_AFTER_START_SECONDS,
    )
    celery_app.send_task(
        "app.tasks.docker_jobs.reconcile_docker_jobs",
        countdown=_RECONCILE_AFTER_START_SECONDS,
    )
    celery_app.send_task(
        "app.tasks.tune_up.reconcile_tune_up_runs",
        countdown=_RECONCILE_AFTER_START_SECONDS,
    )


@task_failure.connect
def _record_task_failure(
    sender: Any = None,
    exception: BaseException | None = None,
    args: Any = None,
    kwargs: Any = None,
    **_: Any,
) -> None:
    """A task that crashed shows up on Health -> Problems
    (`app.services.background_problems`). Runs in the worker right after
    the task raised; the write happens on a short-lived thread with its
    own event loop, so it never meets the task's (finished or persistent)
    loop. Never raises."""
    if exception is None:
        return
    name = str(getattr(sender, "name", None) or "unknown")

    def _write() -> None:
        from app.services import background_problems

        try:
            asyncio.run(
                background_problems.record_task_failure(
                    name, exception, list(args or ()), dict(kwargs or {})
                )
            )
        except Exception:
            logger.warning("Could not record the failure of %s", name, exc_info=True)

    worker = threading.Thread(target=_write, name="record-task-failure", daemon=True)
    worker.start()
    worker.join(timeout=15)


@task_success.connect
def _note_task_success(sender: Any = None, **_: Any) -> None:
    """A task that finished closes the problem its earlier crash opened.
    The database is asked at most once a minute per process unless this
    task has one open (`background_problems.may_close`). Same thread and
    loop arrangement as above. Never raises."""
    from app.services import background_problems

    name = str(getattr(sender, "name", None) or "")
    if not name or not background_problems.may_close(name):
        return
    request = getattr(sender, "request", None)
    args = list(getattr(request, "args", None) or ())
    kwargs = dict(getattr(request, "kwargs", None) or {})

    def _write() -> None:
        try:
            asyncio.run(background_problems.note_task_success(name, args, kwargs))
        except Exception:
            logger.warning("Could not close the problems of %s", name, exc_info=True)

    worker = threading.Thread(target=_write, name="note-task-success", daemon=True)
    worker.start()
    worker.join(timeout=15)
