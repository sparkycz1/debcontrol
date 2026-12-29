"""debcontrol's own upkeep: the daily fleet snapshot, the scheduled backup of
the application and the GeoIP database."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.audit import log_event
from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.audit_log import AuditOutcome
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.notification_rule import NotificationEventType
from app.services import auto_backup, machine_health
from app.services.fleet_stats import compute_fleet_stats
from app.services.notifications import notify
from app.tasks.celery_app import celery_app
from app.tasks.common import MAINTENANCE_TASK_TIME_LIMIT_SECONDS

logger = logging.getLogger(__name__)


async def _record_fleet_snapshot() -> None:
    """Write today's fleet-wide snapshot row (Task 4's Dashboard trend
    chart), using the exact same queries the live Dashboard shows
    (`app.services.fleet_stats.compute_fleet_stats`) so the trend line and
    the current numbers can never disagree on what they mean.

    A fixed once-a-day Beat entry (see `app.tasks.celery_app`), same idea as
    `purge_old_audit_log_entries` — only *how long to keep* snapshots is
    configurable (Settings), not this cadence. Idempotent per calendar day:
    if today's row already exists (e.g. the beat process restarted and
    re-fired the entry), this is a no-op rather than a second
    row for the same day — `FleetSnapshot.snapshot_date` is also uniquely
    constrained at the DB level as a second line of defense.

    Not audit-logged — same reasoning as the other routine, unattended
    sweeps in this module (see wiki/Development's "Recording a new
    action in the audit log").
    """
    async with db_session.AsyncSessionLocal() as session:
        today = datetime.now(UTC).date()
        existing = await session.scalar(
            select(FleetSnapshot).where(FleetSnapshot.snapshot_date == today)
        )
        if existing is not None:
            return

        stats = await compute_fleet_stats(session)
        session.add(
            FleetSnapshot(
                snapshot_date=today,
                total_machines=stats["total"],
                online_machines=stats["online"],
                offline_machines=stats["offline"],
                needs_updates=stats["needs_updates"],
                needs_security_updates=stats["needs_security_updates"],
                needs_reboot=stats["needs_reboot"],
                health_score=(await machine_health.fleet_health(session)).score,
            )
        )
        await session.commit()


@celery_app.task(name="app.tasks.jobs.record_fleet_snapshot")
def record_fleet_snapshot() -> None:
    asyncio.run(_record_fleet_snapshot())


_AUTO_BACKUP_ACTOR = "Automatic backup"


async def _run_due_app_backup(*, force: bool = False) -> dict[str, Any]:
    """Write a scheduled full backup when one is due (`force`: now, for
    "Back up now") — see `app.services.auto_backup`. A failure is recorded
    on the settings row, audited and sent to APP_BACKUP_FAILED rules."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        now = datetime.now(UTC)
        if not force and not auto_backup.is_due(app_settings, now):
            return {"ok": True, "skipped": True}
        error: str | None = None
        stored: auto_backup.StoredBackup | None = None
        try:
            stored = await auto_backup.run_backup(session, app_settings, now)
        except Exception as exc:
            logger.warning("Automatic backup failed", exc_info=True)
            await session.rollback()
            app_settings = await get_or_create_app_settings(session)
            error = (str(exc) or exc.__class__.__name__)[:1000]
        app_settings.auto_backup_last_at = now
        app_settings.auto_backup_last_error = error
        await session.commit()

        await log_event(
            session,
            actor=_AUTO_BACKUP_ACTOR,
            action="backup.auto.run",
            summary=(
                f"Automatic backup failed: {error}"
                if error
                else f"Automatic backup written: {stored.name if stored else ''}"
            ),
            outcome=AuditOutcome.FAILURE if error else AuditOutcome.SUCCESS,
            details={"error": error} if error else {"file": stored.name if stored else None},
        )
        if error:
            await notify(
                session, NotificationEventType.APP_BACKUP_FAILED, context={"details": error}
            )
        return {"ok": error is None, "error": error, "file": stored.name if stored else None}


@celery_app.task(
    name="app.tasks.jobs.run_due_app_backup",
    # Beat asks every ten minutes: over before the next one could start.
    time_limit=9 * 60,
)
def run_due_app_backup(force: bool = False) -> dict[str, Any]:
    return asyncio.run(_run_due_app_backup(force=force))


_GEOIP_REFRESH_ACTOR = "GeoIP refresh (automatic)"


async def _refresh_geoip_database(*, force: bool = False) -> None:
    """Downloads the configured GeoIP database and stores it, if GeoIP is
    enabled and due for a refresh — see
    `app.services.geoip.refresh_geoip_database`. Runs on a fixed daily Beat
    entry (like `generate_fleet_summary`'s own "off by default, cheap no-op
    check otherwise" pattern) rather than a configurable Beat interval:
    `AppSettings.geoip_refresh_interval_hours` decides *this task's own*
    due-ness against `GeoipDatabase.updated_at`, so changing it takes
    effect on the very next daily tick, no Beat restart needed — unlike the
    genuinely sub-daily intervals bootstrapped once at Beat startup
    (`_bootstrap_interval_settings` in `app.tasks.celery_app`).

    `force=True` (Settings → Integrations → GeoIP's "Download now" button)
    skips both the `geoip_enabled` and staleness checks — an admin testing
    a freshly-pasted URL before ever saving "enabled", or wanting an
    immediate refresh ahead of the next scheduled one, expects the button
    to actually do something regardless of either.

    A download failure (bad URL, network error, an expired MaxMind license
    key) is only ever logged, same as any other best-effort background
    sweep here — the last successfully downloaded database (if any) stays
    in use until the next due attempt or a manual "Download now" succeeds.
    """
    from app.db.models.geoip_database import SINGLETON_ID, GeoipDatabase

    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        if not force:
            if not app_settings.geoip_enabled:
                return

            existing = await session.get(GeoipDatabase, SINGLETON_ID)
            if existing is not None:
                due_at = existing.updated_at + timedelta(
                    hours=app_settings.geoip_refresh_interval_hours
                )
                if datetime.now(UTC) < due_at:
                    return

        from app.services.geoip import GeoipDownloadError
        from app.services.geoip import refresh_geoip_database as _download_and_store

        try:
            await _download_and_store(session, app_settings)
        except GeoipDownloadError as exc:
            await log_event(
                session,
                actor=_GEOIP_REFRESH_ACTOR,
                action="geoip.refresh",
                summary=f"GeoIP database refresh failed: {exc}",
                outcome=AuditOutcome.FAILURE,
            )
            return

        await log_event(
            session,
            actor=_GEOIP_REFRESH_ACTOR,
            action="geoip.refresh",
            summary="Refreshed the GeoIP database",
        )


@celery_app.task(
    name="app.tasks.jobs.refresh_geoip_database",
    time_limit=MAINTENANCE_TASK_TIME_LIMIT_SECONDS,
)
def refresh_geoip_database(*, force: bool = False) -> None:
    asyncio.run(_refresh_geoip_database(force=force))
