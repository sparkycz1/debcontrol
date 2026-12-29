"""Deleting and thinning out old rows: history, audit log, update runs,
recordings, delivery log."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import FIRST_KEPT, PURGE_ACTION, log_event
from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db import timescale
from app.db.models.audit_log import AuditLogEntry
from app.db.models.disk import DiskSample
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.machine import Machine
from app.db.models.machine_change import RETENTION_DAYS as MACHINE_CHANGE_RETENTION_DAYS
from app.db.models.machine_change import MachineChange
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.db.models.machine_update_run import MachineUpdateRun
from app.db.models.notification_log import NotificationLog
from app.db.models.terminal_recording import TerminalRecording
from app.services import background_problems, power_costs, vanished_series
from app.tasks.celery_app import celery_app
from app.tasks.common import MAINTENANCE_TASK_TIME_LIMIT_SECONDS

_MONITORING_SAMPLE_PURGE_ACTOR = "retention policy (automatic)"

# Retention deletes run in batches of this many rows, each its own
# transaction: one huge DELETE would hold its locks (and grow the WAL) for
# as long as it takes to remove months of samples, and an `IN (...)` list
# longer than ~32k ids exceeds asyncpg's bind-parameter limit.
_DELETE_BATCH_SIZE = 5_000


async def _delete_in_batches(
    session: AsyncSession, model: Any, conditions: tuple[Any, ...]
) -> int:
    """Delete every `model` row matching `conditions`, `_DELETE_BATCH_SIZE`
    at a time, committing after each batch. Returns how many went."""
    deleted = 0
    while True:
        ids = (
            await session.execute(select(model.id).where(*conditions).limit(_DELETE_BATCH_SIZE))
        ).scalars().all()
        if not ids:
            return deleted
        await session.execute(delete(model).where(model.id.in_(ids)))
        await session.commit()
        deleted += len(ids)


async def _delete_ids_in_batches(session: AsyncSession, model: Any, ids: list[uuid.UUID]) -> int:
    """Delete the given `model` rows, `_DELETE_BATCH_SIZE` per transaction."""
    for start in range(0, len(ids), _DELETE_BATCH_SIZE):
        batch = ids[start : start + _DELETE_BATCH_SIZE]
        await session.execute(delete(model).where(model.id.in_(batch)))
        await session.commit()
    return len(ids)


async def _delete_history_rows(
    session: AsyncSession,
    model: Any,
    time_column: Any,
    conditions: tuple[Any, ...],
    cutoff: datetime,
    on_timescale: bool,
) -> int:
    """Delete `model`'s rows matching `conditions` older than `cutoff`.

    On PostgreSQL in batches by id (`_delete_in_batches`). On TimescaleDB
    the old rows sit in compressed chunks, where a DELETE by id has to
    decompress every chunk and runs into TimescaleDB's decompression limit
    ("tuple decompression limit exceeded"). There it deletes by the time
    column (and the segment column in `conditions`), one day of rows per
    transaction, oldest first, so TimescaleDB only opens the matching
    segments."""
    if not on_timescale:
        return await _delete_in_batches(session, model, (*conditions, time_column < cutoff))
    oldest_query = select(func.min(time_column)).where(*conditions, time_column < cutoff)
    oldest = (await session.execute(oldest_query)).scalar_one_or_none()
    deleted = 0
    while oldest is not None:
        if oldest.tzinfo is None:
            oldest = oldest.replace(tzinfo=UTC)
        end = min(oldest + timedelta(days=1), cutoff)
        await timescale.allow_decompression(session)
        result = await session.execute(delete(model).where(*conditions, time_column < end))
        await session.commit()
        deleted += max(getattr(result, "rowcount", 0) or 0, 0)
        if end >= cutoff:
            break
        # The next oldest row, not just the next day: history can have gaps.
        oldest = (await session.execute(oldest_query)).scalar_one_or_none()
    return deleted


async def _drop_old_history_chunks(
    session: AsyncSession,
    machine_retentions: list[tuple[uuid.UUID, int | None]],
    default_retention_days: int | None,
    now: datetime,
) -> int:
    """TimescaleDB only: drop whole chunks (days) of history that every
    machine's retention has passed: older than the longest retention any
    machine has, and only when no machine keeps its history forever. What
    a shorter per-machine retention still covers goes row by row after
    this, as on PostgreSQL. Returns the number of chunks dropped."""
    dropped = 0
    effective = [override or default_retention_days for _, override in machine_retentions]
    if effective and all(effective):
        horizon = now - timedelta(days=max(d for d in effective if d))
        for relation in (
            timescale.MONITORING.table,
            timescale.REACHABILITY.table,
            timescale.REACHABILITY_DAILY,
        ):
            dropped += await timescale.drop_old_chunks(session, relation, horizon)
    if default_retention_days:
        horizon = now - timedelta(days=default_retention_days)
        for relation in (timescale.ENDPOINT_RESULTS.table, timescale.ENDPOINT_CHECK_DAILY):
            dropped += await timescale.drop_old_chunks(session, relation, horizon)
    return dropped


async def _purge_old_monitoring_samples() -> None:
    """Delete `MachineMonitoringSample`, `MachineReachabilitySample` **and**
    `EndpointCheckResult` rows older than each machine's effective
    retention (endpoint check results: the fleet-wide default only) —
    `Machine.monitoring_history_retention_days` if set, else
    `AppSettings.monitoring_history_retention_days` (`None` on both = keep
    that machine's samples forever). One retention setting covers every
    history table — they're the same "how long does this fleet's own history
    stick around" question, not two knobs to configure. Per machine per
    table rather than a single global cutoff (unlike
    `_purge_old_machine_update_runs`) since retention can differ per
    machine, and in batches (`_delete_in_batches`) so no single
    transaction removes months of samples at once."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        default_retention_days = app_settings.monitoring_history_retention_days

        result = await session.execute(
            select(Machine.id, Machine.monitoring_history_retention_days)
        )
        rows = [(row[0], row[1]) for row in result.all()]

        now = datetime.now(UTC)
        await power_costs.purge(session, now.date())
        await session.commit()
        chunks_dropped = 0
        on_timescale = await timescale.enabled(session)
        if on_timescale:
            chunks_dropped = await _drop_old_history_chunks(
                session, rows, default_retention_days, now
            )
        total_deleted = 0
        for machine_id, override_days in rows:
            retention_days = override_days or default_retention_days
            if not retention_days:
                continue
            cutoff = now - timedelta(days=retention_days)

            total_deleted += await _delete_history_rows(
                session,
                MachineMonitoringSample,
                MachineMonitoringSample.sampled_at,
                (MachineMonitoringSample.machine_id == machine_id,),
                cutoff,
                on_timescale,
            )
            total_deleted += await _delete_history_rows(
                session,
                MachineReachabilitySample,
                MachineReachabilitySample.checked_at,
                (MachineReachabilitySample.machine_id == machine_id,),
                cutoff,
                on_timescale,
            )

        # Endpoint check history follows the fleet-wide default only (a check
        # belongs to no machine, so there's no per-machine override to apply).
        if default_retention_days:
            total_deleted += await _delete_history_rows(
                session,
                EndpointCheckResult,
                EndpointCheckResult.checked_at,
                (),
                now - timedelta(days=default_retention_days),
                on_timescale,
            )
            # A disk's readings follow the fleet-wide default too (a disk
            # moves between machines); its events are kept for good.
            total_deleted += await _delete_in_batches(
                session,
                DiskSample,
                (DiskSample.sampled_at < now - timedelta(days=default_retention_days),),
            )

        # Background problems closed more than a month ago (Health ->
        # Problems; open ones stay until they are fixed).
        total_deleted += await background_problems.purge(session, now)

        # Detected configuration changes (the History tab) — a fixed year,
        # independent of the sample retention above: they're rare, small,
        # and "when did this port start listening" is worth keeping longer.
        total_deleted += await _delete_in_batches(
            session,
            MachineChange,
            (MachineChange.detected_at < now - timedelta(days=MACHINE_CHANGE_RETENTION_DAYS),),
        )

        if not total_deleted and not chunks_dropped:
            return

        summary = (
            f"Purged {total_deleted} monitoring sample"
            f"{'s' if total_deleted != 1 else ''} past their machine's retention window"
        )
        details: dict[str, int] = {"deleted_count": total_deleted}
        if chunks_dropped:
            summary += f", and {chunks_dropped} whole day chunk{'s' if chunks_dropped != 1 else ''}"
            details["chunks_dropped"] = chunks_dropped
        await log_event(
            session,
            actor=_MONITORING_SAMPLE_PURGE_ACTOR,
            action="monitoring_samples.purge",
            summary=summary,
            details=details,
        )


@celery_app.task(
    name="app.tasks.jobs.purge_old_monitoring_samples",
    time_limit=MAINTENANCE_TASK_TIME_LIMIT_SECONDS,
)
def purge_old_monitoring_samples() -> None:
    asyncio.run(_purge_old_monitoring_samples())


async def _purge_vanished_monitoring_series() -> int:
    """Enqueue `purge_machine_vanished_series` for every machine that has
    something gone for a day (or no record yet, `vanished_series`) — one
    task per machine, never awaited inline. Returns how many."""
    cutoff = int((datetime.now(UTC) - vanished_series.VANISHED_AFTER).timestamp())
    async with db_session.AsyncSessionLocal() as session:
        rows = (
            await session.execute(select(Machine.id, Machine.monitoring_series_seen))
        ).all()
    due = [
        machine_id
        for machine_id, seen in rows
        if seen is None
        or any(
            isinstance(items, dict) and any(stamp < cutoff for stamp in items.values())
            for items in seen.values()
        )
    ]
    for machine_id in due:
        purge_machine_vanished_series.delay(str(machine_id))
    return len(due)


@celery_app.task(name="app.tasks.jobs.purge_vanished_monitoring_series")
def purge_vanished_monitoring_series() -> int:
    return asyncio.run(_purge_vanished_monitoring_series())


async def _purge_machine_vanished_series(machine_id: str) -> int:
    """Delete one machine's history of items gone for a day
    (`vanished_series.purge_machine`). Unattended upkeep like the
    retention purge: logged, not audited per machine."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return 0
        return await vanished_series.purge_machine(session, machine, datetime.now(UTC))


# The first run reads the machine's whole history once (no record yet).
@celery_app.task(name="app.tasks.jobs.purge_machine_vanished_series", time_limit=3600)
def purge_machine_vanished_series(machine_id: str) -> int:
    return asyncio.run(_purge_machine_vanished_series(machine_id))


async def _downsample_old_monitoring_samples() -> None:
    """Thin out `MachineMonitoringSample` rows older than
    `AppSettings.monitoring_downsample_after_days`, keeping only the first
    sample in each `monitoring_downsample_interval_minutes`-wide bucket per
    machine and deleting the rest — a Monitoring tab chart's own
    display-side bucketing (`app.services.monitoring_history._bucket_average`)
    already coarsens old data down to a handful of points before it's ever
    drawn, so keeping every raw sample from months ago costs storage for
    resolution nothing renders. The delta-based rate series (network/disk
    I/O — `app.services.monitoring_history._combined_rate_series`) work from
    whatever consecutive pair of samples exists, so a coarser gap between
    old samples doesn't corrupt those either.

    Runs independently of `purge_old_monitoring_samples` above (that one
    still deletes rows entirely once they're past the fleet/per-machine
    retention window; downsampling only shrinks the *raw* row count for
    samples that are old but not old enough to purge yet). Only `id`/
    `sampled_at` are ever fetched into memory — not the full row with its
    JSON columns — so this scales with how many old samples exist, not
    their size."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        after_days = app_settings.monitoring_downsample_after_days
        # TimescaleDB: the compression age follows this setting.
        await timescale.apply_policies(session, after_days)
        if not after_days:
            return
        interval = timedelta(minutes=app_settings.monitoring_downsample_interval_minutes)
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=after_days)
        conditions: list[Any] = [MachineMonitoringSample.sampled_at < cutoff]
        if await timescale.enabled(session):
            # Compressed chunks were thinned before they were compressed
            # (the compression waits a day longer); only the days since.
            conditions.append(
                MachineMonitoringSample.sampled_at
                >= now
                - timedelta(days=timescale.compress_after_days(timescale.MONITORING, after_days))
            )

        machine_ids = (await session.execute(select(Machine.id))).scalars().all()

        total_deleted = 0
        for machine_id in machine_ids:
            rows = (
                await session.execute(
                    select(MachineMonitoringSample.id, MachineMonitoringSample.sampled_at)
                    .where(MachineMonitoringSample.machine_id == machine_id, *conditions)
                    .order_by(MachineMonitoringSample.sampled_at)
                )
            ).all()

            to_delete: list[uuid.UUID] = []
            next_bucket_start: datetime | None = None
            for sample_id, sampled_at in rows:
                if next_bucket_start is None or sampled_at >= next_bucket_start:
                    # First sample seen in this bucket — keep it, start the next.
                    next_bucket_start = sampled_at + interval
                else:
                    to_delete.append(sample_id)

            total_deleted += await _delete_ids_in_batches(
                session, MachineMonitoringSample, to_delete
            )

        if not total_deleted:
            return

        await log_event(
            session,
            actor=_MONITORING_SAMPLE_PURGE_ACTOR,
            action="monitoring_samples.downsample",
            summary=(
                f"Downsampled {total_deleted} monitoring sample"
                f"{'s' if total_deleted != 1 else ''} older than {after_days} day(s)"
            ),
            details={"deleted_count": total_deleted},
        )


@celery_app.task(
    name="app.tasks.jobs.downsample_old_monitoring_samples",
    time_limit=MAINTENANCE_TASK_TIME_LIMIT_SECONDS,
)
def downsample_old_monitoring_samples() -> None:
    asyncio.run(_downsample_old_monitoring_samples())


_AUDIT_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_audit_log_entries() -> None:
    """Delete audit log entries older than `AppSettings.
    audit_log_retention_days` — a fixed daily sweep, same shape as
    the other Beat-driven sweeps, since "once a day" needs no configurable
    interval of its own (only *how many days to keep* is configurable, on the
    Settings page).

    Only ever deletes from the oldest end (`created_at < cutoff`), never
    from the middle — the hash chain's tip (`AuditChainState.last_hash`)
    always reflects the newest entry regardless of what's pruned from the
    beginning, so this can never invalidate `app.audit.verify_chain` for
    the entries that remain (see the Architecture wiki page). Skipped
    entirely when retention is unset (`None` = keep forever, the default).
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.audit_log_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session, AuditLogEntry, (AuditLogEntry.created_at < cutoff,)
        )
        if not deleted_count:
            return

        first_kept = await session.scalar(select(func.min(AuditLogEntry.sequence)))
        await log_event(
            session,
            actor=_AUDIT_PURGE_ACTOR,
            action=PURGE_ACTION,
            summary=(
                f"Purged {deleted_count} audit log entr"
                f"{'y' if deleted_count == 1 else 'ies'} older than "
                f"{retention_days} day(s)"
            ),
            details={
                "deleted_count": deleted_count,
                "retention_days": retention_days,
                FIRST_KEPT: first_kept,
            },
        )


@celery_app.task(
    name="app.tasks.jobs.purge_old_audit_log_entries",
    time_limit=MAINTENANCE_TASK_TIME_LIMIT_SECONDS,
)
def purge_old_audit_log_entries() -> None:
    asyncio.run(_purge_old_audit_log_entries())


_FLEET_SNAPSHOT_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_fleet_snapshots() -> None:
    """Delete `FleetSnapshot` rows older than `AppSettings.
    dashboard_trends_retention_days` — same shape as
    `purge_old_audit_log_entries` above, including being skipped entirely
    when retention is unset (`None` = keep forever)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.dashboard_trends_retention_days
        if not retention_days:
            return

        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).date()
        deleted_count = await _delete_in_batches(
            session, FleetSnapshot, (FleetSnapshot.snapshot_date < cutoff,)
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_FLEET_SNAPSHOT_PURGE_ACTOR,
            action="dashboard_trends.purge",
            summary=(
                f"Purged {deleted_count} fleet snapshot"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_fleet_snapshots")
def purge_old_fleet_snapshots() -> None:
    asyncio.run(_purge_old_fleet_snapshots())


_MACHINE_UPDATE_RUN_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_machine_update_runs() -> None:
    """Delete `MachineUpdateRun` rows older than `AppSettings.
    machine_update_run_retention_days` — same shape as
    `_purge_old_fleet_snapshots` above, including being skipped entirely
    when retention is unset (`None` = keep forever). Only the stored run
    record/output is purged; the `machine.updates.run` audit log entry
    recorded when the update was originally triggered is a separate table
    with its own (also configurable) retention and is unaffected."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.machine_update_run_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session, MachineUpdateRun, (MachineUpdateRun.created_at < cutoff,)
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_MACHINE_UPDATE_RUN_PURGE_ACTOR,
            action="machine_update_runs.purge",
            summary=(
                f"Purged {deleted_count} update run record"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_machine_update_runs")
def purge_old_machine_update_runs() -> None:
    asyncio.run(_purge_old_machine_update_runs())


_TERMINAL_RECORDING_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_terminal_recordings() -> None:
    """Delete `TerminalRecording` rows older than `AppSettings.
    terminal_recording_retention_days` — the same shape as the purges above,
    skipped when retention is unset (None = keep forever). Runs whether or
    not recording is currently on: recordings made while it was on still
    age out."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.terminal_recording_retention_days
        if not retention_days:
            return
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session, TerminalRecording, (TerminalRecording.started_at < cutoff,)
        )
        if not deleted_count:
            return
        await log_event(
            session,
            actor=_TERMINAL_RECORDING_PURGE_ACTOR,
            action="terminal_recordings.purge",
            summary=(
                f"Purged {deleted_count} terminal recording"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_terminal_recordings")
def purge_old_terminal_recordings() -> None:
    asyncio.run(_purge_old_terminal_recordings())


_NOTIFICATION_LOG_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_notification_logs() -> None:
    """Delete `NotificationLog` rows older than `AppSettings.
    notification_log_retention_days` — same shape as
    `_purge_old_machine_update_runs` above, including being skipped
    entirely when retention is unset (`None` = keep forever). This is
    delivery history only; the `notification_rule.*` audit trail for
    rule/template changes is a separate table with its own retention."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.notification_log_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session, NotificationLog, (NotificationLog.sent_at < cutoff,)
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_NOTIFICATION_LOG_PURGE_ACTOR,
            action="notification_logs.purge",
            summary=(
                f"Purged {deleted_count} notification log entr"
                f"{'ies' if deleted_count != 1 else 'y'} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_notification_logs")
def purge_old_notification_logs() -> None:
    asyncio.run(_purge_old_notification_logs())
