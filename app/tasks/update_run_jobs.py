"""Running a system update from start to end: the update itself, following it
after a lost connection, closing it, the health gate and the reboot, and
rolling back (packages, or a Proxmox snapshot)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus
from app.db.models.notification_rule import NotificationEventType
from app.services import ai_cause, update_health_gate, update_snapshots
from app.services.live_updates import KIND_UPDATE_RUN, publish_machine_event
from app.services.notifications import notify
from app.ssh import detached_updates
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.facts import check_reboot_required
from app.ssh.power import PowerAction, send_power_command
from app.ssh.reachability import check_reachable
from app.ssh.updates import capture_package_snapshot, run_rollback
from app.tasks.celery_app import celery_app
from app.tasks.common import (
    SSH_TASK_TIME_LIMIT_SECONDS,
    UPDATE_TASK_TIME_LIMIT_SECONDS,
    as_utc,
    truncate_output,
)
from app.tasks.inventory_jobs import refresh_machine_facts, refresh_machine_packages
from app.tasks.update_check_jobs import check_machine_updates

logger = logging.getLogger(__name__)


# How often `_run_machine_update` is allowed to write apt's in-progress
# output to the DB — see `_persist_partial_output` inside it. Comfortably
# under the update-run page's 3s poll interval (`partials/
# update_run_status.html`) so a poll never has to wait an extra round trip
# to see the latest output.
_PROGRESS_COMMIT_INTERVAL_SECONDS = 2.0


async def _rollback_to_snapshot(run_id: str) -> dict[str, Any]:
    """Roll a guest back to the snapshot taken before one update run —
    only ever started by a person (`app.services.update_snapshots`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(MachineUpdateRun, uuid.UUID(run_id))
        if run is None:
            return {"ok": False, "error": "Update run not found."}
        machine_id = str(run.machine_id)
        try:
            await update_snapshots.roll_back(session, run, app_settings.ssh_connect_timeout)
        except update_snapshots.SnapshotFailedError as exc:
            return {"ok": False, "error": str(exc)}
    # The machine is now what it was before the update.
    refresh_machine_facts.delay(machine_id)
    refresh_machine_packages.delay(machine_id)
    check_machine_updates.delay(machine_id)
    return {"ok": True}


@celery_app.task(
    name="app.tasks.jobs.rollback_to_snapshot",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS + 660,
)
def rollback_to_snapshot(run_id: str) -> dict[str, Any]:
    return asyncio.run(_rollback_to_snapshot(run_id))


async def _run_machine_update(run_id: str) -> None:
    """Execute one `MachineUpdateRun`: apt update, the chosen upgrade
    strategy, autoremove/autoclean, then flatpak/snap if installed — see
    `app.ssh.updates`.

    The update runs **detached on the machine** (`app.ssh.detached_updates`):
    this task starts it, then reads its log until it ends. If the task
    stops first — the worker restarts, or the machine being updated is the
    one debcontrol runs on — the update carries on regardless, and
    `_reconcile_update_runs` picks the run up again (`_resume_machine_update`)
    to read how it ended.

    Only a still-pending run is started, and only by whoever moves it to
    "running" first, so the same run queued twice (after a restart, see
    `_reconcile_update_runs`) runs once.

    Once the run finishes (success or failure — the machine's packages and
    update counts may have changed either way, e.g. apt failed but flatpak/
    snap still updated), this enqueues a package-list refresh and a fresh
    update-availability check for the same machine, rather than waiting for
    the next periodic sweep, so the machine page reflects reality right away.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        run = await session.get(MachineUpdateRun, uuid.UUID(run_id))
        if run is None or run.rollback_of_run_id is not None:
            return

        now = datetime.now(UTC)
        claimed = await session.execute(
            update(MachineUpdateRun)
            .where(
                MachineUpdateRun.id == run.id,
                MachineUpdateRun.status == UpdateRunStatus.PENDING,
            )
            .values(status=UpdateRunStatus.RUNNING, started_at=now, heartbeat_at=now)
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        if getattr(claimed, "rowcount", 0) != 1:
            return  # Already started (or over) — someone else has it.
        await session.refresh(run)
        await publish_machine_event(str(run.machine_id), KIND_UPDATE_RUN)

        machine = await session.get(Machine, run.machine_id)
        if machine is None:
            await _close_update_run(
                session, run, None, UpdateRunStatus.FAILED, "Machine not found."
            )
            return

        secret = await resolve_machine_credential(machine, session)

        async with _heartbeat(run.id):
            # Captured before the upgrade itself starts — the "before" picture
            # "Roll back this update" (`_rollback_machine_update` below) later
            # diffs against. A failure here (unreachable machine, timeout) is
            # logged and never fails the update run itself — it only means
            # rollback won't be offered for this particular run, same as a run
            # from before this feature existed.
            try:
                snapshot = await capture_package_snapshot(
                    machine, secret, app_settings.ssh_connect_timeout
                )
                run.package_snapshot = json.dumps(snapshot)
            except (SSHConnectionError, TimeoutError) as exc:
                logger.warning(
                    "Package snapshot capture failed for %s before update run %s: %s",
                    machine.name,
                    run.id,
                    exc,
                )
            if run.health_gate and run.health_before is None:
                # Never fails the run: what can't be read is None, and the
                # gate then says "unknown" rather than "worse".
                run.health_before = await update_health_gate.capture(
                    session, machine, secret, app_settings.ssh_connect_timeout
                )
                await session.commit()
            try:
                if run.snapshot_before:
                    # No snapshot of a recognised guest, no update.
                    await update_snapshots.take_before_update(
                        session, run, machine, app_settings.ssh_connect_timeout
                    )
                # Recorded before starting: from here on, a run nobody follows
                # any more is resumed by reading the job, not guessed at.
                remote_job = run.remote_job = str(run.id)
                await session.commit()
                await detached_updates.start(
                    machine, secret, remote_job, run.strategy, app_settings.ssh_connect_timeout
                )
            except (SSHConnectionError, TimeoutError, update_snapshots.SnapshotFailedError) as exc:
                logger.warning("run_machine_update failed for %s: %s", machine.name, exc)
                await _close_update_run(session, run, machine, UpdateRunStatus.FAILED, str(exc))
                return
            await _follow_update_run(session, run, machine, secret, app_settings)


async def _resume_machine_update(run_id: str, claimed_at: str | None = None) -> None:
    """Pick up a run left "running" by a task that stopped
    (`_reconcile_update_runs`): read how its detached job ended, or follow
    it on if it is still going.

    A run with no job to read — started before updates ran detached, or
    stopped before its job was started — is settled by looking at the
    machine instead (`_settle_by_checking`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(MachineUpdateRun, uuid.UUID(run_id))
        if run is None or run.status != UpdateRunStatus.RUNNING:
            return
        # Only the task of the sweep that claimed the run last goes on: one
        # left waiting in the queue past a later sweep finds a newer claim.
        if claimed_at is not None and (
            run.heartbeat_at is None
            or as_utc(run.heartbeat_at) != datetime.fromisoformat(claimed_at)
        ):
            return
        taken = await session.execute(
            update(MachineUpdateRun)
            .where(
                MachineUpdateRun.id == run.id,
                MachineUpdateRun.status == UpdateRunStatus.RUNNING,
                MachineUpdateRun.heartbeat_at == run.heartbeat_at,
            )
            .values(heartbeat_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        if getattr(taken, "rowcount", 0) != 1:
            return
        machine = await session.get(Machine, run.machine_id)
        if machine is None:
            await _close_update_run(
                session, run, None, UpdateRunStatus.FAILED, "Machine not found."
            )
            return
        secret = await resolve_machine_credential(machine, session)
        async with _heartbeat(run.id):
            if run.remote_job is None:
                await _settle_by_checking(
                    session,
                    run,
                    machine,
                    secret,
                    app_settings,
                    "debcontrol stopped while this update was running and could not read "
                    "how it ended.",
                )
                return
            await _note_on_run(session, run, "Reconnected after debcontrol restarted.")
            await _follow_update_run(session, run, machine, secret, app_settings)


# How often a run being followed says so (`MachineUpdateRun.heartbeat_at`),
# and how long without that before `_reconcile_update_runs` treats it as
# abandoned and resumes it.
_HEARTBEAT_SECONDS = 20
_HEARTBEAT_STALE_SECONDS = 120


@contextlib.asynccontextmanager
async def _heartbeat(run_id: uuid.UUID) -> AsyncGenerator[None]:
    """Keep `heartbeat_at` fresh while the body runs, from a session of its
    own (the body's session is busy with the run itself)."""

    async def beat() -> None:
        while True:
            await asyncio.sleep(_HEARTBEAT_SECONDS)
            try:
                async with db_session.AsyncSessionLocal() as beat_session:
                    await beat_session.execute(
                        update(MachineUpdateRun)
                        .where(
                            MachineUpdateRun.id == run_id,
                            MachineUpdateRun.status == UpdateRunStatus.RUNNING,
                        )
                        .values(heartbeat_at=datetime.now(UTC))
                        .execution_options(synchronize_session=False)
                    )
                    await beat_session.commit()
            except Exception as exc:  # a missed beat must not stop the update
                logger.warning("Update run %s heartbeat failed: %s", run_id, exc)

    task = asyncio.create_task(beat())
    try:
        yield
    finally:
        task.cancel()
        # Wait for the cancellation to land (never raises).
        await asyncio.wait({task})


def _run_deadline_seconds(run: MachineUpdateRun, timeout_seconds: int) -> float:
    """Seconds left of the time the run may take, counted from its start."""
    started = run.started_at or datetime.now(UTC)
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    elapsed = (datetime.now(UTC) - started).total_seconds()
    return max(timeout_seconds, 0) - elapsed


async def _follow_update_run(
    session: AsyncSession,
    run: MachineUpdateRun,
    machine: Machine,
    secret: str | None,
    app_settings: AppSettings,
) -> None:
    """Read the run's detached job until it ends, showing its output live,
    then record the result."""
    assert run.remote_job is not None
    earlier = run.output or ""
    # Persists apt's output as it arrives, so the update-run page (which
    # polls `partials/update_run_status.html` every 3s) shows it live
    # instead of only once the whole run has finished. Throttled to at
    # most once per _PROGRESS_COMMIT_INTERVAL_SECONDS — apt can emit
    # output far faster than that, and every call here is a DB write.
    last_progress_commit = 0.0
    # The database can blink while an update runs — Docker restarting on
    # debcontrol's own host, a DNS hiccup ("Temporary failure in name
    # resolution"). The live output is best effort: a failed write is
    # rolled back and skipped, and the run is reloaded once the database
    # answers again, instead of the next write failing on the broken
    # transaction (PendingRollbackError) and the task dying half way.
    run_id = run.id
    db_lost = False

    async def _persist_partial_output(text: str) -> None:
        nonlocal last_progress_commit, db_lost
        now = time.monotonic()
        if now - last_progress_commit < _PROGRESS_COMMIT_INTERVAL_SECONDS:
            return
        last_progress_commit = now
        try:
            if db_lost:
                await _reload_after_db_loss(session, run, machine)
                db_lost = False
            run.output = truncate_output(text)
            await session.commit()
        except DB_CONNECTION_ERRORS as exc:
            db_lost = True
            logger.warning(
                "Live output of update run %s not saved, the database is unreachable: %s",
                run_id,
                exc,
            )
            with contextlib.suppress(Exception):
                await session.rollback()

    result = await detached_updates.follow(
        machine,
        secret,
        run.remote_job,
        app_settings.ssh_connect_timeout,
        _run_deadline_seconds(run, app_settings.update_timeout_seconds),
        on_output=_persist_partial_output,
    )
    if db_lost:
        await _wait_for_db(session, run, machine, run_id)
    # A resumed run's notes (and nothing else) came before the job's log.
    notes = "\n".join(line for line in earlier.splitlines() if line.startswith(_NOTE_PREFIX))
    output = f"{notes}\n{result.output}" if notes else result.output
    run.output = truncate_output(output)
    if result.state == "finished":
        if result.exit_status == 0:
            await _close_update_run(session, run, machine, UpdateRunStatus.SUCCEEDED, None)
        else:
            await _close_update_run(
                session,
                run,
                machine,
                UpdateRunStatus.FAILED,
                f"apt exited with status {result.exit_status}.",
            )
    elif result.state == "timeout":
        await _close_update_run(
            session,
            run,
            machine,
            UpdateRunStatus.FAILED,
            f"The update did not finish within {app_settings.update_timeout_seconds // 60} "
            "minutes. It may still be running on the machine — check it before running "
            "it again.",
        )
    elif result.state == "unreachable":
        await _close_update_run(
            session,
            run,
            machine,
            UpdateRunStatus.FAILED,
            STALE_RUN_ERROR + (f" ({result.error})" if result.error else ""),
        )
    else:
        await _settle_by_checking(
            session,
            run,
            machine,
            secret,
            app_settings,
            "The update stopped on the machine before it finished (was the machine restarted?)."
            if result.state == "lost"
            else "The update's log on the machine is gone.",
        )


# What a lost database connection raises: SQLAlchemy's wrapped driver
# errors, or the bare socket error (a failed DNS lookup is an OSError) when
# a new connection can't even be opened.
DB_CONNECTION_ERRORS: tuple[type[BaseException], ...] = (DBAPIError, OSError)
# How long an update run waits for the database to come back before giving
# up — the run then stays "running" and the stale-run sweep
# (`_reconcile_update_runs`) picks it up again later.
_DB_RETRY_DELAYS_SECONDS = (2.0, 5.0, 10.0, 20.0, 30.0, 60.0)


async def _reload_after_db_loss(session: AsyncSession, *objs: object) -> None:
    """After a rollback, load what the run's code reads again (a rolled
    back session expires everything)."""
    with contextlib.suppress(Exception):
        await session.rollback()
    for obj in objs:
        if obj is not None:
            await session.refresh(obj)


async def _wait_for_db(
    session: AsyncSession, run: MachineUpdateRun, machine: Machine | None, run_id: uuid.UUID
) -> None:
    """Retry `_reload_after_db_loss` until the database answers; raises the
    last error when it doesn't within `_DB_RETRY_DELAYS_SECONDS`."""
    for delay in (*_DB_RETRY_DELAYS_SECONDS, None):
        try:
            await _reload_after_db_loss(session, run, machine)
            return
        except DB_CONNECTION_ERRORS as exc:
            if delay is None:
                raise
            logger.warning(
                "Update run %s waits for the database (%s); retrying in %ss", run_id, exc, delay
            )
            await asyncio.sleep(delay)


_NOTE_PREFIX = "[debcontrol] "


async def _note_on_run(session: AsyncSession, run: MachineUpdateRun, note: str) -> None:
    run.output = truncate_output(f"{run.output or ''}\n{_NOTE_PREFIX}{note}".lstrip("\n"))
    await session.commit()


async def _settle_by_checking(
    session: AsyncSession,
    run: MachineUpdateRun,
    machine: Machine,
    secret: str | None,
    app_settings: AppSettings,
    why: str,
) -> None:
    """Close a run whose own result is lost by looking at the machine: it
    succeeded if nothing is left for its strategy to upgrade and dpkg has
    nothing half-installed, and failed otherwise — with what was found."""
    try:
        verification = await detached_updates.verify(
            machine, secret, run.strategy, app_settings.ssh_connect_timeout
        )
    except (SSHConnectionError, TimeoutError) as exc:
        if _run_deadline_seconds(run, app_settings.update_timeout_seconds) > 0:
            # Try again on the next sweep; the heartbeat goes stale on its own.
            logger.warning("Could not check %s after a lost update: %s", machine.name, exc)
            raise _TryLaterError from exc
        await _close_update_run(
            session, run, machine, UpdateRunStatus.FAILED, f"{STALE_RUN_ERROR} ({exc})"
        )
        return
    await _note_on_run(session, run, f"{why} Checked the machine: {verification.detail}")
    if verification.ok:
        await _close_update_run(session, run, machine, UpdateRunStatus.SUCCEEDED, None)
    else:
        await _close_update_run(
            session, run, machine, UpdateRunStatus.FAILED, f"{why} {verification.detail}"
        )


class _TryLaterError(Exception):
    """The run stays "running"; `_reconcile_update_runs` comes back to it."""


async def _close_update_run(
    session: AsyncSession,
    run: MachineUpdateRun,
    machine: Machine | None,
    status: UpdateRunStatus,
    error: str | None,
) -> None:
    """Record how a run ended — once: only the first to close a still
    running run notifies and starts what comes after it."""
    finished_at = datetime.now(UTC)
    closed = await session.execute(
        update(MachineUpdateRun)
        .where(MachineUpdateRun.id == run.id, MachineUpdateRun.status == UpdateRunStatus.RUNNING)
        .values(
            status=status,
            error=error[:1024] if error else None,
            output=run.output,
            package_snapshot=run.package_snapshot,
            finished_at=finished_at,
        )
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    if getattr(closed, "rowcount", 0) != 1:
        return
    await session.refresh(run)
    await publish_machine_event(str(run.machine_id), KIND_UPDATE_RUN)

    if machine is not None:
        if status == UpdateRunStatus.FAILED:
            await notify(
                session,
                NotificationEventType.UPDATE_RUN_FAILED,
                machine=machine,
                context={
                    "details": run.error or "",
                    # For a rule that asks the AI what went wrong.
                    ai_cause.EVIDENCE_KEY: (run.output or "")[-6000:],
                },
            )
        else:
            await notify(
                session,
                NotificationEventType.UPDATE_RUN_SUCCEEDED,
                machine=machine,
                context={"details": run.output or ""},
            )
        refresh_machine_packages.delay(str(run.machine_id))
        check_machine_updates.delay(str(run.machine_id))
    if run.reboot_if_required or run.rollout_position is not None or run.health_gate:
        finish_update_run.delay(str(run.id))
    if run.batch_id is not None and run.rollout_position is None:
        release_held_runs.delay(str(run.batch_id))


@celery_app.task(
    name="app.tasks.jobs.run_machine_update",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def run_machine_update(run_id: str) -> None:
    with contextlib.suppress(_TryLaterError):
        asyncio.run(_run_machine_update(run_id))


@celery_app.task(
    name="app.tasks.jobs.resume_machine_update",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def resume_machine_update(run_id: str, claimed_at: str | None = None) -> None:
    with contextlib.suppress(_TryLaterError):
        asyncio.run(_resume_machine_update(run_id, claimed_at))


# What a run reads when debcontrol lost it and could not find out more
# (the machine stayed unreachable past the time an update may take).
_STALE_RUN_GRACE_SECONDS = 15 * 60
_STALE_RUN_ACTOR = "update watchdog (automatic)"
STALE_RUN_ERROR = (
    "The update did not finish: the worker running it stopped before it was done "
    "(for example debcontrol itself, or the machine it runs on, was restarted). "
    "The machine may be partly updated — check it and run the update again."
)


async def _reconcile_update_runs(*, after_restart: bool = False) -> dict[str, int]:
    """Get every update run that lost its task going again.

    - A "running" run whose heartbeat stopped is resumed
      (`resume_machine_update`): its job on the machine is read again.
    - `after_restart` (the worker just started, see
      `app.tasks.celery_app`): runs that were waiting to start may have
      been lost from the queue with it, so whatever should be under way is
      queued again — the next run of a rolling batch, the held-back runs
      of a parallel one, everything else still pending. Queuing a run that
      was not lost is harmless: only the first task to start it does.

    Returns how many runs were resumed and re-queued."""
    async with db_session.AsyncSessionLocal() as session:
        now = datetime.now(UTC)
        cutoff = now - timedelta(seconds=_HEARTBEAT_STALE_SECONDS)
        last_sign = func.coalesce(
            MachineUpdateRun.heartbeat_at, MachineUpdateRun.started_at, MachineUpdateRun.created_at
        )
        result = await session.execute(
            select(MachineUpdateRun.id).where(
                MachineUpdateRun.status == UpdateRunStatus.RUNNING,
                MachineUpdateRun.rollback_of_run_id.is_(None),
                last_sign < cutoff,
            )
        )
        resumed: list[str] = []
        for run_id in result.scalars().all():
            # Claimed by moving its heartbeat: two sweeps never resume one run twice.
            claimed = await session.execute(
                update(MachineUpdateRun)
                .where(
                    MachineUpdateRun.id == run_id,
                    MachineUpdateRun.status == UpdateRunStatus.RUNNING,
                    last_sign < cutoff,
                )
                .values(heartbeat_at=now)
                .execution_options(synchronize_session=False)
            )
            if getattr(claimed, "rowcount", 0) == 1:
                resumed.append(str(run_id))
        await session.commit()

        requeue: list[str] = []
        finish: list[str] = []
        release: set[str] = set()
        if after_restart:
            open_result = await session.execute(
                select(MachineUpdateRun).where(
                    MachineUpdateRun.status.in_((UpdateRunStatus.PENDING, UpdateRunStatus.RUNNING)),
                    MachineUpdateRun.rollback_of_run_id.is_(None),
                )
            )
            open_runs = list(open_result.scalars().all())
            rolling: dict[uuid.UUID, list[MachineUpdateRun]] = {}
            for run in open_runs:
                if run.status != UpdateRunStatus.PENDING:
                    continue
                if run.rollout_position is not None and run.batch_id is not None:
                    rolling.setdefault(run.batch_id, []).append(run)
                elif run.hold_order is not None and run.batch_id is not None:
                    if run.started_at is not None:
                        requeue.append(str(run.id))  # released, never started
                    release.add(str(run.batch_id))
                else:
                    requeue.append(str(run.id))
            running_batches = {
                run.batch_id for run in open_runs if run.status == UpdateRunStatus.RUNNING
            }
            for batch_id, waiting in rolling.items():
                if batch_id in running_batches:
                    continue  # its running run moves the batch on
                first = min(waiting, key=lambda run: run.rollout_position or 0)
                before = await session.execute(
                    select(MachineUpdateRun.id)
                    .where(
                        MachineUpdateRun.batch_id == batch_id,
                        MachineUpdateRun.rollout_position < (first.rollout_position or 0),
                    )
                    .order_by(MachineUpdateRun.rollout_position.desc())
                    .limit(1)
                )
                previous = before.scalar_one_or_none()
                if previous is None:
                    requeue.append(str(first.id))
                else:
                    # Decides, as it would have, whether the batch goes on.
                    finish.append(str(previous))

        if resumed or requeue or finish:
            await log_event(
                session,
                actor=_STALE_RUN_ACTOR,
                action="machine_update_runs.resume",
                summary=(
                    f"Picked up {len(resumed) + len(requeue) + len(finish)} update run"
                    f"{'s' if len(resumed) + len(requeue) + len(finish) != 1 else ''} "
                    "debcontrol had lost track of"
                ),
                outcome=AuditOutcome.SUCCESS,
                details={
                    "resumed": resumed[:50],
                    "requeued": requeue[:50],
                    "continued_batches_after": finish[:50],
                    "after_restart": after_restart,
                },
            )
    for resumed_id in resumed:
        resume_machine_update.delay(resumed_id, now.isoformat())
    for queued_id in requeue:
        run_machine_update.delay(queued_id)
    for previous_id in finish:
        finish_update_run.delay(previous_id)
    for held_batch in sorted(release):
        release_held_runs.delay(held_batch)
    return {"resumed": len(resumed), "requeued": len(requeue) + len(finish)}


@celery_app.task(name="app.tasks.jobs.reconcile_update_runs")
def reconcile_update_runs(after_restart: bool = False) -> dict[str, int]:
    return asyncio.run(_reconcile_update_runs(after_restart=after_restart))


async def _fail_stale_update_runs() -> int:
    """Mark rollback runs nobody is running any more as failed, so they do
    not show as "running" for ever. Returns how many were closed.

    Update runs are not closed here: their job runs on the machine
    whatever happens to debcontrol, and `_reconcile_update_runs` reads how
    it ended instead of guessing."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        limit = max(app_settings.update_timeout_seconds, 0) + _STALE_RUN_GRACE_SECONDS
        cutoff = datetime.now(UTC) - timedelta(seconds=limit)
        result = await session.execute(
            select(MachineUpdateRun).where(
                MachineUpdateRun.status == UpdateRunStatus.RUNNING,
                MachineUpdateRun.rollback_of_run_id.is_not(None),
                MachineUpdateRun.started_at.is_not(None),
                MachineUpdateRun.started_at < cutoff,
            )
        )
        stale = list(result.scalars().all())
        if not stale:
            return 0
        now = datetime.now(UTC)
        for run in stale:
            run.status = UpdateRunStatus.FAILED
            run.error = STALE_RUN_ERROR
            run.finished_at = now
        await session.commit()
        await log_event(
            session,
            actor=_STALE_RUN_ACTOR,
            action="machine_update_runs.reap",
            summary=(
                f"Closed {len(stale)} update run{'s' if len(stale) != 1 else ''} "
                "left running by a worker that stopped"
            ),
            outcome=AuditOutcome.FAILURE,
            details={"run_ids": [str(run.id) for run in stale][:50], "count": len(stale)},
        )
    return len(stale)


async def _release_held_runs(batch_id: str) -> str | None:
    """Start the next held-back run of a parallel batch
    (`MachineUpdateRun.hold_order`: the machine debcontrol runs on, then
    its hypervisor) once nothing else in the batch is waiting or running.
    Called whenever a run of the batch ends. Returns the id of the run it
    started, if any."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(MachineUpdateRun).where(
                MachineUpdateRun.batch_id == uuid.UUID(batch_id),
                MachineUpdateRun.status.in_((UpdateRunStatus.PENDING, UpdateRunStatus.RUNNING)),
            )
        )
        open_runs = list(result.scalars().all())
        held = sorted(
            (
                run
                for run in open_runs
                if run.hold_order is not None
                and run.status == UpdateRunStatus.PENDING
                and run.started_at is None
            ),
            key=lambda run: (run.hold_order or 0, str(run.id)),
        )
        if not held or len(held) != len(open_runs):
            return None
        chosen = held[0]
        # Two runs of the batch can end at the same moment: only the one
        # whose UPDATE lands gets to start it.
        claimed = await session.execute(
            update(MachineUpdateRun)
            .where(
                MachineUpdateRun.id == chosen.id,
                MachineUpdateRun.status == UpdateRunStatus.PENDING,
                MachineUpdateRun.started_at.is_(None),
            )
            .values(started_at=datetime.now(UTC))
        )
        await session.commit()
        if getattr(claimed, "rowcount", 0) != 1:
            return None
        run_id = str(chosen.id)
    run_machine_update.delay(run_id)
    return run_id


@celery_app.task(name="app.tasks.jobs.release_held_runs")
def release_held_runs(batch_id: str) -> str | None:
    return asyncio.run(_release_held_runs(batch_id))


@celery_app.task(name="app.tasks.jobs.fail_stale_update_runs")
def fail_stale_update_runs() -> int:
    return asyncio.run(_fail_stale_update_runs())


# After "reboot only if needed": how long a machine gets to go down, then to
# answer on its SSH port again, before a rolling update gives up on it.
_REBOOT_DOWN_WAIT_SECONDS = 180
_REBOOT_BACK_WAIT_SECONDS = 15 * 60
_REBOOT_POLL_SECONDS = 10


async def _wait_until_back(machine: Machine) -> bool:
    """After a reboot command: wait for the machine to stop answering on its
    SSH port (or `_REBOOT_DOWN_WAIT_SECONDS`, for one that rebooted faster
    than a poll), then for it to answer again. True = it's back."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _REBOOT_DOWN_WAIT_SECONDS
    while loop.time() < deadline:
        if not (await check_reachable(machine.ip_address, machine.port)).reachable:
            break
        await asyncio.sleep(_REBOOT_POLL_SECONDS)
    deadline = loop.time() + _REBOOT_BACK_WAIT_SECONDS
    while loop.time() < deadline:
        if (await check_reachable(machine.ip_address, machine.port)).reachable:
            return True
        await asyncio.sleep(_REBOOT_POLL_SECONDS)
    return False


async def _evaluate_health_gate(
    session: AsyncSession, run: MachineUpdateRun, machine: Machine, timeout_seconds: int
) -> None:
    """Take the "after" picture of a gated run and record how it compares
    with the "before" one (`app.services.update_health_gate`). A picture
    that still looks worse is retaken a few times: services and containers
    can take a moment after an update or reboot."""
    secret = await resolve_machine_credential(machine, session)
    diff: dict[str, Any] = {}
    for attempt in range(update_health_gate.AFTER_ATTEMPTS):
        if attempt or run.reboot_outcome == "rebooted":
            await asyncio.sleep(update_health_gate.AFTER_RETRY_SECONDS)
        after = await update_health_gate.capture(session, machine, secret, timeout_seconds)
        diff = update_health_gate.compare(run.health_before, after)
        run.health_after = {**after, "diff": diff}
        if diff["outcome"] != update_health_gate.WORSE:
            break
    run.health_outcome = diff["outcome"]
    note = {
        update_health_gate.SAME: "Health gate: as healthy as before the update.",
        update_health_gate.UNKNOWN: "Health gate: couldn't compare (nothing could be read).",
    }.get(diff["outcome"]) or (
        "Health gate: less healthy than before the update — "
        + update_health_gate.summary(diff)
        + "."
    )
    run.output = truncate_output(f"{run.output or ''}\n\n[debcontrol] {note}")
    await session.commit()
    await publish_machine_event(str(run.machine_id), KIND_UPDATE_RUN)
    if diff["outcome"] == update_health_gate.WORSE:
        await log_event(
            session,
            actor="scheduler (automatic)",
            action="machine.update.health_gate",
            summary=f'After updating "{machine.name}": {note}',
            outcome=AuditOutcome.FAILURE,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details={"run_id": str(run.id), **diff},
        )


async def _finish_update_run(run_id: str) -> dict[str, Any]:
    """What happens after an update run, when it asked for more than the
    update itself (`MachineUpdateRun.reboot_if_required` /
    `.rollout_position`, set by a scheduled "System update"):

    1. reboot only if needed — a successful run whose machine now needs a
       reboot (`app.ssh.facts.check_reboot_required`) is rebooted, and
       waited for until it answers again; the outcome lands on the run;
    2. rolling batches — the next machine's run starts only after this one
       succeeded (and came back, if it rebooted). Anything else stops the
       rollout: every run still waiting is marked failed with the reason,
       so nothing is left pending forever.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(MachineUpdateRun, uuid.UUID(run_id))
        if run is None:
            return {"ok": False, "error": "Update run not found."}
        machine = await session.get(Machine, run.machine_id)
        if machine is None:
            return {"ok": False, "error": "Machine not found."}

        # Not twice: this can run again for the same run after a restart.
        if (
            run.status == UpdateRunStatus.SUCCEEDED
            and run.reboot_if_required
            and run.reboot_outcome is None
        ):
            secret = await resolve_machine_credential(machine, session)
            try:
                needed = await check_reboot_required(
                    machine, secret, app_settings.ssh_connect_timeout
                )
            except (SSHConnectionError, TimeoutError) as exc:
                logger.warning("Reboot check failed for %s: %s", machine.name, exc)
                needed = None
            note: str
            if needed:
                try:
                    await send_power_command(
                        machine, secret, PowerAction.REBOOT, app_settings.ssh_connect_timeout
                    )
                except (SSHConnectionError, TimeoutError) as exc:
                    run.reboot_outcome = "failed"
                    note = f"Reboot needed, but the reboot command failed: {exc}"
                else:
                    back = await _wait_until_back(machine)
                    run.reboot_outcome = "rebooted" if back else "not_back"
                    note = (
                        "Rebooted (the update needed it) and the machine is back."
                        if back
                        else "Rebooted (the update needed it), but the machine did not "
                        f"answer again within {_REBOOT_BACK_WAIT_SECONDS // 60} minutes."
                    )
            else:
                run.reboot_outcome = "not_needed"
                note = (
                    "No reboot needed."
                    if needed is False
                    else "Couldn't tell whether a reboot is needed — not rebooted."
                )
            run.output = truncate_output(f"{run.output or ''}\n\n[debcontrol] {note}")
            await session.commit()
            await log_event(
                session,
                actor="scheduler (automatic)",
                action="machine.update.reboot",
                summary=f'After updating "{machine.name}": {note}',
                outcome=(
                    AuditOutcome.FAILURE
                    if run.reboot_outcome in ("failed", "not_back")
                    else AuditOutcome.SUCCESS
                ),
                target_type="machine",
                target_id=machine.id,
                target_label=machine.name,
                details={"run_id": str(run.id), "reboot_outcome": run.reboot_outcome},
            )
            if run.reboot_outcome == "rebooted":
                refresh_machine_facts.delay(str(machine.id))

        if (
            run.health_gate
            and run.status == UpdateRunStatus.SUCCEEDED
            and run.health_outcome is None
            and run.reboot_outcome not in ("failed", "not_back")
        ):
            await _evaluate_health_gate(session, run, machine, app_settings.ssh_connect_timeout)

        if run.rollout_position is not None and run.batch_id is not None:
            result = await session.execute(
                select(MachineUpdateRun)
                .where(
                    MachineUpdateRun.batch_id == run.batch_id,
                    MachineUpdateRun.status == UpdateRunStatus.PENDING,
                    MachineUpdateRun.rollout_position > run.rollout_position,
                )
                .order_by(MachineUpdateRun.rollout_position)
            )
            waiting = list(result.scalars().all())
            healthy = (
                run.status == UpdateRunStatus.SUCCEEDED
                and run.reboot_outcome not in ("failed", "not_back")
                and run.health_outcome != update_health_gate.WORSE
            )
            if healthy and waiting:
                # The next wave starts once nothing of this one is left: the
                # last run of a wave to finish starts it (a run started twice
                # is claimed once, see _run_machine_update).
                siblings = await session.execute(
                    select(MachineUpdateRun.id).where(
                        MachineUpdateRun.batch_id == run.batch_id,
                        MachineUpdateRun.rollout_position == run.rollout_position,
                        MachineUpdateRun.id != run.id,
                        MachineUpdateRun.status.in_(
                            (UpdateRunStatus.PENDING, UpdateRunStatus.RUNNING)
                        ),
                    )
                )
                if siblings.first() is None:
                    wave = waiting[0].rollout_position
                    for pending in waiting:
                        if pending.rollout_position == wave:
                            run_machine_update.delay(str(pending.id))
            elif waiting:
                now = datetime.now(UTC)
                if run.reboot_outcome in ("failed", "not_back"):
                    why = "did not come back after its reboot."
                elif run.health_outcome == update_health_gate.WORSE:
                    diff = (run.health_after or {}).get("diff") or {}
                    why = f"is less healthy after its update ({update_health_gate.summary(diff)})."
                else:
                    why = "failed to update."
                reason = f'Rolling update stopped: "{machine.name}" ' + why
                for pending in waiting:
                    pending.status = UpdateRunStatus.FAILED
                    pending.error = reason[:1024]
                    pending.finished_at = now
                await session.commit()
        return {"ok": True, "reboot_outcome": run.reboot_outcome}


@celery_app.task(
    name="app.tasks.jobs.finish_update_run",
    time_limit=_REBOOT_DOWN_WAIT_SECONDS + _REBOOT_BACK_WAIT_SECONDS + 600,
)
def finish_update_run(run_id: str) -> dict[str, Any]:
    return asyncio.run(_finish_update_run(run_id))


async def _rollback_machine_update(run_id: str) -> None:
    """Execute one rollback `MachineUpdateRun` (`rollback_of_run_id` set) —
    re-install every package whose version changed since the source run's
    `package_snapshot`, back to exactly what it was. See
    `app.ssh.updates.build_rollback_command` for the caveat this depends
    on (the old `.deb` still being resolvable from a configured apt
    source) and `app/web/routes/machines.py`'s `rollback_machine_update_endpoint`
    for how this run gets created.

    Diffs against a **freshly captured** current snapshot rather than
    blindly replaying every package in the source snapshot — only
    packages whose version actually differs are touched, so a rollback
    run days later doesn't also revert something *else* that was updated
    in the meantime for unrelated reasons, and a rollback with nothing
    left to undo (e.g. run twice) is a fast no-op instead of a full apt
    invocation."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        run = await session.get(MachineUpdateRun, uuid.UUID(run_id))
        if run is None:
            return

        machine = await session.get(Machine, run.machine_id)
        source_run = (
            await session.get(MachineUpdateRun, run.rollback_of_run_id)
            if run.rollback_of_run_id
            else None
        )
        if machine is None or source_run is None or not source_run.package_snapshot:
            run.status = UpdateRunStatus.FAILED
            run.error = "The source update run's package snapshot is no longer available."
            run.finished_at = datetime.now(UTC)
            await session.commit()
            return

        run.status = UpdateRunStatus.RUNNING
        run.started_at = datetime.now(UTC)
        await session.commit()
        await publish_machine_event(str(run.machine_id), KIND_UPDATE_RUN)

        secret = await resolve_machine_credential(machine, session)

        try:
            snapshot: dict[str, str] = json.loads(source_run.package_snapshot)
            current = await capture_package_snapshot(
                machine, secret, app_settings.ssh_connect_timeout
            )
            target_versions = {
                package: version
                for package, version in snapshot.items()
                if package in current and current[package] != version
            }
            if not target_versions:
                run.output = (
                    "Nothing to roll back — every snapshotted package's installed version "
                    "already matches the pre-update snapshot."
                )
                run.status = UpdateRunStatus.SUCCEEDED
            else:
                result = await run_rollback(
                    machine,
                    secret,
                    target_versions,
                    app_settings.ssh_connect_timeout,
                    app_settings.update_timeout_seconds,
                )
                run.output = truncate_output(result.output)
                if result.exit_status == 0:
                    run.status = UpdateRunStatus.SUCCEEDED
                else:
                    run.status = UpdateRunStatus.FAILED
                    run.error = f"apt exited with status {result.exit_status}."
        except (SSHConnectionError, TimeoutError) as exc:
            logger.warning("rollback_machine_update failed for %s: %s", machine.name, exc)
            run.status = UpdateRunStatus.FAILED
            run.error = str(exc)

        run.finished_at = datetime.now(UTC)
        await session.commit()
        await publish_machine_event(str(run.machine_id), KIND_UPDATE_RUN)

    refresh_machine_packages.delay(str(run.machine_id))
    check_machine_updates.delay(str(run.machine_id))


@celery_app.task(
    name="app.tasks.jobs.rollback_machine_update",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def rollback_machine_update(run_id: str) -> None:
    asyncio.run(_rollback_machine_update(run_id))
