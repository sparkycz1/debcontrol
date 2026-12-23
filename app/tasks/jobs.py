"""Background jobs processed by Celery (broker + result backend in Redis).

Every job in here follows the same two-part shape:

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
`app.tasks.celery_app`'s module docstring.

DB sessions are always opened as `db_session.AsyncSessionLocal(...)` through
the module, never via a `from app.db.session import AsyncSessionLocal`
binding: each forked Celery worker child rebuilds that factory after the fork
(again, see `app.tasks.celery_app`), and a name captured at import time would
keep pointing at the parent's connection pool.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import shlex
import time
import uuid
from collections.abc import AsyncGenerator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncssh
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import FIRST_KEPT, PURGE_ACTION, log_event
from app.core.app_settings import get_or_create_app_settings
from app.core.timezones import display_zone
from app.db import session as db_session
from app.db import timescale
from app.db.machine_columns import without_details
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry, AuditOutcome
from app.db.models.disk import DiskSample
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_change import RETENTION_DAYS as MACHINE_CHANGE_RETENTION_DAYS
from app.db.models.machine_change import MachineChange
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_package import MachinePackage
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.db.models.machine_service import MachineService
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.db.models.notification_condition import NotificationConditionState
from app.db.models.notification_log import NotificationLog
from app.db.models.notification_rule import NotificationEventType, NotificationRule
from app.db.models.runbook import RunbookRun, RunbookRunStatus
from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus
from app.db.models.terminal_recording import TerminalRecording
from app.services import (
    acknowledgements,
    ai_cause,
    auto_backup,
    autoheal,
    background_problems,
    config_drift,
    container_events,
    disk_forecast,
    disk_history,
    docker_daemon,
    docker_endpoint_checks,
    docker_host_check,
    docker_jobs,
    health_events,
    host_outage,
    image_versions,
    machine_health,
    platform_expectations,
    power_costs,
    security_audit,
    update_health_gate,
    update_snapshots,
    vanished_series,
    wake_on_lan,
    watched_files,
)
from app.services import docker_inventory_snapshot as inventory_snapshot
from app.services.condition_fields import evaluate_condition, summarize_condition
from app.services.endpoint_checks import (
    ProbeResult,
    apply_latency_limit,
    apply_result,
    evaluate_push,
    is_due,
    push_result,
    run_probe,
)
from app.services.fleet_stats import compute_fleet_stats
from app.services.live_updates import (
    KIND_AUDIT,
    KIND_DOCKER,
    KIND_FACTS,
    KIND_MONITORING,
    KIND_PACKAGES,
    KIND_RUNBOOK,
    KIND_SERVICES,
    KIND_STATUS,
    KIND_UPDATE_RUN,
    KIND_UPDATES,
    publish_fleet_event,
    publish_machine_event,
)
from app.services.notifications import _rule_matches_scope, notify
from app.services.remote_probes import probe_from_machine
from app.ssh import certificates, detached_updates, processes
from app.ssh import connectivity as connectivity_probe
from app.ssh.client import open_connection, test_connection
from app.ssh.containers import ContainerActionError, run_container_action
from app.ssh.credentials import resolve_machine_credential
from app.ssh.docker_host import read_host as read_docker_host
from app.ssh.docker_inventory import read_inventory as read_docker_inventory
from app.ssh.exceptions import CommandTimeoutError, HostKeyMismatchError, SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.facts import check_reboot_required, gather_facts
from app.ssh.identity import get_or_create_identity
from app.ssh.image_updates import ImageCheckError, check_images, is_docker_hub
from app.ssh.logs import (
    LogAccessError,
    filter_own_sessions,
    format_journal_entry,
    list_directory,
    view_docker_logs,
    view_file,
    view_journal,
)
from app.ssh.lynis import AuditRunError
from app.ssh.lynis import run_audit as run_lynis_audit
from app.ssh.monitoring import gather_monitoring_sample
from app.ssh.onboarding import ONBOARD_SUCCESS_MARKER, ONBOARD_USERNAME, build_onboarding_command
from app.ssh.packages import gather_packages
from app.ssh.power import PowerAction, send_power_command
from app.ssh.proxmox import clean_notes as proxmox_clean_notes
from app.ssh.proxmox import find_guest as proxmox_find_guest
from app.ssh.proxmox import with_guest_rates as proxmox_with_guest_rates
from app.ssh.proxmox_actions import run_guest_action, run_guest_notes
from app.ssh.reachability import ReachabilityResult, check_reachable
from app.ssh.readiness import DIRECT_FIX_COMMAND, missing_requirements
from app.ssh.readiness import check_machine_readiness as run_readiness_probes
from app.ssh.services import ServiceEntry, gather_services
from app.ssh.shell import with_root_shim
from app.ssh.updates import (
    capture_package_snapshot,
    check_updates,
    fetch_changelog,
    preview_update,
    run_rollback,
    set_package_hold,
)
from app.tasks.celery_app import celery_app
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


# Keep stored update output from growing unreasonably large for a very
# chatty apt run — keep the tail, since that's where errors/summaries land.
_MAX_STORED_OUTPUT_CHARS = 200_000

# How often `_run_machine_update` is allowed to write apt's in-progress
# output to the DB — see `_persist_partial_output` inside it. Comfortably
# under the update-run page's 3s poll interval (`partials/
# update_run_status.html`) so a poll never has to wait an extra round trip
# to see the latest output.
_PROGRESS_COMMIT_INTERVAL_SECONDS = 2.0

# How long a one-shot `run_remote_ssh_command` may run for, on top of the
# connect timeout.
_SSH_COMMAND_EXTRA_SECONDS = 60
# How long one step of a runbook may take.
_RUNBOOK_STEP_SECONDS = 600

# Celery's own hard per-task wall-clock kill switches — a process-safety
# ceiling, evaluated once at import time (a `@celery_app.task(time_limit=
# ...)` argument has to be a plain value, not something read from the
# database on each run). Deliberately NOT the operator-facing timeout: that
# is `AppSettings.ssh_connect_timeout`/`.update_timeout_seconds`
# (app/db/models/app_settings.py), read fresh from the database inside
# every task body below, so changing it in Settings → Monitoring takes
# effect on the very next run with no restart needed. These two constants
# only answer "how long before Celery kills a task that's still running
# far past any sane configured value" — sized comfortably above the
# maximum each of those two settings can be set to (see that route's own
# validation), never tightened just because an admin configured a shorter
# timeout.
_SSH_TASK_TIME_LIMIT_SECONDS = 600
_UPDATE_TASK_TIME_LIMIT_SECONDS = 4 * 60 * 60 + 600  # 4.5 hours


async def _test_machine_connection(machine_id: str) -> dict[str, Any]:
    """Full SSH connection test for the "Test connection" button: connect
    (with strict pinned host-key verification) and run `uname -a`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await test_connection(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("test_machine_connection failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(name="app.tasks.jobs.test_machine_connection")
def test_machine_connection(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_test_machine_connection(machine_id))


async def _run_remote_ssh_command(machine_id: str, command: str) -> dict[str, Any]:
    """Run one arbitrary command on one machine and return its exit status
    and output — the execution half of the AI assistant's
    `run_ssh_command` tool (`app.ai.tools`), and of the `run_command`
    scheduled action (`app.scheduling.builtin_actions`, via
    `app.services.machine_actions.run_custom_command_on_machines`).

    **This task performs no authorization of its own, and must never be
    enqueued from anywhere that hasn't done it.** Two call sites, two
    different points in time where that authorization happens:
    - The confirm route in `app.web.routes.ai`, which re-checks
      `Permission.ACTION_TERMINAL` on the confirming user immediately
      before enqueueing, after that user has seen the literal command
      string — the same trust boundary the interactive terminal has:
      reaching this point means a human with terminal rights asked for
      this exact command, right now.
    - A `run_command` scheduled task, authorized once at creation/edit
      time (`app.web.routes.scheduling` requires `action.terminal` in
      addition to `scheduling.manage` for that one action) rather than at
      every fire — the same "authorized when set up, then runs
      unattended" shape `reboot`/`shutdown`/`system_update` scheduled
      actions already have.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await run_command(
                machine,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_remote_ssh_command failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "machine": machine.name,
            "exit_status": result.exit_status,
            "output": result.output,
        }


@celery_app.task(
    name="app.tasks.jobs.run_remote_ssh_command",
    # Deliberately far shorter than the apt tasks' `UPDATE_TIMEOUT_SECONDS`:
    # an ad-hoc command isn't expected to run for half an hour, and a
    # runaway one shouldn't tie up a worker child as if it were a
    # dist-upgrade. Long enough to connect plus a minute of work.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_remote_ssh_command(machine_id: str, command: str) -> dict[str, Any]:
    return asyncio.run(_run_remote_ssh_command(machine_id, command))


async def _view_machine_journal(
    machine_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    """The Logs tab's default view — no persistence, a fresh read-only SSH
    round trip every time (see `app.ssh.logs`'s module docstring for the
    permission-tier reasoning).

    Returns `output` (the lines as text, times in the instance's `TZ`),
    `entries` (the same lines with their journal priority, for coloring)
    and `hidden` — how many lines `hide_own` dropped as debcontrol's own
    SSH logins (`app.ssh.logs.filter_own_sessions`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            entries, own_uid, own_address = await view_journal(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                lines=lines,
                search=search,
                since=since,
                until=until,
                priority=priority,
                unit=unit,
                boot=boot,
            )
        except SSHConnectionError as exc:
            logger.warning("view_machine_journal failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        hidden = 0
        if hide_own:
            entries, hidden = filter_own_sessions(
                entries, own_uid=own_uid, own_address=own_address, username=machine.username
            )
        zone = display_zone()
        rendered = [
            {"text": format_journal_entry(entry, zone), "priority": entry.priority}
            for entry in entries
        ]
        return {
            "ok": True,
            "output": "\n".join(str(row["text"]) for row in rendered),
            "entries": rendered,
            "hidden": hidden,
        }


@celery_app.task(
    name="app.tasks.jobs.view_machine_journal",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_journal(
    machine_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_journal(
            machine_id,
            lines=lines,
            search=search,
            since=since,
            until=until,
            priority=priority,
            unit=unit,
            boot=boot,
            hide_own=hide_own,
        )
    )


async def _view_machine_log_file(
    machine_id: str, *, path: str, lines: int, search: str, level: str = ""
) -> dict[str, Any]:
    """The Logs tab's "view a file" mode — restricted to `LOG_FILE_ALLOWED_
    PATHS`, checked inside `view_file` itself (never reaches the machine at
    all for a disallowed path)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await view_file(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                path=path,
                lines=lines,
                search=search,
                level=level,
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("view_machine_log_file failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.view_machine_log_file",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_log_file(
    machine_id: str, *, path: str, lines: int, search: str, level: str = ""
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_log_file(machine_id, path=path, lines=lines, search=search, level=level)
    )


async def _view_machine_docker_logs(
    machine_id: str,
    *,
    container: str,
    lines: int,
    search: str,
    since: str,
    until: str,
    level: str = "",
) -> dict[str, Any]:
    """The Logs tab's Docker mode — one container's `docker logs`, same
    no-persistence live round trip as the journal/file modes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await view_docker_logs(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                container=container,
                lines=lines,
                search=search,
                since=since,
                until=until,
                level=level,
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("view_machine_docker_logs failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.view_machine_docker_logs",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_machine_docker_logs(
    machine_id: str,
    *,
    container: str,
    lines: int,
    search: str,
    since: str,
    until: str,
    level: str = "",
) -> dict[str, Any]:
    return asyncio.run(
        _view_machine_docker_logs(
            machine_id,
            container=container,
            lines=lines,
            search=search,
            since=since,
            until=until,
            level=level,
        )
    )


async def _run_container_action(
    machine_id: str, *, action: str, container: str = "", containers: list[str] | None = None
) -> dict[str, Any]:
    """Start/stop/restart (or remove) one container or several at once
    (app.ssh.containers), then enqueue a fresh monitoring sample so the
    Docker tab's container table shows the new state without waiting for
    the next sweep."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await run_container_action(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                action=action,
                container=container,
                containers=containers,
            )
        except ContainerActionError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("run_container_action failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    sample_machine_monitoring.delay(machine_id)
    return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.run_container_action",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_container_action_task(
    machine_id: str, *, action: str, container: str = "", containers: list[str] | None = None
) -> dict[str, Any]:
    return asyncio.run(
        _run_container_action(
            machine_id, action=action, container=container, containers=containers
        )
    )


async def _forecast_machine_disks(machine_id: str) -> dict[str, Any]:
    """Recompute `Machine.disk_forecast` from the last week of monitoring
    samples (app.services.disk_forecast). No SSH — database only."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        now = datetime.now(UTC)
        result = await session.execute(
            select(MachineMonitoringSample.sampled_at, MachineMonitoringSample.filesystems)
            .where(
                MachineMonitoringSample.machine_id == machine.id,
                MachineMonitoringSample.sampled_at >= now - disk_forecast.WINDOW,
            )
            .order_by(MachineMonitoringSample.sampled_at)
        )
        rows = [(_as_utc(sampled_at), filesystems) for sampled_at, filesystems in result.all()]
        previous_forecast = machine.disk_forecast
        machine.disk_forecast = disk_forecast.forecast_filesystems(rows, now) or None
        await session.commit()
        await health_events.notify_forecast_change(
            session, machine, previous_forecast=previous_forecast
        )
        return {"ok": True, "mounts": len(machine.disk_forecast or {})}


@celery_app.task(name="app.tasks.jobs.forecast_machine_disks")
def forecast_machine_disks(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_forecast_machine_disks(machine_id))


async def _forecast_all_machine_disks() -> None:
    """Hourly fan-out — one `forecast_machine_disks` per machine that has
    monitoring data, never awaited inline."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.monitoring_updated_at.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]
    for machine_id in machine_ids:
        forecast_machine_disks.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.forecast_all_machine_disks")
def forecast_all_machine_disks() -> None:
    asyncio.run(_forecast_all_machine_disks())


def _image_check_record(
    *, error: str | None, reasons: dict[str, str] | None = None, images: list[str] | None = None
) -> dict[str, Any]:
    """`Machine.docker_image_check`: how the last check went."""
    reasons = reasons or {}
    return {
        "at": datetime.now(UTC).isoformat(),
        "ok": error is None,
        "error": error[:500] if error else None,
        "reasons": dict(reasons),
        "rate_limited": sum(1 for reason in reasons.values() if reason == "rate_limited"),
        "hub_requests": sum(
            1
            for image in images or []
            if is_docker_hub(image) and reasons.get(image) not in ("pinned", "local")
        ),
    }


async def _check_machine_image_updates(machine_id: str) -> dict[str, Any]:
    """Compare every running image's local digest with its registry digest
    (app.ssh.image_updates) and store the result on the machine, with why
    any image could not be compared (`Machine.docker_image_check`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        # Private registry logins first (only where one is missing or
        # changed), so images from them can be checked too.
        from app.tasks.docker_extras import reconcile_logins

        try:
            await reconcile_logins(session, machine, secret, app_settings.ssh_connect_timeout)
        except Exception:
            logger.warning("Registry logins failed for %s", machine.name, exc_info=True)
            await session.rollback()
            await session.refresh(machine)

        try:
            statuses, declared, reasons = await check_images(
                machine, secret, app_settings.ssh_connect_timeout
            )
        except (ImageCheckError, SSHConnectionError) as exc:
            if isinstance(exc, SSHConnectionError):
                logger.warning("check_machine_image_updates failed for %s: %s", machine.name, exc)
            # Remembered, so the hourly sweep doesn't retry it every hour
            # and the Docker tab can say what went wrong.
            machine.docker_image_check = _image_check_record(error=str(exc))
            await session.commit()
            return {"ok": False, "error": str(exc)}

        machine.docker_image_updates = dict(statuses)
        # Which newer version exists: the versions the images declare, and
        # the newer tags in their (public) registry. Best effort — the
        # statuses above stand without it.
        try:
            machine.docker_image_versions = (
                await image_versions.describe(
                    {image: declared.get(image, {}) for image in statuses}
                )
            ) or None
        except Exception:
            logger.warning("Image version lookup failed for %s", machine.name, exc_info=True)
        machine.docker_images_checked_at = datetime.now(UTC)
        machine.docker_image_check = _image_check_record(
            error=None, reasons=reasons, images=list(statuses)
        )
        # The Docker host check rides along (Docker → Host).
        try:
            host = await read_docker_host(machine, secret, app_settings.ssh_connect_timeout)
            machine.docker_host_check = docker_host_check.evaluate(host, machine)
            docker_daemon.note_daemon_start(machine)
        except Exception as exc:
            logger.warning("Docker host check failed for %s: %s", machine.name, exc)
            machine.docker_host_check = docker_host_check.failed(str(exc) or type(exc).__name__)
        # And the images, volumes, networks and projects the fleet pages list.
        try:
            inventory = await read_docker_inventory(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                sections=inventory_snapshot.SECTIONS,
            )
            inventory_changed = inventory_snapshot.store(
                machine, inventory.as_dict(), inventory_snapshot.SECTIONS
            )
        except Exception as exc:
            inventory_changed = False
            logger.warning("Docker inventory read failed for %s: %s", machine.name, exc)
        await session.commit()
        if inventory_changed:
            await publish_fleet_event(KIND_DOCKER)
        return {"ok": True, "updates": sum(1 for s in statuses.values() if s == "update")}


@celery_app.task(
    name="app.tasks.jobs.check_machine_image_updates",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_image_updates(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_image_updates(machine_id))


# A machine is due a little before its interval is up, so the hourly sweep
# doesn't push each check an hour later every time.
_IMAGE_CHECK_SLACK = timedelta(minutes=10)


def _image_check_last_at(machine: Machine) -> datetime | None:
    """When the machine's images were last checked, successfully or not."""
    candidates: list[datetime] = []
    if machine.docker_images_checked_at is not None:
        candidates.append(machine.docker_images_checked_at)
    at = (machine.docker_image_check or {}).get("at")
    if isinstance(at, str):
        with contextlib.suppress(ValueError):
            candidates.append(datetime.fromisoformat(at))
    aware = [c if c.tzinfo else c.replace(tzinfo=UTC) for c in candidates]
    return max(aware) if aware else None


async def _check_all_machine_image_updates() -> None:
    """Hourly fan-out over machines where Docker is readable and whose
    last check is older than Settings → Checks & retention's image check
    interval (`docker_image_check_interval_hours`) — never awaited inline,
    one task per machine."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        interval = timedelta(hours=app_settings.docker_image_check_interval_hours)
        due_before = datetime.now(UTC) - interval + _IMAGE_CHECK_SLACK
        result = await session.execute(
            select(Machine)
            .options(*without_details(Machine.docker_image_check))
            .where(
                Machine.is_active,
                Machine.host_key_fingerprint.is_not(None),
                Machine.docker_status == "ok",
            )
        )
        machine_ids = [
            machine.id
            for machine in result.scalars().all()
            if (last := _image_check_last_at(machine)) is None or last <= due_before
        ]
    for machine_id in machine_ids:
        check_machine_image_updates.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.check_all_machine_image_updates")
def check_all_machine_image_updates() -> None:
    asyncio.run(_check_all_machine_image_updates())


async def _run_endpoint_check(check_id: str) -> dict[str, Any]:
    """Probe one TLS/HTTP endpoint check from this worker, store the result
    and fire whatever notifications the transition calls for (see
    `app.services.endpoint_checks.apply_result`)."""
    async with db_session.AsyncSessionLocal() as session:
        check = await session.get(EndpointCheck, uuid.UUID(check_id))
        if check is None:
            return {"ok": False, "error": "Check not found."}
        now = datetime.now(UTC)
        if check.kind == "push":
            # Not probed: whether a heartbeat is overdue.
            pending = evaluate_push(check, now)
            if pending is None:
                return {"ok": True, "up": None}
            return await _record_endpoint_result(session, check, pending, now)
        if check.source_machine is not None:
            # From a managed machine, over its SSH connection.
            app_settings = await get_or_create_app_settings(session)
            result = apply_latency_limit(
                await probe_from_machine(
                    check,
                    check.source_machine,
                    await resolve_machine_credential(check.source_machine, session),
                    app_settings.ssh_connect_timeout,
                ),
                check.max_latency_ms,
            )
        else:
            result = await run_probe(check)
        return await _record_endpoint_result(session, check, result, datetime.now(UTC))


async def _record_endpoint_result(
    session: AsyncSession, check: EndpointCheck, result: ProbeResult, now: datetime
) -> dict[str, Any]:
    """Store one result of `check` (latest state and history row), commit,
    then send whatever notifications the transition calls for."""
    events = apply_result(check, result, now)
    session.add(
        EndpointCheckResult(
            check_id=check.id,
            checked_at=now,
            ok=result.ok,
            status_code=result.status_code,
            latency_ms=result.latency_ms,
            error=(result.error or None) and result.error[:500],
        )
    )
    await session.commit()
    for event_type, context in events:
        await notify(session, event_type, context=context, check=check)
    return {"ok": True, "up": result.ok}


@celery_app.task(name="app.tasks.jobs.run_endpoint_check", time_limit=180)
def run_endpoint_check(check_id: str) -> dict[str, Any]:
    return asyncio.run(_run_endpoint_check(check_id))


async def _receive_endpoint_push(
    check_id: str, ok: bool, message: str | None, received_at: str
) -> dict[str, Any]:
    """One heartbeat of a push check (`app/web/routes/check_push.py`),
    recorded like any probe result — the route only enqueues it, so a slow
    notification channel never holds up the caller's script."""
    async with db_session.AsyncSessionLocal() as session:
        check = await session.get(EndpointCheck, uuid.UUID(check_id))
        if check is None or check.kind != "push" or not check.enabled:
            return {"ok": False, "error": "Check not found."}
        at = datetime.fromisoformat(received_at)
        check.last_push_at = at
        return await _record_endpoint_result(session, check, push_result(ok, message), at)


@celery_app.task(name="app.tasks.jobs.receive_endpoint_push", time_limit=120)
def receive_endpoint_push(
    check_id: str, ok: bool, message: str | None, received_at: str
) -> dict[str, Any]:
    return asyncio.run(_receive_endpoint_push(check_id, ok, message, received_at))


async def _run_due_endpoint_checks() -> None:
    """Every minute — enqueue each enabled check whose own interval has
    elapsed, one task per check, never awaited inline."""
    now = datetime.now(UTC)
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(EndpointCheck).where(EndpointCheck.enabled.is_(True))
        )
        due = [str(check.id) for check in result.scalars().all() if is_due(check, now)]
    for check_id in due:
        run_endpoint_check.delay(check_id)


@celery_app.task(name="app.tasks.jobs.run_due_endpoint_checks")
def run_due_endpoint_checks() -> None:
    asyncio.run(_run_due_endpoint_checks())


async def _send_due_notification_digests() -> int:
    """Every minute — the summaries of rules with quiet hours or a daily
    summary that are due (`app.services.notification_digest`). Rules are
    few and admin-authored, so they are sent here, one after another."""
    from app.services import notification_digest

    async with db_session.AsyncSessionLocal() as session:
        return await notification_digest.send_due_digests(session)


@celery_app.task(name="app.tasks.jobs.send_due_notification_digests", time_limit=300)
def send_due_notification_digests() -> int:
    return asyncio.run(_send_due_notification_digests())


async def _browse_machine_log_directory(machine_id: str, *, path: str) -> dict[str, Any]:
    """The Logs tab's "browse" picker — list what's directly inside an
    allowed directory instead of requiring the exact file path to already be
    known. Same `LOG_FILE_ALLOWED_PATHS` restriction as `view_file`, checked
    inside `list_directory` itself (never reaches the machine at all for a
    disallowed path)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            entries = await list_directory(
                machine, secret, app_settings.ssh_connect_timeout, path=path
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("browse_machine_log_directory failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "entries": [{"name": n, "is_dir": d} for n, d in entries]}


@celery_app.task(
    name="app.tasks.jobs.browse_machine_log_directory",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def browse_machine_log_directory(machine_id: str, *, path: str) -> dict[str, Any]:
    return asyncio.run(_browse_machine_log_directory(machine_id, path=path))


async def _push_pending_ssh_key(machine_id: str) -> dict[str, Any]:
    """Append the app's *pending* (not yet activated) SSH public key to one
    machine's `~/.ssh/authorized_keys`, alongside the current one — the
    assisted alternative to copying it there by hand during key rotation
    (`app.ssh.identity`, `app/web/routes/settings.py`'s `/ssh-key/*`
    routes).

    Connects using the *currently active* credential
    (`resolve_machine_credential`) — that is what is already authorized on
    the machine; the point of this task is to add the new key next to it,
    not to switch to it. Only ever called for `AuthMethod.SSH_KEY`
    machines: a `PASSWORD`-auth machine doesn't use the app's shared
    identity at all, so there is nothing to push there.

    Idempotent: `grep -qxF` first, so running this again (e.g. retrying a
    partially-failed push) never duplicates the line.
    """
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if machine.auth_method != AuthMethod.SSH_KEY:
            return {"ok": False, "error": "Machine does not use the app's shared SSH key."}

        identity = await get_or_create_identity(session)
        pending_key = identity.pending_public_key
        if pending_key is None:
            return {"ok": False, "error": "No pending SSH key to push."}

        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        quoted_key = shlex.quote(pending_key)
        command = (
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"(grep -qxF {quoted_key} ~/.ssh/authorized_keys 2>/dev/null || "
            f"echo {quoted_key} >> ~/.ssh/authorized_keys) && "
            "chmod 600 ~/.ssh/authorized_keys"
        )

        try:
            result = await run_command(
                machine,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("push_pending_ssh_key failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"Command exited {result.exit_status}: {result.output or '(no output)'}",
            }
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.push_pending_ssh_key",
    # Same reasoning as run_remote_ssh_command above — a short, fixed
    # sequence of commands, not an apt run.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def push_pending_ssh_key(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_push_pending_ssh_key(machine_id))


async def _set_up_ssh_ca(
    machine: Machine, secret: str | None, ca_public_key: str, app_settings: Any
) -> dict[str, Any] | None:
    """Run `certificates.setup_command` on `machine`; None when it worked,
    else the failure to return."""
    try:
        result = await run_command(
            machine,
            secret,
            with_root_shim(certificates.setup_command(ca_public_key)),
            app_settings.ssh_connect_timeout,
            app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
        )
    except SSHConnectionError as exc:
        return {"ok": False, "error": str(exc)}
    output = result.output or ""
    if "@@OTHER_CA" in output:
        other = output.split("@@OTHER_CA", 1)[1].split()[:1]
        return {"ok": False, "error": "other_ca", "path": other[0] if other else ""}
    if result.exit_status != 0 or "@@OK" not in output:
        return {
            "ok": False,
            "error": f"Setup exited {result.exit_status}: {output[-500:] or '(no output)'}",
        }
    return None


async def _enable_ssh_certificate(machine_id: str, setup: bool = True) -> dict[str, Any]:
    """Make one machine trust debcontrol's SSH certificate authority and
    switch it to signing in with certificates (`app.ssh.certificates`).

    Connects with the credential it uses today, runs `setup_command`
    through `sudo` (root, or an account allowed every command), then signs
    in once with **only** a certificate. Only when that works is
    `Machine.ssh_certificate` turned on — a machine never ends up switched
    to something it doesn't accept. `setup=False` skips the script (someone
    ran it by hand, e.g. for an account with only debcontrol's own sudo
    grants) and only checks and switches. Returns `{"ok": ...}`; `error`
    says why not (`other_ca` = its sshd already trusts another CA file)."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if machine.auth_method != AuthMethod.SSH_KEY:
            return {"ok": False, "error": "Only a machine that uses debcontrol's SSH key can."}
        identity = await certificates.identity_with_ca(session)
        if identity is None or not identity.ca_public_key:
            return {"ok": False, "error": "Create the certificate authority first."}
        certificates.remember(identity)
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        if setup:
            failure = await _set_up_ssh_ca(machine, secret, identity.ca_public_key, app_settings)
            if failure is not None:
                return failure
        try:
            async with await open_connection(
                machine, secret, app_settings.ssh_connect_timeout, certificate_only=True
            ) as conn:
                await conn.run("true", check=False, timeout=app_settings.ssh_connect_timeout)
        except (SSHConnectionError, TimeoutError, OSError, asyncssh.Error) as exc:
            return {"ok": False, "error": f"Signing in with a certificate failed: {exc}"}
        machine.ssh_certificate = True
        await session.commit()
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.enable_ssh_certificate",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def enable_ssh_certificate(machine_id: str, setup: bool = True) -> dict[str, Any]:
    return asyncio.run(_enable_ssh_certificate(machine_id, setup))


async def _run_host_certificate_script(
    machine: Machine, secret: str | None, script: str, app_settings: Any
) -> str | None:
    """Run a host certificate script through `sudo`; None when it printed
    `@@OK`, else why not."""
    try:
        result = await run_command(
            machine,
            secret,
            with_root_shim(certificates.sudo_script(script)),
            app_settings.ssh_connect_timeout,
            app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
        )
    except SSHConnectionError as exc:
        return str(exc)
    output = result.output or ""
    if "@@INVALID" in output:
        return "sshd rejected the new configuration (sshd -t); nothing was changed."
    if result.exit_status != 0 or "@@OK" not in output:
        return f"Exited {result.exit_status}: {output[-500:] or '(no output)'}"
    return None


async def _install_host_certificate(machine_id: str) -> dict[str, Any]:
    """Sign the machine's pinned host key with debcontrol's CA and install
    the certificate as `HostCertificate` (`app.ssh.certificates`), or renew
    it. Finds the key file whose fingerprint is the pinned one, so the
    certificate is only ever for the key an operator confirmed. Returns
    `{"ok": ...}` with `error` saying why not."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        identity = await certificates.identity_with_ca(session)
        if identity is None or not identity.ca_public_key:
            return {"ok": False, "error": "Create the certificate authority first."}
        certificates.remember(identity)
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        try:
            listing = await run_command(
                machine,
                secret,
                certificates.HOST_KEYS_COMMAND,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            return {"ok": False, "error": str(exc)}
        found = certificates.pick_host_key(listing.output or "", machine.host_key_fingerprint)
        if found is None:
            return {
                "ok": False,
                "error": "None of the machine's /etc/ssh/ssh_host_*_key.pub files has "
                "the pinned fingerprint.",
            }
        key_path, host_key = found
        principals = certificates.host_principals(
            machine.discovered_hostname, machine.ip_address, machine.name
        )
        if not principals:
            return {"ok": False, "error": "No host name or address to put in the certificate."}
        now = datetime.now(UTC)
        certificate = certificates.issue_host(
            host_key,
            principals,
            f"debcontrol host {machine.name} ({machine.id})",
            now=now.timestamp(),
        )
        cert_path = certificates.host_certificate_path(key_path)
        line = certificate.export_certificate().decode("ascii").strip()
        failure = await _run_host_certificate_script(
            machine, secret, certificates.host_certificate_script(cert_path, line), app_settings
        )
        if failure is not None:
            return {"ok": False, "error": failure}
        expires_at = now + timedelta(days=certificates.HOST_VALID_DAYS)
        machine.host_certificate_path = cert_path
        machine.host_certificate_expires_at = expires_at
        await session.commit()
        return {
            "ok": True,
            "machine": machine.name,
            "path": cert_path,
            "principals": principals,
            "expires_at": expires_at.isoformat(),
        }


@celery_app.task(
    name="app.tasks.jobs.install_host_certificate",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def install_host_certificate(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_install_host_certificate(machine_id))


async def _remove_host_certificate(machine_id: str) -> dict[str, Any]:
    """Take the host certificate off the machine again (the `sshd` setting
    and the file) and forget it."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_certificate_path:
            return {"ok": True, "machine": machine.name}
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        failure = await _run_host_certificate_script(
            machine,
            secret,
            certificates.remove_host_certificate_script(machine.host_certificate_path),
            app_settings,
        )
        if failure is not None:
            return {"ok": False, "error": failure}
        machine.host_certificate_path = None
        machine.host_certificate_expires_at = None
        await session.commit()
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.remove_host_certificate",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def remove_host_certificate(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_remove_host_certificate(machine_id))


async def _renew_host_certificates() -> int:
    """Daily: enqueue a renewal (`install_host_certificate`) for every
    active machine whose host certificate runs out within
    `certificates.HOST_RENEW_DAYS`. One task per machine, never awaited
    here. Returns how many were queued."""
    cutoff = datetime.now(UTC) + timedelta(days=certificates.HOST_RENEW_DAYS)
    async with db_session.AsyncSessionLocal() as session:
        ids = (
            (
                await session.execute(
                    select(Machine.id).where(
                        Machine.host_certificate_expires_at.is_not(None),
                        Machine.host_certificate_expires_at < cutoff,
                        Machine.is_active.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
    for machine_id in ids:
        install_host_certificate.delay(str(machine_id))
    return len(ids)


@celery_app.task(name="app.tasks.jobs.renew_host_certificates")
def renew_host_certificates() -> int:
    return asyncio.run(_renew_host_certificates())


# The onboarding script does a handful of local operations (useradd, a few
# file writes) plus one `apt-get update && apt-get install` — give it more
# headroom than the plain-local-commands push above.
_ONBOARDING_EXTRA_SECONDS = 90


async def _run_machine_onboarding(machine_id: str) -> dict[str, Any]:
    """Prepares a freshly-added, not-yet-managed machine for debcontrol —
    see `app.ssh.onboarding` for exactly what the script does and why this
    isn't a real `ansible-playbook` invocation.

    Connects using the *currently stored* credential — the one-time root
    (or root-equivalent) login the operator entered when adding this
    machine (`POST /machines`, same as any other machine — see
    `app.web.routes.machines.run_onboarding_endpoint`), since the whole
    point is to bootstrap a machine that has nothing configured for
    debcontrol's own shared identity yet. On success, switches the machine
    over to that identity (`username="debcontrol"`, `auth_method=SSH_KEY`,
    clearing the stored one-time secret) so every other feature (updates,
    terminal, power, ...) treats it exactly like any other SSH_KEY machine
    from then on — there is no separate "onboarded" flag to track.

    Requires a pinned host key fingerprint first, same as every other
    real connection this app makes — onboarding a machine is not an
    exception to "no trust on first use."
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)
        identity = await get_or_create_identity(session)
        script = build_onboarding_command(identity.public_key)

        try:
            result = await run_command(
                machine,
                secret,
                script,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _ONBOARDING_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_machine_onboarding failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0 or ONBOARD_SUCCESS_MARKER not in result.output:
            return {
                "ok": False,
                "error": (
                    f"Setup script exited {result.exit_status}: "
                    f"{result.output or '(no output)'}"
                ),
            }

        machine.username = ONBOARD_USERNAME
        machine.auth_method = AuthMethod.SSH_KEY
        machine.secret_encrypted = None
        await session.commit()

        await notify(session, NotificationEventType.MACHINE_ONBOARDED, machine=machine)

        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.run_machine_onboarding",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_machine_onboarding(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_run_machine_onboarding(machine_id))


@background_problems.track("readiness")
async def _check_machine_readiness(machine_id: str) -> dict[str, Any]:
    """Runs `app.ssh.readiness`'s probes against one machine and stores the
    result on it (`Machine.readiness_checked_at`/`readiness_missing`) —
    not returned for its own sake to a caller blocking on this task's
    result the way most other tasks here are; every caller either fires
    this and forgets it (right after a host key is confirmed) or reloads
    the machine from the DB afterward (the "Re-check" button, the
    onboarding-with-credential route)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await run_readiness_probes(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("check_machine_readiness failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        machine.readiness_missing = missing_requirements(result)
        machine.readiness_checked_at = datetime.now(UTC)
        await session.commit()

        return {"ok": True, "missing": machine.readiness_missing}


@celery_app.task(
    name="app.tasks.jobs.check_machine_readiness",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_readiness(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_readiness(machine_id))


async def _fix_root_readiness(machine_id: str) -> dict[str, Any]:
    """Installs `ncurses-term` directly, using the machine's own
    already-configured credential — the readiness banner's "Install now"
    button for a machine that's connected as root (see
    `app.web.routes.machines.fix_readiness_directly_endpoint`, the only
    caller). No fresh credential, no sudoers file, no new user: every
    *other* readiness requirement is a sudo grant a root account never
    needs (`app.ssh.readiness`'s module docstring), so this is the only
    thing left for a root-connected machine to actually fix. Re-runs the
    readiness probes afterward either way, so the banner reflects reality
    even if the install itself failed (no network, no matching package)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)
        try:
            await run_command(
                machine,
                secret,
                DIRECT_FIX_COMMAND,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + 30,
            )
        except SSHConnectionError as exc:
            logger.warning("fix_root_readiness failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    return await _check_machine_readiness(machine_id)


@celery_app.task(
    name="app.tasks.jobs.fix_root_readiness",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def fix_root_readiness(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_fix_root_readiness(machine_id))


async def _refresh_all_machine_readiness() -> None:
    """Periodic sweep re-running the post-onboarding readiness check
    (`app.ssh.readiness`) for every machine with a pinned host key — same
    fan-out pattern and cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) as
    `_refresh_all_machine_services`.

    Before this existed, `check_machine_readiness` only ever ran once,
    right after a host key was first trusted (or on an explicit "Re-check"/
    "Run initial setup" click) — so `Machine.readiness_missing` could go
    stale forever: ncurses-term or a sudoers grant removed by a later
    `apt-get autoremove` or a hand-edited sudoers file would never be
    reflected in the Overview banner unless someone happened to click
    "Re-check" again. This closes that gap the same way facts/packages/
    services already avoid it — a periodic sweep, not just an on-demand
    action.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        check_machine_readiness.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_readiness")
def refresh_all_machine_readiness() -> None:
    asyncio.run(_refresh_all_machine_readiness())


def _due_machines[M](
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


async def _check_and_record(
    session: AsyncSession, machines: list[Machine], *, concurrency: int
) -> list[tuple[Machine, ReachabilityResult]]:
    """Probe `machines` (TCP connect only, no auth), keep the answers, and
    tell the pages and the notification rules what changed. When one went
    down, the Proxmox VE host it runs on, or the guests that run on it, are
    probed as well (`app.services.host_outage`): the results may name more
    machines than were asked for."""
    semaphore = asyncio.Semaphore(concurrency)

    async def _check(machine: Machine) -> tuple[Machine, ReachabilityResult]:
        async with semaphore:
            return machine, await check_reachable(machine.ip_address, machine.port)

    results = await asyncio.gather(*(_check(m) for m in machines))
    links: dict[uuid.UUID, uuid.UUID] | None = None
    # Twice: a guest leads to its host, and the host to its other guests.
    for _ in range(2):
        went_down = [m.id for m, outcome in results if m.is_reachable and not outcome.reachable]
        if not went_down:
            break
        if links is None:
            links = await host_outage.host_of_guest(session)
        more = host_outage.related(links, went_down, {m.id for m, _outcome in results})
        if not more:
            break
        others = await session.scalars(
            select(Machine).options(*without_details()).where(Machine.id.in_(more))
        )
        results += await asyncio.gather(*(_check(m) for m in others.all()))

    now = datetime.now(UTC)
    transitions: list[tuple[Machine, bool]] = []
    changed: list[Machine] = []
    for machine, outcome in results:
        was_reachable = machine.is_reachable
        if was_reachable != outcome.reachable:
            changed.append(machine)
            # `None` means this machine has never been checked before — not
            # a transition from a known state, so nothing to notify.
            if was_reachable is not None:
                transitions.append((machine, outcome.reachable))
            if outcome.reachable:
                # Back again: whatever was acknowledged is over.
                acknowledgements.clear(machine)
        if machine.acknowledged_at is not None and not acknowledgements.is_active(machine, now):
            # Its time is up: a machine still unreachable counts again.
            acknowledgements.clear(machine)
            changed.append(machine)
        machine.is_reachable = outcome.reachable
        machine.last_ping_at = now
        session.add(
            MachineReachabilitySample(
                machine_id=machine.id,
                checked_at=now,
                reachable=outcome.reachable,
                latency_ms=outcome.latency_ms,
            )
        )
    await session.commit()
    changed = list(dict.fromkeys(changed))
    if changed:
        # Whole again: the health and a notification want to know more about
        # these than the sweep read. Fills the same objects.
        await session.execute(
            select(Machine)
            .where(Machine.id.in_([machine.id for machine in changed]))
            .execution_options(populate_existing=True)
        )
    for machine in changed:
        await machine_health.refresh_status_only(session, machine)
    for machine, _outcome in results:
        await publish_machine_event(str(machine.id), KIND_STATUS)
    if changed:
        await publish_fleet_event(KIND_STATUS)
    await _notify_reachability(session, transitions, links or {}, now)
    return results


async def _notify_reachability(
    session: AsyncSession,
    transitions: list[tuple[Machine, bool]],
    links: dict[uuid.UUID, uuid.UUID],
    now: datetime,
) -> None:
    """Notify only on an actual state change — not every tick that simply
    confirms "still unreachable"/"still reachable" (see
    app.services.notifications's module docstring) — and once for a Proxmox
    VE host and the guests that went with it (`app.services.host_outage`)."""
    down = [m for m, reachable in transitions if not reachable]
    back = [m for m, reachable in transitions if reachable]
    down_ids = {m.id for m in down}
    earlier = await host_outage.lost_recently(
        session, {links[m.id] for m in down if m.id in links} - down_ids, now
    )
    wanted = down_ids | earlier | {m.outage_host_id for m in back if m.outage_host_id}
    hosts: dict[uuid.UUID, Machine] = {}
    if wanted:
        rows = await session.scalars(select(Machine).where(Machine.id.in_(wanted)))
        hosts = {m.id: m for m in rows.all()}
    covered: dict[uuid.UUID, Machine] = {}
    for guest in down:
        host = hosts.get(links[guest.id]) if guest.id in links else None
        if host is not None and not host.is_reachable:
            covered[guest.id] = host
            guest.outage_host_id = host.id
    for guest in back:
        if guest.outage_host_id is not None:
            if guest.outage_host_id in hosts:
                covered[guest.id] = hosts[guest.outage_host_id]
            guest.outage_host_id = None
    late = await host_outage.left_behind(session, now)
    for guest in late:
        guest.outage_host_id = None
    await session.commit()

    for machine, reachable in transitions + [(guest, False) for guest in late]:
        names = (
            ""
            if reachable
            else host_outage.guests_text(
                g for g in down if g.id in covered and covered[g.id].id == machine.id
            )
        )
        await notify(
            session,
            NotificationEventType.MACHINE_REACHABLE_AGAIN
            if reachable
            else NotificationEventType.MACHINE_UNREACHABLE,
            machine=machine,
            context={"details": names, "guests": names},
            part_of=covered.get(machine.id),
        )


async def _ping_all_machines() -> None:
    """Cheap reachability sweep for the status badge shown in the UI, and —
    appending one `MachineReachabilitySample` row per machine actually
    checked — the Monitoring tab's "Availability" history. Cadence is owned
    by Celery Beat (`REACHABILITY_CHECK_INTERVAL_SECONDS`, see
    `app.tasks.celery_app`), and a machine may additionally raise its own
    interval (never lower it below the tick rate) via
    `Machine.reachability_check_interval_seconds` — this job does the
    sweep, minus whichever machines aren't due yet, and returns."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Machine).options(*without_details()).where(Machine.is_active)
        )
        machines = _due_machines(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.last_ping_at,
            override_seconds=lambda m: m.reachability_check_interval_seconds,
            global_default_seconds=app_settings.reachability_check_interval_seconds,
            now=datetime.now(UTC),
        )
        if machines:
            # Configurable (REACHABILITY_CHECK_CONCURRENCY) — see that
            # setting's own docstring for how this interacts with a large
            # fleet and the sweep interval.
            await _check_and_record(
                session, machines, concurrency=app_settings.reachability_check_concurrency
            )


@celery_app.task(name="app.tasks.jobs.ping_all_machines")
def ping_all_machines() -> None:
    asyncio.run(_ping_all_machines())


async def _check_machine_reachability_now(machine_id: str) -> dict[str, Any]:
    """The same check for one machine right now rather than every machine
    that happens to be due. Backs the Monitoring tab's "Refresh now" button
    (`app.web.routes.machines.refresh_machine_monitoring_endpoint`), run
    alongside `sample_machine_monitoring` so one click refreshes both of
    that tab's history sources instead of only the CPU/RAM/disk/services
    one."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        app_settings = await get_or_create_app_settings(session)
        results = await _check_and_record(
            session, [machine], concurrency=app_settings.reachability_check_concurrency
        )
        return {"ok": True, "reachable": results[0][1].reachable}


@celery_app.task(
    name="app.tasks.jobs.check_machine_reachability_now",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_reachability_now(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_check_machine_reachability_now(machine_id))



async def _record_disk_history(session: AsyncSession, machine: Machine) -> None:
    """The facts' S.M.A.R.T. readings into each disk's own history
    (`app.services.disk_history`), and one notification for what got
    worse. A failure here never fails the facts refresh."""
    try:
        app_settings = await get_or_create_app_settings(session)
        events = await disk_history.record(
            session, machine, disk_history.DiskThresholds.from_settings(app_settings)
        )
        await session.commit()
    except Exception:
        logger.warning("Disk history for %s failed", machine.name, exc_info=True)
        await session.rollback()
        # The rollback expired it; the caller goes on with this machine.
        await session.refresh(machine)
        return
    await health_events.notify_disk_events(session, machine, events)

@background_problems.track("facts")
async def _refresh_machine_facts(machine_id: str) -> dict[str, Any]:
    """Connect to one machine and refresh its OS/kernel/arch/CPU/RAM/disk/
    uptime/process-count facts. Requires a pinned host key — machines
    without one are skipped."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            facts = await gather_facts(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_machine_facts failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        before = config_drift.snapshot(machine)
        previous_reboot_required = machine.reboot_required
        previous_backups = machine.pve_backups
        previous_pbs = machine.pbs_data
        previous_pmg = machine.pmg_data
        machine.discovered_hostname = facts["hostname"]
        machine.os_version = facts["os_version"]
        machine.os_id = facts["os_id"]
        machine.kernel_version = facts["kernel_version"]
        machine.cpu_architecture = facts["cpu_architecture"]
        machine.cpu_cores = facts["cpu_cores"]
        machine.cpu_model = facts["cpu_model"]
        machine.ram_bytes = facts["ram_bytes"]
        machine.ram_speed_mhz = facts["ram_speed_mhz"]
        machine.disks = facts["disks"]
        machine.reboot_required = facts["reboot_required"]
        machine.uptime_seconds = facts["uptime_seconds"]
        machine.process_count = facts["process_count"]
        machine.filesystems = facts["filesystems"]
        machine.network_interfaces = facts["network_interfaces"]
        machine.listening_ports = facts["listening_ports"]
        machine.admin_users = facts["admin_users"]
        machine.login_users = facts["login_users"]
        machine.is_physical = facts["is_physical"]
        machine.virtualization = facts.get("virtualization") or machine.virtualization
        machine.boot_id = facts.get("boot_id")
        machine.mac_addresses = facts.get("mac_addresses") or machine.mac_addresses
        # A fact that stopped being readable keeps its last value: a serial
        # number does not change because dmidecode failed once.
        machine.hw_vendor = facts.get("hw_vendor") or machine.hw_vendor
        machine.hw_model = facts.get("hw_model") or machine.hw_model
        machine.hw_serial = facts.get("hw_serial") or machine.hw_serial
        machine.smart_devices = facts["smart_devices"]
        machine.pci_devices = facts.get("pci_devices")
        machine.usb_devices = facts.get("usb_devices")
        machine.ipmi = facts.get("ipmi")
        machine.firewall = facts.get("firewall")
        machine.fail2ban = facts.get("fail2ban")
        machine.pve_version = facts.get("pve_version")
        machine.pve_storage = facts.get("pve_storage")
        machine.pve_backups = facts.get("pve_backups")
        machine.pve_failed_tasks = facts.get("pve_failed_tasks")
        machine.pve_guest_backups = facts.get("pve_guest_backups")
        machine.pve_guest_details = facts.get("pve_guest_details")
        machine.pbs_version = facts.get("pbs_version")
        machine.pbs_data = facts.get("pbs_data")
        machine.pmg_version = facts.get("pmg_version")
        machine.pmg_data = facts.get("pmg_data")
        machine.facts_updated_at = datetime.now(UTC)
        await session.commit()
        await config_drift.record_fact_changes(
            session, machine, config_drift.diff_snapshots(before, config_drift.snapshot(machine))
        )
        await health_events.notify_facts_changes(
            session,
            machine,
            previous_reboot_required=previous_reboot_required,
            previous_backups=previous_backups,
            previous_pbs=previous_pbs,
            previous_pmg=previous_pmg,
        )
        await _record_disk_history(session, machine)
        await machine_health.refresh(session, machine)
        await publish_machine_event(machine_id, KIND_FACTS)
        has_snapshots = bool(machine.pve_debcontrol_snapshots)
        has_watched_files = bool(await watched_files.list_files(session, machine.id))

    if has_snapshots:
        check_debcontrol_snapshots.delay(machine_id)
    if has_watched_files:
        check_watched_files.delay(machine_id)
    return {"ok": True}


async def _check_watched_files(machine_id: str) -> dict[str, Any]:
    """Read one machine's watched files and record what changed since the
    last reading (`app.services.watched_files`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        rows = await watched_files.list_files(session, machine.id)
        if not rows:
            return {"ok": True, "changed": 0}
        secret = await resolve_machine_credential(machine, session)
        try:
            result = await run_command(
                machine,
                secret,
                watched_files.build_command([row.path for row in rows]),
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("check_watched_files failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}
        readings = watched_files.parse_output(result.output, len(rows))
        now = datetime.now(UTC)
        changes = []
        for index, row in enumerate(rows):
            if index not in readings:
                continue
            state, content = readings[index]
            change = watched_files.apply_reading(row, state, content, now)
            if change is not None:
                changes.append(change)
        await session.commit()
        await watched_files.record_changes(session, machine, changes)
        return {"ok": True, "changed": len(changes)}


@celery_app.task(
    name="app.tasks.jobs.check_watched_files",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_watched_files(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_check_watched_files(machine_id))


async def _check_debcontrol_snapshots(machine_id: str) -> int:
    """Check the snapshots debcontrol took on one Proxmox host against the
    host: the ones removed there are forgotten here
    (`app.services.update_snapshots`). Returns how many are left."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None or not machine.host_key_fingerprint:
            return 0
        return await update_snapshots.refresh_host(
            session, machine, app_settings.ssh_connect_timeout
        )


@celery_app.task(name="app.tasks.jobs.check_debcontrol_snapshots")
def check_debcontrol_snapshots(machine_id: str) -> int:
    return asyncio.run(_check_debcontrol_snapshots(machine_id))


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
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS + 660,
)
def rollback_to_snapshot(run_id: str) -> dict[str, Any]:
    return asyncio.run(_rollback_to_snapshot(run_id))


@celery_app.task(name="app.tasks.jobs.refresh_machine_facts")
def refresh_machine_facts(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_refresh_machine_facts(machine_id))


async def _refresh_all_machine_facts() -> None:
    """Periodic sweep scheduling a facts refresh for every machine with a
    pinned host key. Its cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) is owned
    by Celery Beat — see `app.tasks.celery_app` — and a machine may raise
    its own interval via `Machine.facts_refresh_interval_seconds` (see
    `_due_machines`).

    This only *enqueues* per-machine tasks rather than awaiting them inline,
    so a slow or unreachable machine can't make this sweep itself run long
    enough to hit the default task time limit — each `refresh_machine_facts`
    task gets its own budget instead.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Machine)
            .options(*without_details())
            .where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machines = _due_machines(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.facts_updated_at,
            override_seconds=lambda m: m.facts_refresh_interval_seconds,
            global_default_seconds=app_settings.facts_refresh_interval_seconds,
            now=datetime.now(UTC),
        )
        machine_ids = [m.id for m in machines]

    for machine_id in machine_ids:
        refresh_machine_facts.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_facts")
def refresh_all_machine_facts() -> None:
    asyncio.run(_refresh_all_machine_facts())


@background_problems.track("packages")
async def _refresh_machine_packages(machine_id: str) -> dict[str, Any]:
    """Connect to one machine and refresh its installed-package snapshot
    (apt/flatpak/snap, with versions). Requires a pinned host key — machines
    without one are skipped. Replaces the machine's whole `MachinePackage`
    set in one transaction (delete-then-bulk-insert) rather than diffing,
    since this is a snapshot of "what's installed right now," not a
    history."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            packages = await gather_packages(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_machine_packages failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        await session.execute(
            delete(MachinePackage).where(MachinePackage.machine_id == machine.id)
        )
        session.add_all(
            MachinePackage(
                machine_id=machine.id,
                source=entry["source"],
                name=entry["name"],
                version=entry["version"],
                held=entry["held"],
            )
            for entry in packages
        )
        machine.packages_updated_at = datetime.now(UTC)
        await session.commit()
        await publish_machine_event(machine_id, KIND_PACKAGES)

        return {"ok": True, "package_count": len(packages)}


@celery_app.task(name="app.tasks.jobs.refresh_machine_packages")
def refresh_machine_packages(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_refresh_machine_packages(machine_id))


async def _refresh_all_machine_packages() -> None:
    """Periodic sweep scheduling a package refresh for every machine with a
    pinned host key — same fan-out pattern (and the same
    `FACTS_REFRESH_INTERVAL_SECONDS` Beat cadence) as
    `_refresh_all_machine_facts`, for the same reason: this only enqueues, it
    never awaits the refreshes inline, so one slow/unreachable machine can't
    hold up the rest.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        refresh_machine_packages.delay(str(machine_id))


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _service_usage(
    entry: ServiceEntry,
    previous: MachineService | None,
    elapsed_seconds: float | None,
    cpu_cores: int | None,
) -> dict[str, Any]:
    """This refresh's CPU%/memory columns for one unit. CPU% is the unit's
    CPU-time delta since the previous refresh over the wall-clock time
    between the two, as a share of the whole machine (all cores = 100%) —
    so it's only computed when the previous row is from the *same* run of
    the unit (same `active_enter_monotonic`) and the counter grew. Peaks
    carry over only within that same run too."""
    usage: dict[str, Any] = {
        "cpu_usage_nsec": entry["cpu_usage_nsec"],
        "active_enter_monotonic": entry["active_enter_monotonic"],
        "memory_bytes": entry["memory_bytes"],
        "cpu_percent": None,
        "cpu_percent_peak": None,
        "memory_peak_bytes": entry["memory_peak_bytes"],
    }
    same_run = (
        previous is not None
        and entry["active_enter_monotonic"] is not None
        and previous.active_enter_monotonic == entry["active_enter_monotonic"]
    )
    if (
        same_run
        and previous is not None
        and elapsed_seconds
        and elapsed_seconds > 0
        and entry["cpu_usage_nsec"] is not None
        and previous.cpu_usage_nsec is not None
        and entry["cpu_usage_nsec"] >= previous.cpu_usage_nsec
    ):
        busy_seconds = (entry["cpu_usage_nsec"] - previous.cpu_usage_nsec) / 1e9
        usage["cpu_percent"] = round(
            busy_seconds / elapsed_seconds / max(cpu_cores or 1, 1) * 100, 3
        )
    peaks = [usage["cpu_percent"]]
    if same_run and previous is not None:
        peaks.append(previous.cpu_percent_peak)
    known_peaks = [p for p in peaks if p is not None]
    usage["cpu_percent_peak"] = max(known_peaks) if known_peaks else None
    if usage["memory_peak_bytes"] is None:
        memory_peaks = [entry["memory_bytes"]]
        if same_run and previous is not None:
            memory_peaks.append(previous.memory_peak_bytes)
        known = [m for m in memory_peaks if m is not None]
        usage["memory_peak_bytes"] = max(known) if known else None
    return usage


@background_problems.track("services")
async def _refresh_machine_services(machine_id: str) -> dict[str, Any]:
    """Connect to one machine and refresh its systemd service-unit
    snapshot. Requires a pinned host key — machines without one are
    skipped. Same delete-then-bulk-insert replace as
    `_refresh_machine_packages`, and the same reasoning: a snapshot of
    "what's running right now," not a history of state changes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            services = await gather_services(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_machine_services failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        now = datetime.now(UTC)
        previous_result = await session.execute(
            select(MachineService).where(MachineService.machine_id == machine.id)
        )
        previous = {row.unit: row for row in previous_result.scalars().all()}
        elapsed_seconds = (
            (now - _as_utc(machine.services_updated_at)).total_seconds()
            if machine.services_updated_at
            else None
        )

        await session.execute(
            delete(MachineService).where(MachineService.machine_id == machine.id)
        )
        session.add_all(
            MachineService(
                machine_id=machine.id,
                unit=entry["unit"][:255],
                load_state=entry["load_state"][:32],
                active_state=entry["active_state"][:32],
                sub_state=entry["sub_state"][:32],
                description=entry["description"][:500],
                **_service_usage(
                    entry, previous.get(entry["unit"]), elapsed_seconds, machine.cpu_cores
                ),
            )
            for entry in services
        )
        machine.services_updated_at = now
        await session.commit()
        await publish_machine_event(machine_id, KIND_SERVICES)

        return {"ok": True, "service_count": len(services)}


@celery_app.task(name="app.tasks.jobs.refresh_machine_services")
def refresh_machine_services(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_refresh_machine_services(machine_id))


async def _refresh_all_machine_services() -> None:
    """Periodic sweep scheduling a service-list refresh for every machine
    with a pinned host key — same fan-out pattern and cadence
    (`FACTS_REFRESH_INTERVAL_SECONDS`) as `_refresh_all_machine_packages`."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        refresh_machine_services.delay(str(machine_id))


def _note_host_key_change(machine: Machine, exc: SSHConnectionError) -> bool:
    """Record on `machine` that it answered with a different key than the
    pinned one, if that is what `exc` says and it isn't recorded already.
    Called from the monitoring sample: the one connection every pinned
    machine gets regularly, so it is where a changed key is noticed.
    Returns whether anything changed."""
    presented = exc.presented_fingerprint if isinstance(exc, HostKeyMismatchError) else None
    if not presented or presented == machine.host_key_changed_fingerprint:
        return False
    machine.host_key_changed_fingerprint = presented
    machine.host_key_changed_at = datetime.now(UTC)
    return True


def _is_deadlock(exc: BaseException) -> bool:
    """PostgreSQL ended this transaction to break a deadlock (SQLSTATE
    40P01). Repeating it a moment later normally works."""
    orig = getattr(exc, "orig", None)
    return (
        getattr(orig, "sqlstate", None) == "40P01"
        or getattr(orig, "pgcode", None) == "40P01"
        or "deadlock detected" in str(exc)
    )


@background_problems.track("monitoring")
async def _sample_machine_monitoring(machine_id: str) -> dict[str, Any]:
    """`_take_monitoring_sample`, once more after a short pause when
    PostgreSQL picked its commit to break a deadlock. Seen with
    TimescaleDB around midnight UTC, when the first rows of a new day's
    chunk arrive from several machines at once."""
    try:
        return await _take_monitoring_sample(machine_id)
    except DBAPIError as exc:
        if not _is_deadlock(exc):
            raise
        logger.info("Monitoring sample of %s hit a deadlock; trying again", machine_id)
        await asyncio.sleep(0.5 + secrets.randbelow(1500) / 1000)
        return await _take_monitoring_sample(machine_id)


async def _take_monitoring_sample(machine_id: str) -> dict[str, Any]:
    """Connect to one machine and take one CPU/RAM/disk/failed-services
    sample for the Monitoring tab. Requires a pinned host key — machines
    without one are skipped. Unlike facts/packages/services, this *appends*
    a new row rather than replacing a snapshot — it's a history, purged
    separately by `purge_old_monitoring_samples`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            sample = await gather_monitoring_sample(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                connectivity=(
                    (app_settings.connectivity_internet_target, app_settings.connectivity_dns_name)
                    if app_settings.connectivity_checks_enabled
                    else None
                ),
            )
        except SSHConnectionError as exc:
            logger.warning("sample_machine_monitoring failed for %s: %s", machine.name, exc)
            if _note_host_key_change(machine, exc):
                await session.commit()
                await publish_machine_event(machine_id, KIND_STATUS)
            await machine_health.refresh(
                session,
                machine,
                error=str(exc) or type(exc).__name__,
                # Reachable and signed in, only too slow: not an SSH failure.
                error_kind="timeout" if isinstance(exc, CommandTimeoutError) else None,
            )
            return {"ok": False, "error": str(exc)}

        # Kept, but something near the end of the command was too slow.
        timed_out_at = sample.get("timed_out_at")
        await background_problems.note(
            machine_id,
            "monitoring_slow",
            {
                "ok": False,
                "error": "The sample was stored, but the command on the machine did not "
                f"finish in time (it was at {timed_out_at}).",
            }
            if timed_out_at
            else {"ok": True},
        )

        # Connected with the pinned key — whatever answered differently
        # before (if anything did) is gone.
        if machine.host_key_changed_fingerprint is not None:
            machine.host_key_changed_fingerprint = None
            machine.host_key_changed_at = None

        now = datetime.now(UTC)
        previous_sample = (
            await session.execute(
                select(MachineMonitoringSample)
                .where(MachineMonitoringSample.machine_id == machine.id)
                .order_by(MachineMonitoringSample.sampled_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        previous_smart = previous_sample.smart_disks if previous_sample else None
        previous_failed_units = machine.failed_units
        # Units that fail in every container (a failed /sys/kernel mount)
        # are not problems there (app.services.platform_expectations).
        failed_units = platform_expectations.filter_failed_units(
            machine, sample.get("failed_units")
        )
        failed_count = (
            len(failed_units) if failed_units is not None else sample["failed_services_count"]
        )
        previous_zfs_pools = machine.zfs_pools
        previous_ups = machine.ups_devices
        reached: dict[str, Any] = dict(sample.get("connectivity") or {})
        new_sample = MachineMonitoringSample(
            machine_id=machine.id,
            sampled_at=now,
            cpu_percent=sample["cpu_percent"],
            cpu_user_percent=sample.get("cpu_user_percent"),
            cpu_system_percent=sample.get("cpu_system_percent"),
            cpu_iowait_percent=sample.get("cpu_iowait_percent"),
            gateway_latency_ms=reached.get("gateway_latency_ms"),
            gateway_loss_percent=reached.get("gateway_loss_percent"),
            internet_latency_ms=reached.get("internet_latency_ms"),
            internet_loss_percent=reached.get("internet_loss_percent"),
            dns_ok=reached.get("dns_ok"),
            dns_ms=reached.get("dns_ms"),
            ntp_synced=reached.get("ntp_synced"),
            ntp_offset_ms=reached.get("ntp_offset_ms"),
            load1=sample["load1"],
            load5=sample["load5"],
            load15=sample["load15"],
            ram_used_bytes=sample["ram_used_bytes"],
            ram_total_bytes=sample["ram_total_bytes"],
            ram_arc_bytes=sample.get("ram_arc_bytes"),
            ram_cache_bytes=sample.get("ram_cache_bytes"),
            network_io=sample["network_io"],
            disk_io=sample["disk_io"],
            filesystems=sample["filesystems"],
            failed_services_count=failed_count,
            sensor_temps=sample["sensor_temps"],
            sensor_fans=sample["sensor_fans"],
            smart_disks=sample["smart_disks"],
            cpu_energy_uj=sample["cpu_energy_uj"],
            gpu_power_watts=sample["gpu_power_watts"],
            gpus=sample["gpus"],
            docker_stats=[
                {
                    "name": c["name"],
                    "cpu_percent": c["cpu_percent"],
                    "mem_bytes": c["mem_bytes"],
                    "net_rx_bytes": c["net_rx_bytes"],
                    "net_tx_bytes": c["net_tx_bytes"],
                    "block_read_bytes": c.get("block_read_bytes"),
                    "block_write_bytes": c.get("block_write_bytes"),
                }
                for c in sample["docker_containers"]
                if c["state"] == "running"
            ],
        )
        session.add(new_sample)
        vanished_series.note(machine, new_sample, now)
        await power_costs.add_sample(
            session,
            machine,
            previous_sample,
            new_sample,
            machine.monitoring_interval_seconds or app_settings.monitoring_interval_seconds,
        )
        machine.docker_status = sample["docker_status"]
        machine.network_links = sample.get("network_links") or None
        machine.default_gateway = reached.get("gateway")
        machine.zfs_pools = sample.get("zfs_pools")
        machine.ups_devices = sample.get("ups_devices")
        previous_sampled = machine.monitoring_updated_at
        machine.pve_guests = proxmox_with_guest_rates(
            machine.pve_guests,
            sample.get("pve_guests"),
            (
                now
                - (
                    previous_sampled
                    if previous_sampled.tzinfo
                    else previous_sampled.replace(tzinfo=UTC)
                )
            ).total_seconds()
            if previous_sampled is not None
            else None,
        )
        machine.pve_resources = sample.get("pve_resources")
        previous_cluster = machine.pve_cluster
        machine.pve_cluster = sample.get("pve_cluster")
        machine.failed_units = failed_units
        # To tell which containers are new (Docker → Settings defaults).
        previous_containers = machine.docker_containers
        machine.docker_containers = (
            sample["docker_containers"] if sample["docker_status"] == "ok" else None
        )
        # Container events: read from where this sample left off next time.
        # The first sample after an upgrade (no marker yet) read none.
        incidents = container_events.classify(sample.get("docker_events") or [])
        if sample.get("docker_clock") is not None:
            machine.docker_events_since = sample.get("docker_clock")
        machine.monitoring_updated_at = now
        await session.commit()
        if incidents:
            await container_events.notify_incidents(session, machine, incidents)
        if machine.docker_status == "ok":
            await _after_docker_sample(session, machine, app_settings, previous_containers)
        await health_events.notify_monitoring_changes(
            session,
            machine,
            previous_failed_units=previous_failed_units,
            previous_smart_disks=previous_smart,
            current_smart_disks=sample["smart_disks"],
            previous_zfs_pools=previous_zfs_pools,
            previous_cluster=previous_cluster,
            previous_ups=previous_ups,
        )
        await machine_health.refresh(session, machine)
        # The Overview's live cards (no browser notification for this one).
        await publish_machine_event(machine_id, KIND_MONITORING)

        return {"ok": True}


async def _after_docker_sample(
    session: AsyncSession,
    machine: Machine,
    app_settings: AppSettings,
    previous_containers: list[Any] | None,
) -> None:
    """Defaults for new containers, autoheal and the automatic endpoint
    checks, after a sample with Docker in it. None may cost the sample
    itself."""
    try:
        added = await docker_daemon.apply_container_defaults(
            session,
            machine,
            previous_containers,
            app_settings,
            protected_project=await docker_jobs.protected_project(session, machine),
        )
        if added:
            await session.commit()
    except Exception:
        logger.warning("Container defaults failed for %s", machine.name, exc_info=True)
        await session.rollback()
    try:
        await autoheal.apply(session, machine)
    except Exception:
        logger.warning("Autoheal failed for %s", machine.name, exc_info=True)
        await session.rollback()
    try:
        await docker_endpoint_checks.sync(
            session, machine, enabled=app_settings.docker_endpoint_checks
        )
    except Exception:
        logger.warning("Container endpoint checks failed for %s", machine.name, exc_info=True)
        await session.rollback()


@celery_app.task(
    name="app.tasks.jobs.sample_machine_monitoring",
    # The `sleep 1` baked into MONITORING_COMMAND plus normal SSH connect
    # overhead — comfortably under a minute even for a slow/distant host.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def sample_machine_monitoring(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_sample_machine_monitoring(machine_id))


async def _machine_and_secret(
    session: AsyncSession, machine_id: str
) -> tuple[Machine, str | None] | str:
    """The machine and its credential, or why there's nothing to connect to."""
    machine = await session.get(Machine, uuid.UUID(machine_id))
    if machine is None:
        return "Machine not found."
    if not machine.host_key_fingerprint:
        return "No pinned host key fingerprint yet."
    return machine, await resolve_machine_credential(machine, session)


async def _list_machine_processes(
    machine_id: str, sort: str, limit: int, include_args: bool
) -> dict[str, Any]:
    """The Overview's top processes, read now (`app.ssh.processes`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await _machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            listing = await processes.read_processes(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                "memory" if sort == "memory" else "cpu",
                limit,
                include_args=include_args,
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {"ok": True, **listing.as_dict()}


@celery_app.task(
    name="app.tasks.jobs.list_machine_processes", time_limit=_SSH_TASK_TIME_LIMIT_SECONDS
)
def list_machine_processes(
    machine_id: str, sort: str = "cpu", limit: int = 25, include_args: bool = False
) -> dict[str, Any]:
    return run_in_worker_loop(_list_machine_processes(machine_id, sort, limit, include_args))


async def _machine_process_detail(
    machine_id: str, pid: int, include_args: bool
) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await _machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            detail = await processes.read_process(
                machine, secret, app_settings.ssh_connect_timeout, pid, include_args=include_args
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {"ok": True, "process": detail}


@celery_app.task(
    name="app.tasks.jobs.machine_process_detail", time_limit=_SSH_TASK_TIME_LIMIT_SECONDS
)
def machine_process_detail(
    machine_id: str, pid: int, include_args: bool = False
) -> dict[str, Any]:
    return run_in_worker_loop(_machine_process_detail(machine_id, pid, include_args))


async def _signal_machine_process(
    machine_id: str, pid: int, start_ticks: int, signal: str
) -> dict[str, Any]:
    """Send TERM or KILL to one process — only if it is still the one
    shown (same start time). The caller audits the outcome."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await _machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "outcome": "error", "error": found}
        machine, secret = found
        try:
            outcome = await processes.send_signal(
                machine, secret, app_settings.ssh_connect_timeout, pid, start_ticks, signal
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError, ValueError) as exc:
            return {"ok": False, "outcome": "error", "error": str(exc) or type(exc).__name__}
        return {"ok": outcome == "ok", "outcome": outcome}


@celery_app.task(
    name="app.tasks.jobs.signal_machine_process", time_limit=_SSH_TASK_TIME_LIMIT_SECONDS
)
def signal_machine_process(
    machine_id: str, pid: int, start_ticks: int, signal: str
) -> dict[str, Any]:
    return asyncio.run(_signal_machine_process(machine_id, pid, start_ticks, signal))


async def _test_machine_connectivity(machine_id: str) -> dict[str, Any]:
    """The Overview's "Test connectivity": gateway, internet target, DNS
    and NTP from the machine, now, with more pings than a sample."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await _machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            reading = await connectivity_probe.run_test(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                app_settings.connectivity_internet_target,
                app_settings.connectivity_dns_name,
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {
            "ok": True,
            "internet_target": app_settings.connectivity_internet_target,
            "dns_name": app_settings.connectivity_dns_name,
            **reading,
        }


@celery_app.task(
    name="app.tasks.jobs.test_machine_connectivity", time_limit=_SSH_TASK_TIME_LIMIT_SECONDS
)
def test_machine_connectivity(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_test_machine_connectivity(machine_id))


async def _monitor_all_machines() -> None:
    """Periodic sweep scheduling a monitoring sample for every machine with
    a pinned host key, minus whichever aren't due yet under their own
    `Machine.monitoring_interval_seconds` override (see `_due_machines`) —
    same fan-out-only pattern as the other sweeps, cadence owned by Celery
    Beat (`MONITORING_INTERVAL_SECONDS`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Machine)
            .options(*without_details())
            .where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machines = _due_machines(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.monitoring_updated_at,
            override_seconds=lambda m: m.monitoring_interval_seconds,
            global_default_seconds=app_settings.monitoring_interval_seconds,
            now=datetime.now(UTC),
        )
        machine_ids = [m.id for m in machines]

    for machine_id in machine_ids:
        sample_machine_monitoring.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.monitor_all_machines")
def monitor_all_machines() -> None:
    asyncio.run(_monitor_all_machines())


async def _evaluate_notification_conditions() -> None:
    """Periodic sweep re-evaluating every enabled `NotificationRule` that
    has `conditions` set (CPU/RAM/disk/facts thresholds — see
    `app.db.models.notification_condition`, `app.services.condition_fields`)
    against every active machine in that rule's scope. Cadence owned by
    Celery Beat (`AppSettings.notification_condition_check_interval_seconds`).

    Reads only already-fresh rows written by `_ping_all_machines`/
    `_monitor_all_machines`/the facts sweep — no new SSH work of its own,
    so this is cheap even at fleet scale. One query for the latest
    `MachineMonitoringSample` per machine (`DISTINCT ON`, Postgres-native —
    this app has no other supported database), not one query per machine.

    A rule notifies only on the true transition into "all its conditions
    match" (and again after a false→true cycle), optionally delayed until
    the match has held continuously for `sustained_seconds` — see
    `NotificationConditionState`'s docstring for why that state has to be
    DB-persisted here (evaluation happens on its own sweep, not inside the
    same tick that wrote the sample). One rule/machine's error is caught
    and logged individually so a single bad condition can't abort the
    sweep for every other rule/machine.
    """
    async with db_session.AsyncSessionLocal() as session:
        rules = list(
            (
                await session.execute(
                    select(NotificationRule).where(NotificationRule.enabled.is_(True))
                )
            )
            .scalars()
            .all()
        )
        rules = [r for r in rules if r.conditions]
        if not rules:
            return

        machines = list(
            (await session.execute(select(Machine).where(Machine.is_active))).scalars().all()
        )
        if not machines:
            return

        # Newest sample per machine via a GROUP BY/MAX join rather than
        # Postgres' DISTINCT ON — portable (the test suite runs on SQLite,
        # where DISTINCT ON was silently ignored and is deprecated as of
        # SQLAlchemy 2.1) and served by the (machine_id, sampled_at) index.
        newest = (
            select(
                MachineMonitoringSample.machine_id,
                func.max(MachineMonitoringSample.sampled_at).label("newest_at"),
            )
            .group_by(MachineMonitoringSample.machine_id)
            .subquery()
        )
        latest_samples = (
            (
                await session.execute(
                    select(MachineMonitoringSample).join(
                        newest,
                        (MachineMonitoringSample.machine_id == newest.c.machine_id)
                        & (MachineMonitoringSample.sampled_at == newest.c.newest_at),
                    )
                )
            )
            .scalars()
            .all()
        )
        sample_by_machine = {s.machine_id: s for s in latest_samples}

        existing_states = (
            (await session.execute(select(NotificationConditionState))).scalars().all()
        )
        state_by_key = {(s.rule_id, s.machine_id): s for s in existing_states}

        now = datetime.now(UTC)
        for rule in rules:
            in_scope = [m for m in machines if _rule_matches_scope(rule, m)]
            rule_sustain = max(
                (c.sustained_seconds or 0 for c in rule.conditions), default=0
            )
            for machine in in_scope:
                try:
                    sample = sample_by_machine.get(machine.id)
                    matched = all(
                        evaluate_condition(
                            c.field, c.operator, c.value, machine, sample, c.mount_point
                        )
                        for c in rule.conditions
                    )
                    state = state_by_key.get((rule.id, machine.id))
                    if state is None:
                        state = NotificationConditionState(rule_id=rule.id, machine_id=machine.id)
                        session.add(state)
                        state_by_key[(rule.id, machine.id)] = state

                    if not matched:
                        if state.matched:
                            state.matched = False
                            state.first_matched_at = None
                            state.notified_at = None
                        continue

                    if not state.matched:
                        state.matched = True
                        state.first_matched_at = now
                        state.notified_at = None
                    if state.first_matched_at is None:
                        state.first_matched_at = now

                    held_seconds = (now - (state.first_matched_at or now)).total_seconds()
                    if held_seconds < rule_sustain or state.notified_at is not None:
                        continue

                    state.notified_at = now
                    summary = "; ".join(
                        summarize_condition(c.field, c.operator, c.value, c.mount_point)
                        for c in rule.conditions
                    )
                    await notify(
                        session,
                        NotificationEventType.CONDITION_MATCHED,
                        machine=machine,
                        context={"rule_name": rule.name, "condition_summary": summary},
                    )
                except Exception:
                    logger.warning(
                        "Condition evaluation failed for rule=%s machine=%s",
                        rule.id,
                        machine.id,
                        exc_info=True,
                    )
        await session.commit()


@celery_app.task(name="app.tasks.jobs.evaluate_notification_conditions")
def evaluate_notification_conditions() -> None:
    asyncio.run(_evaluate_notification_conditions())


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


@celery_app.task(name="app.tasks.jobs.purge_old_monitoring_samples")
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


@celery_app.task(name="app.tasks.jobs.downsample_old_monitoring_samples")
def downsample_old_monitoring_samples() -> None:
    asyncio.run(_downsample_old_monitoring_samples())


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_packages")
def refresh_all_machine_packages() -> None:
    asyncio.run(_refresh_all_machine_packages())


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_services")
def refresh_all_machine_services() -> None:
    asyncio.run(_refresh_all_machine_services())


def _truncate_output(output: str) -> str:
    if len(output) <= _MAX_STORED_OUTPUT_CHARS:
        return output
    return "[... output truncated ...]\n" + output[-_MAX_STORED_OUTPUT_CHARS:]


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
            or _as_utc(run.heartbeat_at) != datetime.fromisoformat(claimed_at)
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
            run.output = _truncate_output(text)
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
    run.output = _truncate_output(output)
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
    run.output = _truncate_output(f"{run.output or ''}\n{_NOTE_PREFIX}{note}".lstrip("\n"))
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
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def run_machine_update(run_id: str) -> None:
    with contextlib.suppress(_TryLaterError):
        asyncio.run(_run_machine_update(run_id))


@celery_app.task(
    name="app.tasks.jobs.resume_machine_update",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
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
    run.output = _truncate_output(f"{run.output or ''}\n\n[debcontrol] {note}")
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
            run.output = _truncate_output(f"{run.output or ''}\n\n[debcontrol] {note}")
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
                run.output = _truncate_output(result.output)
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
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def rollback_machine_update(run_id: str) -> None:
    asyncio.run(_rollback_machine_update(run_id))


@background_problems.track("updates")
async def _check_machine_updates(machine_id: str) -> dict[str, Any]:
    """Dry-run: refresh the apt cache and record how many apt packages,
    flatpak apps, and snaps are upgradable, without installing anything.
    apt requires root/sudo, same as `run_machine_update`; flatpak/snap
    listing never does — see `app.ssh.updates`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await check_updates(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("check_machine_updates failed for %s: %s", machine.name, exc)
            machine.updates_check_error = str(exc)[:1024]
            await session.commit()
            await publish_machine_event(machine_id, KIND_UPDATES)
            return {"ok": False, "error": str(exc)}

        machine.updates_checked_at = datetime.now(UTC)
        # flatpak/snap listing runs independently of the apt step in the
        # remote script, so their counts/lists are meaningful even when
        # apt's own refresh below failed — record them either way.
        machine.flatpak_upgradable_count = result.flatpak_upgradable_count
        machine.snap_upgradable_count = result.snap_upgradable_count
        machine.flatpak_upgradable_packages = [dict(p) for p in result.flatpak_upgradable_packages]
        machine.snap_upgradable_packages = [dict(p) for p in result.snap_upgradable_packages]
        if result.held_packages is not None:
            machine.apt_held_packages = result.held_packages

        if result.exit_status == 0:
            machine.updates_check_error = None
            previous_packages = machine.apt_upgradable_packages
            machine.upgradable_count = result.upgradable_count
            machine.security_upgradable_count = result.security_upgradable_count
            upgradable = [dict(p) for p in result.apt_upgradable_packages]
            machine.apt_upgradable_packages = upgradable
            await session.commit()
            await config_drift.record_new_security_updates(
                session,
                machine,
                config_drift.new_security_packages(
                    previous_packages, upgradable
                ),
            )
            await machine_health.refresh(session, machine)
            await publish_machine_event(machine_id, KIND_UPDATES)
            return {"ok": True}

        # `apt-get update` itself failed (commonly: no passwordless sudo
        # configured for this machine yet) — record that we tried and when,
        # but leave the apt counts/list as "unknown" rather than implying 0
        # updates.
        machine.upgradable_count = None
        machine.security_upgradable_count = None
        machine.apt_upgradable_packages = None
        error = f"apt-get update exited with status {result.exit_status}."
        # apt's own last lines say why (an unreachable mirror, an expired
        # key, no sudo) — kept so the Updates tab can show them.
        tail = "\n".join(result.output.strip().splitlines()[-6:])
        machine.updates_check_error = f"{error}\n{tail}".strip()[:1024]
        await session.commit()
        await machine_health.refresh(session, machine)
        await publish_machine_event(machine_id, KIND_UPDATES)
        logger.warning("check_machine_updates failed for %s: %s", machine.name, error)
        return {"ok": False, "error": error}


@celery_app.task(
    name="app.tasks.jobs.check_machine_updates",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_updates(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_check_machine_updates(machine_id))


async def _set_machine_package_hold(machine_id: str, package: str, hold: bool) -> dict[str, Any]:
    """`apt-mark hold`/`unhold` one package, then keep
    `Machine.apt_held_packages` in step with the result right away (the
    next update check refreshes it from the machine anyway)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        secret = await resolve_machine_credential(machine, session)
        try:
            result = await set_package_hold(
                machine,
                secret,
                package,
                hold=hold,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("set_machine_package_hold failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}
        if result.exit_status != 0:
            return {"ok": False, "error": result.output.strip()[-500:] or "apt-mark failed."}
        held = set(machine.apt_held_packages or [])
        if hold:
            held.add(package)
        else:
            held.discard(package)
        machine.apt_held_packages = sorted(held)
        await session.commit()
        await publish_machine_event(machine_id, KIND_UPDATES)
        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.set_machine_package_hold",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_machine_package_hold(machine_id: str, package: str, hold: bool) -> dict[str, Any]:
    return asyncio.run(_set_machine_package_hold(machine_id, package, hold))


async def _view_package_changelog(machine_id: str, package: str) -> dict[str, Any]:
    """The changelog of one pending apt update since the installed version
    (`app.ssh.updates.fetch_changelog`) — read-only, nothing stored."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        installed = next(
            (
                str(p.get("current_version") or "") or None
                for p in machine.apt_upgradable_packages or []
                if p.get("name") == package
            ),
            None,
        )
        secret = await resolve_machine_credential(machine, session)
        try:
            text = await fetch_changelog(
                machine,
                secret,
                package,
                installed_version=installed,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("view_package_changelog failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "changelog": text, "installed_version": installed}


@celery_app.task(
    name="app.tasks.jobs.view_package_changelog",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_package_changelog(machine_id: str, package: str) -> dict[str, Any]:
    return asyncio.run(_view_package_changelog(machine_id, package))


async def _preview_machine_update(machine_id: str, strategy: str) -> dict[str, Any]:
    """Dry-run preview for the manual "Run update" flow
    (`GET /machines/{id}/updates/preview` in `app/web/routes/machines.py`):
    simulate the exact update sequence with apt's `-s` flag and report what
    would be installed/upgraded and, especially, what `autoremove` would
    remove — without changing anything on the machine. Nothing is persisted
    to the `Machine` row here (unlike `check_machine_updates` above) — this
    is a one-off, ephemeral view for whoever's looking at the preview page
    right now, not a fact worth keeping around after they navigate away."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await preview_update(
                machine,
                secret,
                UpgradeStrategy(strategy),
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("preview_machine_update failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

    if result.exit_status != 0:
        error = f"apt-get update exited with status {result.exit_status} while previewing."
        logger.warning("preview_machine_update failed for %s: %s", machine.name, error)
        return {"ok": False, "error": error}

    return {
        "ok": True,
        "to_install_or_upgrade": [dict(p) for p in result.to_install_or_upgrade],
        "to_remove": [dict(p) for p in result.to_remove],
    }


@celery_app.task(
    name="app.tasks.jobs.preview_machine_update",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def preview_machine_update(machine_id: str, strategy: str) -> dict[str, Any]:
    return asyncio.run(_preview_machine_update(machine_id, strategy))


async def _check_all_machine_updates() -> None:
    """Periodic sweep scheduling an update check for every machine with a
    pinned host key — same fan-out pattern (and the same
    `FACTS_REFRESH_INTERVAL_SECONDS` Beat cadence) as
    `_refresh_all_machine_facts`, for the same reason: this only enqueues, it
    never awaits the checks inline, so one slow/unreachable/misconfigured
    machine can't hold up the rest.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Machine.id).where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machine_ids = [row[0] for row in result.all()]

    for machine_id in machine_ids:
        check_machine_updates.delay(str(machine_id))


@celery_app.task(name="app.tasks.jobs.check_all_machine_updates")
def check_all_machine_updates() -> None:
    asyncio.run(_check_all_machine_updates())


async def _run_proxmox_guest_action(machine_id: str, vmid: int, action: str) -> dict[str, Any]:
    """Start / shut down / reboot / stop one Proxmox VE guest, then take a
    fresh monitoring sample so the Proxmox tab shows the new state."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        guest = proxmox_find_guest(machine.pve_guests, vmid)
        if guest is None:
            return {"ok": False, "error": f"No guest {vmid} on {machine.name}."}
        secret = await resolve_machine_credential(machine, session)
        try:
            status, output = await run_guest_action(
                machine, secret, guest, action, app_settings.ssh_connect_timeout
            )
        except (SSHConnectionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
    sample_machine_monitoring.delay(machine_id)
    if status != 0:
        return {"ok": False, "error": output or f"pvesh exited with status {status}."}
    return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.run_proxmox_guest_action",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_proxmox_guest_action(machine_id: str, vmid: int, action: str) -> dict[str, Any]:
    return asyncio.run(_run_proxmox_guest_action(machine_id, vmid, action))


async def _set_proxmox_guest_notes(machine_id: str, vmid: int, notes: str) -> dict[str, Any]:
    """Write one Proxmox VE guest's notes (its `description`), then keep
    them in `Machine.pve_guest_details` so the page shows them before the
    next facts refresh."""
    notes = proxmox_clean_notes(notes)
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        guest = proxmox_find_guest(machine.pve_guests, vmid)
        if guest is None:
            return {"ok": False, "error": f"No guest {vmid} on {machine.name}."}
        secret = await resolve_machine_credential(machine, session)
        try:
            status, output = await run_guest_notes(
                machine, secret, guest, notes, app_settings.ssh_connect_timeout
            )
        except (SSHConnectionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        if status != 0:
            return {"ok": False, "error": output or f"pvesh exited with status {status}."}
        details = dict(machine.pve_guest_details or {})
        entry = dict(details.get(str(vmid)) or {})
        entry["notes"] = notes
        details[str(vmid)] = entry
        machine.pve_guest_details = details
        await session.commit()
    return {"ok": True, "notes": notes}


@celery_app.task(
    name="app.tasks.jobs.set_proxmox_guest_notes",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_proxmox_guest_notes(machine_id: str, vmid: int, notes: str) -> dict[str, Any]:
    return asyncio.run(_set_proxmox_guest_notes(machine_id, vmid, notes))


async def _wake_machine(machine_id: str) -> dict[str, Any]:
    """Send a Wake-on-LAN packet for one machine through another managed
    machine on its network (`app.services.wake_on_lan`). Whether the
    machine comes up shows in the reachability check over the next
    minutes; this only reports that the packet went out."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        plan = await wake_on_lan.plan_for(session, machine)
        if plan is None:
            return {
                "ok": False,
                "error": (
                    "No way to wake this machine: its network card is not known yet, or no "
                    "reachable managed machine is on the same network."
                ),
            }
        relay = await session.get(Machine, plan.relay_id)
        if relay is None:
            return {"ok": False, "error": "The relay machine is gone."}
        secret = await resolve_machine_credential(relay, session)
        try:
            result = await run_command(
                relay,
                secret,
                wake_on_lan.build_command(plan),
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            return {"ok": False, "error": f"Could not send through {relay.name}: {exc}"}
        if wake_on_lan.NO_TOOL_MARKER in result.output:
            return {
                "ok": False,
                "error": (
                    f"{relay.name} has neither python3 nor wakeonlan/etherwake to send the packet."
                ),
            }
        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"{relay.name} could not send the packet: {result.output[-300:]}",
            }
        return {"ok": True, "relay": relay.name}


@celery_app.task(name="app.tasks.jobs.wake_machine", time_limit=_SSH_TASK_TIME_LIMIT_SECONDS)
def wake_machine(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_wake_machine(machine_id))


async def _run_security_audit(audit_id: str) -> None:
    """Run one pending `SecurityAudit`: debcontrol's own checks and Lynis
    on its machine (`app.ssh.lynis`), installing or updating Lynis first
    when the audit asks to, then keep the parsed report and drop the
    machine's oldest audits beyond `security_audit.KEEP_PER_MACHINE`.
    Either half is enough for a successful audit; `error` then says what
    the other one couldn't do."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        audit = await session.get(SecurityAudit, uuid.UUID(audit_id))
        if audit is None or audit.status != SecurityAuditStatus.PENDING:
            return
        machine = await session.get(Machine, audit.machine_id)
        if machine is None:
            return
        audit.status = SecurityAuditStatus.RUNNING
        started_at = audit.started_at = datetime.now(UTC)
        await session.commit()
        await publish_machine_event(str(machine.id), KIND_AUDIT)

        error: str | None = None
        succeeded = False
        console = logfile = stderr = ""
        try:
            secret = await resolve_machine_credential(machine, session)
            result = await run_lynis_audit(
                machine,
                secret,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
                run_timeout_seconds=security_audit.RUN_TIMEOUT_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            error = str(exc) or type(exc).__name__
            if isinstance(exc, AuditRunError):
                console = exc.partial_log
        else:
            console, logfile, stderr = result.console, result.logfile, result.stderr
            audit.lynis_version = result.version
            audit.privileged = result.privileged
            audit.hardening_index = result.hardening_index
            audit.tests_done = result.tests_done
            audit.warnings = result.warnings
            audit.suggestions = result.suggestions
            audit.details = result.details
            audit.facts = result.facts
            audit.checks = result.checks
            if result.cisofy_failed:
                logger.info(
                    "Security audit of %s: CISOfy's Lynis repository could not be added",
                    machine.name,
                )
            if result.missing:
                error = (
                    "Lynis could not be installed on this machine."
                    if result.install_failed
                    else "Lynis is not installed on this machine."
                )
                if result.cisofy_failed:
                    error += " CISOfy's repository (packages.cisofy.com) was not reachable."
            elif not result.usable:
                error = (
                    f"Lynis exited with status {result.exit_status} without a report: "
                    f"{result.output[-500:]}"
                ).strip()
            # debcontrol's own checks stand on their own: with them the
            # audit succeeded, and `error` says what Lynis couldn't do.
            succeeded = result.usable or bool(result.checks)
        audit.error = error[:1024] if error else None
        audit.status = (
            SecurityAuditStatus.SUCCEEDED
            if error is None or succeeded
            else SecurityAuditStatus.FAILED
        )
        finished_at = audit.finished_at = datetime.now(UTC)
        audit.run_log = security_audit.build_run_log(
            machine_name=machine.name,
            started_at=started_at,
            finished_at=finished_at,
            started_by=audit.started_by,
            checks=audit.checks,
            console=console,
            logfile=logfile,
            stderr=stderr,
            error=error,
        )
        await session.flush()
        await security_audit.prune(session, machine.id)
        await session.commit()
        await publish_machine_event(str(machine.id), KIND_AUDIT)
        await machine_health.refresh(session, machine)


@celery_app.task(
    name="app.tasks.jobs.run_security_audit",
    time_limit=security_audit.TASK_TIME_LIMIT_SECONDS,
)
def run_security_audit(audit_id: str) -> None:
    asyncio.run(_run_security_audit(audit_id))


async def _run_runbook(run_id: str) -> None:
    """Run one `RunbookRun`: its commands in order on its machine, each
    one's output appended as it finishes, stopping at the first that exits
    non-zero (`app.services.runbooks`).

    **No authorization happens here**: a run exists only because a route
    checked `runbook.run` and the machine's visibility before creating it,
    and the commands on it were rendered then."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(RunbookRun, uuid.UUID(run_id))
        if run is None or run.status != RunbookRunStatus.PENDING:
            return
        machine = await session.get(Machine, run.machine_id)
        run.status = RunbookRunStatus.RUNNING
        run.started_at = datetime.now(UTC)
        await session.commit()
        await publish_fleet_event(KIND_RUNBOOK)

        output: list[str] = []
        error: str | None = None
        if machine is None or not machine.host_key_fingerprint:
            error = "The machine has no confirmed host key."
        else:
            secret = await resolve_machine_credential(machine, session)
            for index, step in enumerate(run.commands or [], start=1):
                command = str(step.get("command") or "")
                name = str(step.get("name") or f"Step {index}")
                output.append(f"=== {index}. {name} ===\n$ {command}")
                try:
                    result = await run_command(
                        machine,
                        secret,
                        command,
                        app_settings.ssh_connect_timeout,
                        app_settings.ssh_connect_timeout + _RUNBOOK_STEP_SECONDS,
                    )
                except (SSHConnectionError, TimeoutError) as exc:
                    error = f'Step {index} ("{name}") could not run: {exc}'
                    break
                output.append(result.output.rstrip())
                run.output = _truncate_output("\n".join(output))
                await session.commit()
                await publish_fleet_event(KIND_RUNBOOK)
                if result.exit_status != 0:
                    error = (
                        f'Step {index} ("{name}") exited with status {result.exit_status}; '
                        "the steps after it were not run."
                    )
                    break
        run.output = _truncate_output("\n".join(output)) if output else None
        run.error = error[:1024] if error else None
        run.status = RunbookRunStatus.FAILED if error else RunbookRunStatus.SUCCEEDED
        run.finished_at = datetime.now(UTC)
        await session.commit()
        await publish_fleet_event(KIND_RUNBOOK)


@celery_app.task(
    name="app.tasks.jobs.run_runbook",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def run_runbook(run_id: str) -> None:
    asyncio.run(_run_runbook(run_id))


async def _send_machine_power_command(machine_id: str, action: str) -> dict[str, Any]:
    """Reboot or shut down one machine. Fire-and-forget — see
    `app.ssh.power` for why there's no persistent result to report beyond
    ok/error; the reachability check reflects the actual outcome over the
    following minutes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}

        secret = await resolve_machine_credential(machine, session)

        try:
            await send_power_command(
                machine, secret, PowerAction(action), app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            logger.warning(
                "send_machine_power_command(%s) failed for %s: %s", action, machine.name, exc
            )
            return {"ok": False, "error": str(exc)}

        return {"ok": True}


@celery_app.task(name="app.tasks.jobs.send_machine_power_command")
def send_machine_power_command(machine_id: str, action: str) -> dict[str, Any]:
    return asyncio.run(_send_machine_power_command(machine_id, action))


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


@celery_app.task(name="app.tasks.jobs.purge_old_audit_log_entries")
def purge_old_audit_log_entries() -> None:
    asyncio.run(_purge_old_audit_log_entries())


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


@celery_app.task(name="app.tasks.jobs.run_due_app_backup")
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


@celery_app.task(name="app.tasks.jobs.refresh_geoip_database")
def refresh_geoip_database(*, force: bool = False) -> None:
    asyncio.run(_refresh_geoip_database(force=force))
