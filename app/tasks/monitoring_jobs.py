"""Monitoring samples, and the disk forecast worked out from them."""

from __future__ import annotations

import asyncio
import logging
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.machine_columns import without_details
from app.db.models.app_settings import AppSettings
from app.db.models.machine import Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.services import (
    autoheal,
    background_problems,
    container_events,
    disk_forecast,
    docker_daemon,
    docker_endpoint_checks,
    docker_jobs,
    health_events,
    machine_health,
    platform_expectations,
    power_costs,
    vanished_series,
)
from app.services.live_updates import KIND_MONITORING, KIND_STATUS, publish_machine_event
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import CommandTimeoutError, HostKeyMismatchError, SSHConnectionError
from app.ssh.monitoring import gather_monitoring_sample
from app.ssh.proxmox import with_guest_rates as proxmox_with_guest_rates
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS, as_utc, due_machines
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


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
        rows = [(as_utc(sampled_at), filesystems) for sampled_at, filesystems in result.all()]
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
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def sample_machine_monitoring(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_sample_machine_monitoring(machine_id))


async def _monitor_all_machines() -> None:
    """Periodic sweep scheduling a monitoring sample for every machine with
    a pinned host key, minus whichever aren't due yet under their own
    `Machine.monitoring_interval_seconds` override (see `due_machines`) —
    same fan-out-only pattern as the other sweeps, cadence owned by Celery
    Beat (`MONITORING_INTERVAL_SECONDS`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Machine)
            .options(*without_details())
            .where(Machine.is_active, Machine.host_key_fingerprint.is_not(None))
        )
        machines = due_machines(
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
