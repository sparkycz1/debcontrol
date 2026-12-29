"""What a machine is and has: facts, packages, services, watched files and
debcontrol's Proxmox snapshots, each on request and as a sweep."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.machine_package import MachinePackage
from app.db.models.machine_service import MachineService
from app.services import (
    background_problems,
    config_drift,
    disk_history,
    health_events,
    machine_health,
    update_snapshots,
    watched_files,
)
from app.services.live_updates import (
    KIND_FACTS,
    KIND_PACKAGES,
    KIND_SERVICES,
    publish_machine_event,
)
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.facts import gather_facts
from app.ssh.packages import gather_packages
from app.ssh.services import ServiceEntry, gather_services
from app.tasks.celery_app import celery_app
from app.tasks.common import (
    SSH_COMMAND_EXTRA_SECONDS,
    SSH_TASK_TIME_LIMIT_SECONDS,
    as_utc,
    due_machines,
)
from app.tasks.runner import run_in_worker_loop

logger = logging.getLogger(__name__)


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
                app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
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
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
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


@celery_app.task(
    name="app.tasks.jobs.check_debcontrol_snapshots",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_debcontrol_snapshots(machine_id: str) -> int:
    return asyncio.run(_check_debcontrol_snapshots(machine_id))


@celery_app.task(
    name="app.tasks.jobs.refresh_machine_facts",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def refresh_machine_facts(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_refresh_machine_facts(machine_id))


async def _refresh_all_machine_facts() -> None:
    """Periodic sweep scheduling a facts refresh for every machine with a
    pinned host key. Its cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) is owned
    by Celery Beat — see `app.tasks.celery_app` — and a machine may raise
    its own interval via `Machine.facts_refresh_interval_seconds` (see
    `due_machines`).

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
        machines = due_machines(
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


@celery_app.task(
    name="app.tasks.jobs.refresh_machine_packages",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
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
            (now - as_utc(machine.services_updated_at)).total_seconds()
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


@celery_app.task(
    name="app.tasks.jobs.refresh_machine_services",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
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


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_packages")
def refresh_all_machine_packages() -> None:
    asyncio.run(_refresh_all_machine_packages())


@celery_app.task(name="app.tasks.jobs.refresh_all_machine_services")
def refresh_all_machine_services() -> None:
    asyncio.run(_refresh_all_machine_services())
