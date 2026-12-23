"""Shared logic for triggering an action against a batch of machines.

Extracted out of the machine-groups routes so the exact same code path is
used whether the trigger comes from a human clicking a button (per-machine,
per-group, or "All machines") or from `app.scheduling` firing a cron-like
scheduled task.

These take no queue handle of any kind — Celery task objects are just
importable Python objects, so enqueueing is a plain `some_task.delay(...)`
call. That is why this module works unchanged from inside an HTTP request
handler and from inside a background task.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.machine import Machine
from app.db.models.machine_update_run import MachineUpdateRun, UpgradeStrategy
from app.db.models.security_audit import SecurityAudit
from app.services import security_audit, self_host
from app.ssh.power import PowerAction
from app.tasks.command_jobs import run_remote_ssh_command, send_machine_power_command, wake_machine
from app.tasks.inventory_jobs import (
    refresh_machine_facts,
    refresh_machine_packages,
    refresh_machine_services,
)
from app.tasks.monitoring_jobs import sample_machine_monitoring
from app.tasks.onboarding_jobs import check_machine_readiness
from app.tasks.security_audit_jobs import run_security_audit
from app.tasks.update_check_jobs import check_machine_updates
from app.tasks.update_run_jobs import release_held_runs, run_machine_update


async def trigger_updates(
    db: AsyncSession,
    machines: list[Machine],
    strategy: UpgradeStrategy,
    *,
    reboot_if_required: bool = False,
    rolling: bool = False,
    canary: bool = False,
    snapshot_before: bool = False,
    health_gate: bool = False,
) -> tuple[uuid.UUID, int]:
    """Create one `MachineUpdateRun` per eligible machine (must have a pinned
    host key) under a shared batch id, commit, then enqueue a task for each.
    Returns (batch_id, skipped_count).

    `reboot_if_required` reboots each machine afterwards when the update
    left it needing one. `rolling` updates one machine at a time, in name
    order: only the first run is enqueued now, each next one once the
    previous succeeded and, after a reboot, answers again — a failure stops
    the rest (`app.tasks.update_run_jobs._finish_update_run`). `snapshot_before` has
    Proxmox snapshot each machine that is a recognised guest first
    (`app.services.update_snapshots`). `canary` updates one machine first
    and, once it succeeded (and came back, and passed the health gate), all
    the others at once — `rolling` wins when both are set. `health_gate`
    compares the machine's health before and after each update
    (`app.services.update_health_gate`); a worse machine stops a rolling or
    canary rollout like a failed update does.

    The machine debcontrol itself runs on, and the hypervisor under it, go
    last (`app.services.self_host`): updating them can stop the worker in
    the middle of everyone else's update. A rolling batch simply orders
    them last; a parallel one holds their runs back until every other run
    of the batch is over (`app.tasks.update_run_jobs._release_held_runs`)."""
    own = await self_host.find(db)
    eligible = sorted(
        (m for m in machines if m.host_key_fingerprint),
        key=lambda m: (own.hold_order(m.id) or 0, m.name.lower()),
    )
    batch_id = uuid.uuid4()
    staged = rolling or (canary and len(eligible) > 1)
    runs = [
        MachineUpdateRun(
            machine_id=m.id,
            strategy=strategy,
            batch_id=batch_id,
            reboot_if_required=reboot_if_required,
            rollout_position=(
                position if rolling else _canary_position(position, own.hold_order(m.id))
            )
            if staged
            else None,
            hold_order=None if staged else own.hold_order(m.id),
            snapshot_before=snapshot_before,
            health_gate=health_gate,
        )
        for position, m in enumerate(eligible)
    ]
    db.add_all(runs)
    await db.commit()

    # Enqueue only after commit — the worker (a separate process) must be
    # able to find the row the moment it picks the task up.
    if staged:
        first = min(run.rollout_position or 0 for run in runs)
        for run in runs:
            if run.rollout_position == first:
                run_machine_update.delay(str(run.id))
    else:
        held = [run for run in runs if run.hold_order is not None]
        for run in runs:
            if run.hold_order is None:
                run_machine_update.delay(str(run.id))
        if held and len(held) == len(runs):
            # Nothing to wait for.
            release_held_runs.delay(str(batch_id))

    return batch_id, len(machines) - len(eligible)


def _canary_position(index: int, hold_order: int | None) -> int:
    """A canary batch's waves: the first machine alone (0), then everyone
    else together (1), then the machine debcontrol runs on and its
    hypervisor, each on its own (2, 3) — `trigger_updates` sorts those last."""
    if hold_order is not None:
        return 1 + hold_order
    return 0 if index == 0 else 1


async def trigger_check_updates(machines: list[Machine]) -> int:
    """Enqueue a `check_machine_updates` task for every eligible (pinned)
    machine. No batch tracking — unlike an actual update run, there's
    nothing meaningful to show on a results page; counts land on each
    machine's own record as each check finishes. Returns skipped count."""
    eligible = [m for m in machines if m.host_key_fingerprint]
    for machine in eligible:
        check_machine_updates.delay(str(machine.id))
    return len(machines) - len(eligible)


async def trigger_facts_refresh(machines: list[Machine]) -> int:
    """Enqueue the same four tasks a machine's own "Refresh now" buttons
    do (facts, packages, services, readiness) for every eligible (pinned)
    machine — the fleet-wide/on-demand version of the periodic sweep
    Celery Beat already runs on `FACTS_REFRESH_INTERVAL_SECONDS`. For
    debugging/verifying a fix without waiting out that interval — see
    `app.scheduling.builtin_actions`'s "force_facts_refresh" action.
    Returns skipped count."""
    eligible = [m for m in machines if m.host_key_fingerprint]
    for machine in eligible:
        machine_id = str(machine.id)
        refresh_machine_facts.delay(machine_id)
        refresh_machine_packages.delay(machine_id)
        refresh_machine_services.delay(machine_id)
        check_machine_readiness.delay(machine_id)
    return len(machines) - len(eligible)


async def trigger_monitoring_sample(machines: list[Machine]) -> int:
    """Enqueue a `sample_machine_monitoring` task for every eligible
    (pinned) machine — the fleet-wide/on-demand version of the periodic
    sweep Celery Beat already runs on `MONITORING_INTERVAL_SECONDS`, kept
    separate from `trigger_facts_refresh` since it's on its own,
    independently configurable cadence. Returns skipped count."""
    eligible = [m for m in machines if m.host_key_fingerprint]
    for machine in eligible:
        sample_machine_monitoring.delay(str(machine.id))
    return len(machines) - len(eligible)


async def send_power_to_machines(machines: list[Machine], action: PowerAction) -> int:
    """Enqueue a `send_machine_power_command` task for every eligible
    (pinned) machine. Returns skipped count."""
    eligible = [m for m in machines if m.host_key_fingerprint]
    for machine in eligible:
        send_machine_power_command.delay(str(machine.id), action.value)
    return len(machines) - len(eligible)


async def run_custom_command_on_machines(machines: list[Machine], command: str) -> int:
    """Enqueue a `run_remote_ssh_command` task for every eligible (pinned)
    machine — the same task the AI assistant's `run_ssh_command` tool uses
    after its own human-confirmation step. There's no result page here
    (unlike an update run): each task's outcome only lands in that task's
    own Celery result backend entry, same "fire and don't track" shape as
    `trigger_check_updates`/`send_power_to_machines`. Returns skipped
    count. **Callers must independently gate creating/editing a
    `run_command` scheduled task behind `action.terminal`** — this
    function itself performs no authorization, same trust boundary
    `run_remote_ssh_command` itself documents."""
    eligible = [m for m in machines if m.host_key_fingerprint]
    for machine in eligible:
        run_remote_ssh_command.delay(str(machine.id), command)
    return len(machines) - len(eligible)


async def wake_machines(machines: list[Machine]) -> int:
    """Enqueue a Wake-on-LAN packet for every machine that is not
    answering and whose network card is known. Returns how many were
    skipped (already up, or never seen running)."""
    eligible = [m for m in machines if not m.is_reachable and m.mac_addresses]
    for machine in eligible:
        wake_machine.delay(str(machine.id))
    return len(machines) - len(eligible)


async def trigger_security_audits(
    db: AsyncSession,
    machines: list[Machine],
    *,
    started_by: str | None = None,
) -> tuple[list[SecurityAudit], int]:
    """Create one pending Lynis `SecurityAudit` per eligible machine (a
    pinned host key, no audit already under way), commit, then enqueue a
    task for each. Every audit installs or upgrades Lynis first (see
    `app.ssh.lynis`). Returns (the new audits, skipped count)."""
    eligible = [
        m
        for m in machines
        if m.host_key_fingerprint and not await security_audit.has_active(db, m.id)
    ]
    now = datetime.now(UTC)
    audits = [
        SecurityAudit(
            machine_id=m.id,
            install_if_missing=True,
            started_by=started_by,
            created_at=now,
        )
        for m in eligible
    ]
    db.add_all(audits)
    await db.commit()
    for audit in audits:
        run_security_audit.delay(str(audit.id))
    return audits, len(machines) - len(eligible)
