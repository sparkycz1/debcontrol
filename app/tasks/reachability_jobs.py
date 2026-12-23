"""Whether machines answer: the sweep every minute, the check on request and
the notifications about both."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.db.models.notification_rule import NotificationEventType
from app.services import acknowledgements, host_outage, machine_health
from app.services.live_updates import KIND_STATUS, publish_fleet_event, publish_machine_event
from app.services.notifications import notify
from app.ssh.reachability import ReachabilityResult, check_reachable
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS, due_machines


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
        machines = due_machines(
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
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_machine_reachability_now(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_check_machine_reachability_now(machine_id))
