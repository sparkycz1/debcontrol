"""The Fleet page (`/fleet`) and its REST twin: every visible machine as one
compact row of its latest readings — status, CPU, RAM, fullest disk,
hottest sensor, load, containers, pending updates — built from each machine's single most
recent monitoring sample (one batched window query, see
`latest_monitoring_samples`) plus a few columns already on `Machine`.
"""

from __future__ import annotations

import uuid
from collections.abc import Set as AbstractSet
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import Select, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.db.models.machine import Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.services.disk_forecast import soonest_full_days

Level = Literal["ok", "warn", "danger", "unknown"]

# Percent thresholds for coloring (warn, danger) — the same idea as a
# traffic light, not an alerting rule (those are Notifications).
_PERCENT_LEVELS = (75.0, 90.0)
_TEMP_LEVELS = (70.0, 85.0)


# What a row needs besides the plain columns (`app.db.machine_columns`).
FLEET_COLUMNS = (Machine.docker_containers, Machine.disk_forecast)


def _newest_samples[*Ts](
    query: Select[*Ts], machine_ids: list[uuid.UUID]
) -> Select[*Ts]:
    other = aliased(MachineMonitoringSample)
    newest = (
        select(func.max(other.sampled_at))
        .where(other.machine_id == Machine.id)
        .correlate(Machine)
        .scalar_subquery()
    )
    return query.join(
        Machine,
        (Machine.id == MachineMonitoringSample.machine_id)
        & (MachineMonitoringSample.sampled_at == newest),
    ).where(Machine.id.in_(machine_ids))


async def latest_monitoring_samples(
    db: AsyncSession, machine_ids: list[uuid.UUID]
) -> dict[uuid.UUID, MachineMonitoringSample]:
    """The single most recent monitoring sample for each machine in
    `machine_ids`, in one query: for each machine, the row whose time is
    that machine's newest — one step into the `(machine_id, sampled_at)`
    index each, however many weeks of samples there are. (Ranking every
    sample and keeping the first read the whole history to show the last
    minute.)"""
    if not machine_ids:
        return {}
    result = await db.execute(_newest_samples(select(MachineMonitoringSample), machine_ids))
    return {sample.machine_id: sample for sample in result.scalars().all()}


@dataclass(frozen=True)
class Load:
    """How busy a machine is, from its newest monitoring sample."""

    cpu_percent: float | None
    ram_percent: float | None
    # Its fullest filesystem.
    disk_percent: float | None
    disk_mount: str | None

    @property
    def is_known(self) -> bool:
        return any(v is not None for v in (self.cpu_percent, self.ram_percent, self.disk_percent))


async def latest_loads(db: AsyncSession, machine_ids: list[uuid.UUID]) -> dict[uuid.UUID, Load]:
    """The load of each of `machine_ids` that has a sample. Reads just these
    columns: a sample's sensors, disks and containers are far larger."""
    if not machine_ids:
        return {}
    sample = MachineMonitoringSample
    rows = await db.execute(
        _newest_samples(
            select(
                sample.machine_id,
                sample.cpu_percent,
                sample.ram_used_bytes,
                sample.ram_total_bytes,
                sample.filesystems,
            ),
            machine_ids,
        )
    )
    return {
        machine_id: Load(cpu, _percent_of(used, total), *_fullest(filesystems))
        for machine_id, cpu, used, total, filesystems in rows.all()
    }


def _percent_of(used: int | None, total: int | None) -> float | None:
    return used / total * 100 if used is not None and total else None


def _fullest(filesystems: list[dict[str, Any]] | None) -> tuple[float | None, str | None]:
    """The highest use of any filesystem, and where that one is mounted."""
    fullest: tuple[float | None, str | None] = (None, None)
    for fs in filesystems or []:
        percent = fs.get("use_percent")
        if isinstance(percent, (int, float)) and (fullest[0] is None or percent > fullest[0]):
            fullest = (float(percent), fs.get("mount"))
    return fullest


def level_for(value: float | None, levels: tuple[float, float] = _PERCENT_LEVELS) -> Level:
    if value is None:
        return "unknown"
    if value >= levels[1]:
        return "danger"
    if value >= levels[0]:
        return "warn"
    return "ok"


@dataclass
class FleetRow:
    machine_id: str
    name: str
    os_id: str | None
    is_reachable: bool | None
    is_physical: bool | None
    cpu_percent: float | None
    ram_percent: float | None
    disk_percent: float | None
    disk_mount: str | None
    temperature_c: float | None
    load1: float | None
    cpu_cores: int | None
    uptime_seconds: int | None
    containers_running: int | None
    containers_total: int | None
    containers_problem: int | None
    disk_full_days: float | None
    upgradable_count: int | None
    security_upgradable_count: int | None
    reboot_required: bool | None
    sampled_at: datetime | None
    # The worst of the colored metrics — drives the card's accent.
    level: Level
    # Counted by the page's "needs attention" tile: a danger-level reading,
    # or something an operator has to act on even while every gauge is
    # green — pending security updates, a pending reboot.
    needs_attention: bool

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sampled_at"] = self.sampled_at.isoformat() if self.sampled_at else None
        return data


def build_fleet_row(machine: Machine, sample: MachineMonitoringSample | None) -> FleetRow:
    ram_percent = (
        _percent_of(sample.ram_used_bytes, sample.ram_total_bytes) if sample else None
    )
    disk_percent, disk_mount = _fullest(sample.filesystems if sample else None)
    temps = [
        float(t["celsius"])
        for t in ((sample.sensor_temps or []) if sample else [])
        if isinstance(t, dict) and isinstance(t.get("celsius"), (int, float))
    ]
    containers = machine.docker_containers if machine.docker_status == "ok" else None
    containers_running = containers_total = containers_problem = None
    if containers is not None:
        containers_total = len(containers)
        containers_running = sum(1 for c in containers if c.get("state") == "running")
        containers_problem = sum(
            1
            for c in containers
            if c.get("health") == "unhealthy" or c.get("state") == "restarting"
        )

    temperature = max(temps) if temps else None
    levels = [
        level_for(sample.cpu_percent if sample else None),
        level_for(ram_percent),
        level_for(disk_percent),
        level_for(temperature, _TEMP_LEVELS),
    ]
    level: Level = "unknown"
    if machine.is_reachable is False or containers_problem or "danger" in levels:
        level = "danger"
    elif "warn" in levels or machine.security_upgradable_count or machine.reboot_required:
        level = "warn"
    elif "ok" in levels:
        level = "ok"
    needs_attention = bool(
        level == "danger" or machine.security_upgradable_count or machine.reboot_required
    )

    return FleetRow(
        machine_id=str(machine.id),
        name=machine.name,
        os_id=machine.os_id,
        is_reachable=machine.is_reachable,
        is_physical=machine.is_physical,
        cpu_percent=sample.cpu_percent if sample else None,
        ram_percent=ram_percent,
        disk_percent=disk_percent,
        disk_mount=disk_mount,
        temperature_c=temperature,
        load1=sample.load1 if sample else None,
        cpu_cores=machine.cpu_cores,
        uptime_seconds=machine.uptime_seconds,
        containers_running=containers_running,
        containers_total=containers_total,
        containers_problem=containers_problem,
        disk_full_days=soonest_full_days(machine.disk_forecast),
        upgradable_count=machine.upgradable_count,
        security_upgradable_count=machine.security_upgradable_count,
        reboot_required=machine.reboot_required,
        sampled_at=sample.sampled_at if sample else None,
        level=level,
        needs_attention=needs_attention,
    )


async def build_fleet_overview(db: AsyncSession, machines: list[Machine]) -> list[FleetRow]:
    samples = await latest_monitoring_samples(db, [m.id for m in machines])
    return [build_fleet_row(m, samples.get(m.id)) for m in machines]


StripState = Literal["offline", "critical", "warning", "unknown", "ok"]
# How many machines the Dashboard's strip shows before it points to the list.
STRIP_LIMIT = 60


@dataclass(frozen=True)
class StripCell:
    machine_id: uuid.UUID
    name: str
    state: StripState


def _strip_state(is_reachable: bool | None, health_status: str | None) -> StripState:
    if is_reachable is False:
        return "offline"
    if health_status == "critical":
        return "critical"
    if health_status == "warning":
        return "warning"
    return "unknown" if health_status is None else "ok"


async def fleet_strip(
    db: AsyncSession, group_ids: AbstractSet[uuid.UUID] | None = None, limit: int = STRIP_LIMIT
) -> list[StripCell]:
    """One cell an active machine for the strip on top of the Dashboard, by
    name so a machine keeps its place; a fleet larger than `limit` shows its
    worst. `group_ids`: the groups a restricted account may see, or None."""
    worst_first = case(
        (Machine.is_reachable.is_(False), 0),
        (Machine.health_status == "critical", 1),
        (Machine.health_status == "warning", 2),
        (Machine.health_status.is_(None), 3),
        else_=4,
    )
    query = select(
        Machine.id, Machine.name, Machine.is_reachable, Machine.health_status
    ).where(Machine.is_active)
    if group_ids is not None:
        query = query.where(Machine.group_id.in_(group_ids))
    rows = (await db.execute(query.order_by(worst_first, Machine.name).limit(limit))).all()
    cells = [
        StripCell(machine_id, name, _strip_state(is_reachable, health_status))
        for machine_id, name, is_reachable, health_status in rows
    ]
    return sorted(cells, key=lambda cell: cell.name.lower())
