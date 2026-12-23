"""What the machines' electricity costs (Health → Power).

Each monitoring sample of a physical machine adds the energy since the
previous one to that day's row (`add_sample`): the estimated draw
(`app.services.power_estimate`), or the one the machine's BMC measures when
it has one. A gap longer than a few samples counts as switched off.

From up to the last 30 days of those rows come the average draw, the
energy, and what a month like that uses and costs (`load`). Virtual
machines have none of their own: their host draws it. The price per kWh and
its currency are in Settings → Checks & retention; without a price only the
energy is shown.
"""

from __future__ import annotations

import math
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.app_settings import AppSettings
from app.db.models.machine import Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_power_day import MachinePowerDay
from app.services import power_estimate
from app.services.monitoring_history import DEFAULT_TIME_RANGE, build_monitoring_history

WINDOW_DAYS = 30
KEEP_DAYS = 400
DAYS_IN_MONTH = 365.25 / 12
_DAY_SECONDS = 86400
# Samples further apart than this (and than four intervals): the machine
# was off or out of reach in between.
_MIN_GAP_SECONDS = 900
# The BMC is read with the machine's facts, every hour by default. Those
# readings add up to a fair average; an older one says nothing about now.
_MEASURED_FOR = timedelta(hours=2)

MAX_PRICE = 1_000_000.0
MAX_CURRENCY_LENGTH = 8


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# --- Adding up -----------------------------------------------------------------


def measured_watts(machine: Machine, at: datetime) -> float | None:
    """What the BMC measured around `at`."""
    read_at = machine.facts_updated_at
    if read_at is None or abs(at - _aware(read_at)) > _MEASURED_FOR:
        return None
    return power_estimate.measured_ipmi_watts(machine.ipmi)


def watts_between(
    machine: Machine, previous: MachineMonitoringSample, current: MachineMonitoringSample
) -> float | None:
    """The machine's draw between two samples (the CPU's own meter counts
    energy, so its power needs both), None when it can't be told."""
    history = build_monitoring_history([previous, current], DEFAULT_TIME_RANGE)
    estimate = power_estimate.estimate(history, machine)
    if estimate.latest_total is None:
        return None
    return measured_watts(machine, _aware(current.sampled_at)) or estimate.latest_total


async def add_sample(
    db: AsyncSession,
    machine: Machine,
    previous: MachineMonitoringSample | None,
    current: MachineMonitoringSample,
    interval_seconds: int,
) -> None:
    """Count the time since the previous sample into the day's row. The
    caller commits."""
    if machine.is_physical is not True or previous is None:
        return
    seconds = (_aware(current.sampled_at) - _aware(previous.sampled_at)).total_seconds()
    if not 0 < seconds <= max(_MIN_GAP_SECONDS, 4 * interval_seconds):
        return
    watts = watts_between(machine, previous, current)
    if watts is None:
        return
    day = _aware(current.sampled_at).astimezone(UTC).date()
    row = await db.get(MachinePowerDay, (machine.id, day))
    if row is None:
        row = MachinePowerDay(machine_id=machine.id, day=day, watt_hours=0.0, seconds=0.0)
        try:
            async with db.begin_nested():
                db.add(row)
        except IntegrityError:
            # Another sample of this machine opened the day at this very
            # moment; it counts, this one is left out.
            return
    row.watt_hours += watts * seconds / 3600
    row.seconds += seconds


async def purge(db: AsyncSession, today: date) -> None:
    """Drop days older than `KEEP_DAYS`. The caller commits."""
    await db.execute(
        delete(MachinePowerDay).where(MachinePowerDay.day < today - timedelta(days=KEEP_DAYS))
    )


# --- Reading -------------------------------------------------------------------


@dataclass(frozen=True)
class Usage:
    """What one machine took in the last `WINDOW_DAYS` days, or since it is
    counted."""

    average_watts: float
    kwh: float
    # How many days that is out of, and what a whole month like it takes.
    days: float
    monthly_kwh: float
    monthly_cost: float | None


@dataclass(frozen=True)
class MachineUsage:
    machine_id: uuid.UUID
    name: str
    usage: Usage | None
    # The BMC measures it; otherwise it is an estimate.
    measured: bool


@dataclass(frozen=True)
class Overview:
    machines: list[MachineUsage]
    price: float | None
    currency: str
    average_watts: float
    kwh: float
    monthly_kwh: float
    monthly_cost: float | None


@dataclass(frozen=True)
class _Day:
    day: date
    watt_hours: float
    seconds: float


def usage_of(days: list[_Day], now: datetime, price: float | None) -> Usage | None:
    """`days`: a machine's rows of the window, oldest first."""
    seconds = sum(d.seconds for d in days)
    if seconds <= 0:
        return None
    watt_hours = sum(d.watt_hours for d in days)
    today = now.astimezone(UTC).date()
    first = days[0]
    if first.day >= today:
        elapsed = first.seconds
    else:
        # The first day from when it was first counted; every later one whole,
        # also when the machine was off; today so far.
        midnight = datetime.combine(first.day + timedelta(days=1), time.min, UTC)
        elapsed = first.seconds + (now - midnight).total_seconds()
    elapsed = max(elapsed, seconds)
    monthly_kwh = watt_hours / 1000 / elapsed * _DAY_SECONDS * DAYS_IN_MONTH
    return Usage(
        average_watts=round(watt_hours * 3600 / seconds, 1),
        kwh=round(watt_hours / 1000, 2),
        days=round(elapsed / _DAY_SECONDS, 1),
        monthly_kwh=round(monthly_kwh, 1),
        monthly_cost=round(monthly_kwh * price, 2) if price is not None else None,
    )


async def _days_by_machine(
    db: AsyncSession, machine_ids: Iterable[uuid.UUID], now: datetime
) -> dict[uuid.UUID, list[_Day]]:
    since = now.astimezone(UTC).date() - timedelta(days=WINDOW_DAYS)
    result = await db.execute(
        select(
            MachinePowerDay.machine_id,
            MachinePowerDay.day,
            MachinePowerDay.watt_hours,
            MachinePowerDay.seconds,
        )
        .where(MachinePowerDay.machine_id.in_(list(machine_ids)), MachinePowerDay.day > since)
        .order_by(MachinePowerDay.day)
    )
    found: dict[uuid.UUID, list[_Day]] = {}
    for machine_id, day, watt_hours, seconds in result.all():
        found.setdefault(machine_id, []).append(_Day(day, watt_hours, seconds))
    return found


async def of_machine(
    db: AsyncSession, machine: Machine, settings: AppSettings, now: datetime | None = None
) -> Usage | None:
    if machine.is_physical is not True:
        return None
    now = now or datetime.now(UTC)
    days = await _days_by_machine(db, [machine.id], now)
    return usage_of(days.get(machine.id, []), now, settings.electricity_price)


async def load(
    db: AsyncSession,
    machines: Iterable[Machine],
    settings: AppSettings,
    now: datetime | None = None,
) -> Overview:
    """The physical machines among `machines`, the thirstiest first (the
    ones not counted yet last), and what they take together. Reads
    `Machine.ipmi`."""
    now = now or datetime.now(UTC)
    physical = [m for m in machines if m.is_physical is True]
    days = await _days_by_machine(db, [m.id for m in physical], now)
    rows = [
        MachineUsage(
            machine_id=machine.id,
            name=machine.name,
            usage=usage_of(days.get(machine.id, []), now, settings.electricity_price),
            measured=measured_watts(machine, now) is not None,
        )
        for machine in physical
    ]
    rows.sort(key=lambda r: (-r.usage.monthly_kwh if r.usage else math.inf, r.name.lower()))
    counted = [row.usage for row in rows if row.usage is not None]
    price = settings.electricity_price
    monthly_kwh = sum(usage.monthly_kwh for usage in counted)
    return Overview(
        machines=rows,
        price=price,
        currency=settings.electricity_currency,
        average_watts=round(sum(usage.average_watts for usage in counted), 1),
        kwh=round(sum(usage.kwh for usage in counted), 2),
        monthly_kwh=round(monthly_kwh, 1),
        monthly_cost=round(monthly_kwh * price, 2) if price is not None else None,
    )


def as_dict(overview: Overview) -> dict[str, Any]:
    return {
        "price_per_kwh": overview.price,
        "currency": overview.currency,
        "average_watts": overview.average_watts,
        "kwh": overview.kwh,
        "monthly_kwh": overview.monthly_kwh,
        "monthly_cost": overview.monthly_cost,
        "machines": [
            {
                "machine_id": str(row.machine_id),
                "name": row.name,
                "measured": row.measured,
                "average_watts": row.usage.average_watts if row.usage else None,
                "kwh": row.usage.kwh if row.usage else None,
                "days": row.usage.days if row.usage else None,
                "monthly_kwh": row.usage.monthly_kwh if row.usage else None,
                "monthly_cost": row.usage.monthly_cost if row.usage else None,
            }
            for row in overview.machines
        ],
    }


# --- The price -----------------------------------------------------------------


def parse_price(text: str) -> float | None:
    """A price as typed ("4,85"), None for an empty box. Raises ValueError
    for anything that is not a price."""
    cleaned = text.strip().replace("\u00a0", "").replace(" ", "").replace(",", ".")
    if not cleaned:
        return None
    return check_price(float(cleaned))


def check_price(value: float) -> float:
    if not math.isfinite(value) or not 0 <= value <= MAX_PRICE:
        raise ValueError("not a price")
    return value


def valid_currency(text: str) -> bool:
    return len(text) <= MAX_CURRENCY_LENGTH and text.isprintable()
