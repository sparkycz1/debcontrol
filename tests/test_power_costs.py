"""What the machines' electricity costs (`app.services.power_costs`):
adding up samples, the monthly numbers, Health → Power, Settings and the
API."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_power_day import MachinePowerDay
from app.db.models.role import Permission
from app.services import power_costs
from tests.test_api_v1_extended import _api_token

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


def _machine(name: str = "nas", *, physical: bool | None = True) -> Machine:
    return Machine(
        id=uuid.uuid4(), name=name, ip_address="10.0.0.9", username="root",
        auth_method=AuthMethod.PASSWORD, is_physical=physical,
        ipmi={"power_watts": 100},
    )


def _sample(machine: Machine, at: datetime) -> MachineMonitoringSample:
    return MachineMonitoringSample(machine_id=machine.id, sampled_at=at)


async def test_samples_add_up_and_a_gap_does_not(db_session_factory, monkeypatch):
    monkeypatch.setattr(power_costs, "watts_between", lambda *_: 120.0)
    machine = _machine()
    async with db_session_factory() as db:
        db.add(machine)
        await db.commit()
        start = NOW
        for minutes in (0, 5, 10, 190, 195):
            await power_costs.add_sample(
                db, machine,
                _sample(machine, start + timedelta(minutes=minutes)),
                _sample(machine, start + timedelta(minutes=minutes + 5)), 300,
            )
        # Off for three hours in between: not counted.
        await power_costs.add_sample(
            db, machine, _sample(machine, start), _sample(machine, start + timedelta(hours=3)), 300
        )
        await power_costs.add_sample(db, machine, None, _sample(machine, start), 300)
        await db.commit()
        row = await db.get(MachinePowerDay, (machine.id, NOW.date()))
    assert row is not None
    assert row.seconds == 5 * 300
    assert row.watt_hours == pytest.approx(120 * 1500 / 3600)


async def test_a_virtual_machine_is_never_counted(db_session_factory, monkeypatch):
    monkeypatch.setattr(power_costs, "watts_between", lambda *_: 120.0)
    machine = _machine(physical=False)
    async with db_session_factory() as db:
        db.add(machine)
        await db.commit()
        await power_costs.add_sample(
            db, machine, _sample(machine, NOW - timedelta(minutes=5)), _sample(machine, NOW), 300
        )
        assert (await db.scalars(select(MachinePowerDay))).all() == []


def _day(day: date, watts: float, hours: float) -> power_costs._Day:
    return power_costs._Day(day, watts * hours, hours * 3600)


def test_a_month_like_this() -> None:
    today = NOW.date()
    full = [_day(today - timedelta(days=n), 100, 24) for n in range(10, 0, -1)]
    usage = power_costs.usage_of([*full, _day(today, 100, 12)], NOW, 5.0)
    assert usage is not None
    assert usage.average_watts == 100
    assert usage.days == 10.5
    assert usage.monthly_kwh == pytest.approx(73.0, abs=0.1)
    assert usage.monthly_cost == pytest.approx(365.25, abs=0.1)
    # On only half of each day: the same draw, half the energy.
    half = [_day(today - timedelta(days=n), 100, 12) for n in range(10, 0, -1)]
    usage = power_costs.usage_of([_day(today - timedelta(days=11), 100, 24), *half], NOW, None)
    assert usage is not None
    assert usage.average_watts == 100
    assert usage.monthly_kwh < 45
    assert usage.monthly_cost is None
    assert power_costs.usage_of([], NOW, 5.0) is None


@pytest.mark.parametrize(
    ("text", "price"), [("4,85", 4.85), ("4.85", 4.85), (" 1 200 ", 1200.0), ("", None), ("0", 0.0)]
)
def test_a_price_as_typed(text: str, price: float | None) -> None:
    assert power_costs.parse_price(text) == price


@pytest.mark.parametrize("text", ["abc", "-1", "nan", "inf", "1e99", "1.2.3"])
def test_not_a_price(text: str) -> None:
    with pytest.raises(ValueError):
        power_costs.parse_price(text)


async def _seed(factory: Any, price: float | None = 5.0) -> Any:
    machine = _machine()
    today = datetime.now(UTC).date()
    async with factory() as db:
        db.add_all([machine, _machine("vm", physical=False), _machine("fresh")])
        settings = await db.get(AppSettings, 1) or AppSettings()
        settings.electricity_price, settings.electricity_currency = price, "Kč"
        db.add(settings)
        await db.flush()
        db.add_all(
            MachinePowerDay(
                machine_id=machine.id, day=today - timedelta(days=n), watt_hours=2400, seconds=86400
            )
            for n in range(1, 6)
        )
        await db.commit()
    return machine


async def test_the_page_and_the_api(client, db_session_factory):
    machine = await _seed(db_session_factory)
    page = await client.get("/health/power")
    assert page.status_code == 200
    assert "nas" in page.text and "fresh" in page.text and ">vm<" not in page.text
    assert "Kč" in page.text and "nothing counted yet" in page.text
    data = (await client.get("/api/v1/power", headers=await _api_token(client))).json()
    assert data["price_per_kwh"] == 5 and data["currency"] == "Kč"
    first, fresh = data["machines"]
    assert first["machine_id"] == str(machine.id) and first["average_watts"] == 100
    assert first["monthly_cost"] == pytest.approx(first["monthly_kwh"] * 5, abs=0.5)
    assert fresh["monthly_kwh"] is None
    monitoring = await client.get(f"/machines/{machine.id}/monitoring")
    assert monitoring.status_code == 200


async def test_without_a_price_only_the_energy(client, db_session_factory):
    await _seed(db_session_factory, price=None)
    page = await client.get("/health/power")
    assert "Cost per month" not in page.text and "Enter the price" in page.text
    data = (await client.get("/api/v1/power", headers=await _api_token(client))).json()
    assert data["monthly_cost"] is None and data["monthly_kwh"] > 0


async def test_only_the_machines_of_the_account(client, db_session_factory, login_as):
    await _seed(db_session_factory)
    await login_as(client, permissions={Permission.MACHINE_VIEW}, group_ids={uuid.uuid4()})
    page = await client.get("/health/power")
    assert "nas" not in page.text and "No physical devices yet" in page.text


async def test_setting_the_price(client, db_session_factory):
    await client.get("/settings?tab=checks")
    form = {"csrf_token": client.cookies.get("csrftoken")}
    saved = await client.post(
        "/settings/checks", data={**form, "electricity_price": "4,85", "electricity_currency": "Kč"}
    )
    assert saved.status_code == 303
    refused = await client.post("/settings/checks", data={**form, "electricity_price": "lots"})
    assert "must be a number" in refused.text
    async with db_session_factory() as db:
        settings = (await db.scalars(select(AppSettings))).one()
        assert (settings.electricity_price, settings.electricity_currency) == (4.85, "Kč")
        actions = (await db.scalars(select(AuditLogEntry.action))).all()
    assert actions.count("settings.electricity.update") == 1

    headers = await _api_token(client)
    api = "/api/v1/settings"
    assert (await client.get(api, headers=headers)).json()["electricity_price"] == 4.85
    for bad in ({"electricity_price": -1}, {"electricity_price": "5"}, {"electricity_price": True},
                {"electricity_price": 10**400}, {"electricity_currency": "x" * 9}):
        assert (await client.patch(api, json=bad, headers=headers)).status_code == 422
    cleared = await client.patch(api, json={"electricity_price": None}, headers=headers)
    assert cleared.json()["changed"] == ["electricity_price"]


async def test_old_days_are_dropped(db_session_factory):
    machine = _machine()
    async with db_session_factory() as db:
        db.add(machine)
        await db.flush()
        for age in (1, 399, 401):
            day = NOW.date() - timedelta(days=age)
            db.add(MachinePowerDay(machine_id=machine.id, day=day, watt_hours=1, seconds=1))
        await power_costs.purge(db, NOW.date())
        await db.commit()
        assert len((await db.scalars(select(MachinePowerDay))).all()) == 2


def test_an_old_reading_of_the_bmc_does_not_count() -> None:
    machine = _machine()
    machine.ipmi = {"sensors": [{"name": "Pwr Consumption", "unit": "W", "value": 600}]}
    for hours, watts in ((1, 600), (3, None)):
        machine.facts_updated_at = NOW - timedelta(hours=hours)
        assert power_costs.measured_watts(machine, NOW) == watts
