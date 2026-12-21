"""`without_details`: lists load machines without their large columns."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.exc import InvalidRequestError

from app.db.machine_columns import without_details
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.services.fleet_overview import latest_monitoring_samples
from tests.test_terminal import _make_machine


async def test_large_columns_are_left_out_unless_kept(db_session_factory):
    machine_id = await _make_machine(db_session_factory)
    async with db_session_factory() as db:
        machine = await db.get(Machine, machine_id)
        machine.health = {"findings": []}
        machine.disks = [{"name": "sda"}]
        await db.commit()
    async with db_session_factory() as db:
        query = select(Machine).options(*without_details(Machine.health))
        machine = (await db.execute(query)).scalar_one()
        assert machine.name
        assert machine.health == {"findings": []}
        with pytest.raises(InvalidRequestError):
            _ = machine.disks
        # A later full load of the same machine fills the rest in.
        await db.execute(select(Machine).execution_options(populate_existing=True))
        assert machine.disks == [{"name": "sda"}]


async def test_the_newest_sample_of_each_machine(db_session_factory):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    first = await _make_machine(db_session_factory)
    async with db_session_factory() as db:
        other = Machine(name="other", ip_address="192.0.2.9", port=22, username="root",
                        auth_method=AuthMethod.PASSWORD)
        db.add(other)
        await db.flush()
        for machine_id, minutes, cpu in ((first, 5, 1.0), (first, 1, 2.0), (other.id, 3, 3.0)):
            db.add(
                MachineMonitoringSample(
                    machine_id=machine_id, sampled_at=now - timedelta(minutes=minutes),
                    cpu_percent=cpu,
                )
            )
        await db.commit()
        latest = await latest_monitoring_samples(db, [first, other.id])
        assert {m: s.cpu_percent for m, s in latest.items()} == {first: 2.0, other.id: 3.0}
        assert set(await latest_monitoring_samples(db, [first])) == {first}
