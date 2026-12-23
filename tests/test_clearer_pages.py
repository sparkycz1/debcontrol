"""The machine list's load, the checks' daily bars, Docker's tab groups."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.role import Permission
from app.services import endpoint_uptime
from app.services.fleet_overview import latest_loads
from tests.test_api_v1_extended import _api_token

GIB = 1024**3


def _machine(name: str, ip: str, **values: Any) -> Machine:
    return Machine(
        name=name, ip_address=ip, port=22, username="root", auth_method=AuthMethod.PASSWORD,
        **values,
    )


async def test_the_machine_list_shows_load_and_only_key_problems(
    client: Any, db_session_factory: Any
) -> None:
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        fine = _machine("fine", "10.0.0.1", host_key_fingerprint="SHA256:x", is_reachable=True)
        fresh = _machine("fresh", "10.0.0.2")
        db.add_all([fine, fresh])
        await db.flush()
        for minutes, cpu in ((5, 11.0), (1, 93.0)):
            db.add(
                MachineMonitoringSample(
                    machine_id=fine.id, sampled_at=now - timedelta(minutes=minutes),
                    cpu_percent=cpu, ram_used_bytes=2 * GIB, ram_total_bytes=8 * GIB,
                    filesystems=[
                        {"mount": "/", "use_percent": 40}, {"mount": "/data", "use_percent": 81}
                    ],
                )
            )
        await db.commit()
        loads = await latest_loads(db, [fine.id, fresh.id])
        assert set(loads) == {fine.id}
        load = loads[fine.id]
        assert (load.cpu_percent, load.ram_percent) == (93.0, 25.0)
        assert (load.disk_percent, load.disk_mount) == (81.0, "/data")

    page = (await client.get("/machines")).text
    assert "CPU: 93%" in page
    assert "RAM: 25%" in page
    assert "Disk: 81%" in page
    assert 'title="/data"' in page
    assert page.count("usage-bar-danger") == 1
    assert page.count("Host key not confirmed</span>") == 1
    assert "pinned" not in page


async def _add_check(db_session_factory: Any) -> EndpointCheck:
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        check = EndpointCheck(name="Shop", kind="http", target="https://shop.example", enabled=True)
        db.add(check)
        await db.flush()
        for days, oks in ((0, (True,)), (1, (True, False)), (29, (True, True)), (30, (False,))):
            for index, ok in enumerate(oks):
                db.add(
                    EndpointCheckResult(
                        check_id=check.id,
                        checked_at=now - timedelta(days=days, microseconds=index),
                        ok=ok,
                    )
                )
        await db.commit()
        return check


async def test_a_checks_last_thirty_days(client: Any, db_session_factory: Any) -> None:
    check = await _add_check(db_session_factory)
    async with db_session_factory() as db:
        for _ in range(2):  # counted, then from memory
            days = (await endpoint_uptime.daily(db))[check.id]
            assert len(days) == 30
            assert [d.uptime_percent for d in (days[0], days[1], days[-2], days[-1])] == [
                100.0, None, 50.0, 100.0
            ]
        # Today keeps counting.
        db.add(EndpointCheckResult(check_id=check.id, checked_at=datetime.now(UTC), ok=False))
        await db.commit()
        assert (await endpoint_uptime.daily(db))[check.id][-1].uptime_percent == 50.0

    page = (await client.get("/checks")).text
    assert page.count('class="status-day status-day-') == 30
    headers = await _api_token(client)
    data = (await client.get("/api/v1/checks/uptime", headers=headers)).json()
    assert data[0]["name"] == "Shop"
    assert data[0]["days"][-2]["uptime_percent"] == 50.0


async def test_deleting_a_check_is_in_its_menu(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    check = await _add_check(db_session_factory)
    page = (await client.get("/checks")).text
    menu = page[page.index('popover class="row-menu"') :]
    assert f'action="/checks/{check.id}/delete"' in menu
    assert "button-danger" not in page
    await login_as(client, username="viewer", permissions={Permission.MACHINE_VIEW})
    assert "row-menu" not in (await client.get("/checks")).text


async def test_docker_pages_are_in_four_groups(client: Any, login_as: Any) -> None:
    for path, group, pages in (
        ("/docker/containers", "Containers and stacks", ("stacks", "networks")),
        ("/docker/images", "Images and registries", ("registries",)),
        ("/docker/backups", "Data and backups", ("volumes",)),
        ("/docker/settings", "Management", ("hosts", "jobs", "variables")),
    ):
        page = (await client.get(path)).text
        assert f'aria-label="{group}"' in page
        for other in pages:
            assert f'href="/docker/{other}"' in page
    await login_as(client, username="viewer", permissions={Permission.MACHINE_VIEW})
    page = (await client.get("/docker/hosts")).text
    assert "/docker/variables" not in page
    assert "/docker/settings" not in page
    assert "/docker/jobs" in page
