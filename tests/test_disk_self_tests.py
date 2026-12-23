"""S.M.A.R.T. self-tests (`app.services.disk_tests`): reading the disk's
own test log, which disk is next, starting one and its result."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.app_settings import AppSettings
from app.db.models.disk import Disk, DiskEvent
from app.db.models.machine import AuthMethod, Machine
from app.services import disk_history, disk_tests
from app.ssh import smart
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import CommandResult
from app.tasks import disk_tests as tasks
from tests.test_api_v1_extended import _api_token

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
TH = disk_history.DEFAULT_THRESHOLDS


def _log(*entries: tuple[str, str, int], running: bool = False) -> dict[str, Any]:
    return {
        "running": running, "remaining_percent": 40 if running else None,
        "log": [{"kind": k, "status": s, "hours": h} for k, s, h in entries],
    }


def test_the_test_log_of_each_kind_of_disk() -> None:
    ata = {
        "ata_smart_data": {"self_test": {"status": {"value": 249, "remaining_percent": 90}}},
        "ata_smart_self_test_log": {"standard": {"table": [
            {"type": {"value": 2}, "status": {"value": 121}, "lifetime_hours": 900},
            {"type": {"value": 1}, "status": {"value": 0}, "lifetime_hours": 800},
            {"type": {"value": 1}, "status": {"value": 25}, "lifetime_hours": 700},
        ]}},
    }
    assert smart._self_test(ata) == {
        "running": True, "remaining_percent": 90,
        "log": [
            {"kind": "long", "status": "failed", "hours": 900},
            {"kind": "short", "status": "passed", "hours": 800},
            {"kind": "short", "status": "aborted", "hours": 700},
        ],
    }
    nvme = {"nvme_self_test_log": {
        "current_self_test_operation": {"value": 1}, "current_self_test_completion_percent": 30,
        "table": [{"self_test_code": {"value": 2}, "self_test_result": {"value": 7},
                   "power_on_hours": 5}],
    }}
    assert smart._self_test(nvme) == {
        "running": True, "remaining_percent": 70,
        "log": [{"kind": "long", "status": "failed", "hours": 5}],
    }
    assert smart._self_test({"smart_status": {"passed": True}}) is None


def test_only_a_disk_and_a_known_test_reach_the_shell() -> None:
    assert "-t short /dev/sda" in smart.self_test_command("/dev/sda", "S1", "short")
    for device, kind in (("/dev/sda;id", "short"), ("/dev/../x", "short"), ("/dev/sda", "x")):
        with pytest.raises(ValueError):
            smart.self_test_command(device, "S1", kind)
    assert smart.parse_self_test_output("@@TEST@@ started\n") == ("started", "")
    assert smart.parse_self_test_output("@@TEST@@ refused\nno such\n") == ("refused", "no such")
    assert smart.parse_self_test_output("boom") == ("refused", "boom")


def _disk(machine_id: uuid.UUID | None, serial: str, **fields: Any) -> Disk:
    fields.setdefault("latest", {"self_test": _log()})
    return Disk(serial=serial, model="WD", machine_id=machine_id, device="/dev/sda", **fields)


def test_one_disk_of_a_machine_at_a_time() -> None:
    every = disk_tests.intervals(AppSettings(disk_test_short_days=7, disk_test_long_days=30))
    one, two = uuid.uuid4(), uuid.uuid4()
    old = (NOW - timedelta(days=8)).isoformat()
    new = (NOW - timedelta(days=1)).isoformat()
    tested = _disk(one, "a", tests={"short_at": old, "long_at": new})
    never = _disk(one, "b")
    assert disk_tests.next_due([tested, never], every, NOW) == [(never, "long")]
    short_due = _disk(two, "c", tests={"short_at": old, "long_at": old})
    assert disk_tests.next_due([short_due], every, NOW) == [(short_due, "short")]

    busy = _disk(one, "d", latest={"self_test": _log(running=True)})
    assert disk_tests.next_due([never, busy], every, NOW) == []
    for disk in (
        _disk(two, "e", latest={}),
        _disk(two, "f", tests={"refused_at": new}),
        _disk(two, "g", latest={"missing": True, "self_test": _log()}),
    ):
        assert disk_tests.due_kind(disk, every, NOW) is None
    assert disk_tests.intervals(AppSettings()) == {}


async def _seed(db: Any) -> tuple[Machine, Disk]:
    machine = Machine(
        name="nas", ip_address="192.0.2.20", port=22, username="root",
        auth_method=AuthMethod.PASSWORD, host_key_fingerprint="SHA256:x", is_reachable=True,
        smart_devices=[_device(_log(("short", "passed", 1)))],
    )
    db.add(machine)
    await db.flush()
    await disk_history.record(db, machine, TH, NOW)
    await db.commit()
    return machine, (await db.scalars(select(Disk))).one()


def _device(self_test: dict[str, Any]) -> dict[str, Any]:
    return {"device": "/dev/sda", "model": "WD", "serial": "WD-1", "type": "sata",
            "passed": True, "self_test": self_test}


async def test_a_test_is_started_and_its_result_becomes_an_event(
    db_session_factory: Any, client: Any, monkeypatch: pytest.MonkeyPatch, celery_calls: Any
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as db:
        _machine, disk = await _seed(db)
        disk_id = str(disk.id)
    assert await tasks._start_due_disk_tests() == 0

    headers = await _api_token(client)
    settings = await client.patch(
        "/api/v1/settings", json={"disk_test_short_days": 7}, headers=headers
    )
    assert settings.status_code == 200
    assert await tasks._start_due_disk_tests() == 1

    asked = await client.post(
        f"/api/v1/disks/{disk_id}/self-test", json={"kind": "short"}, headers=headers
    )
    assert asked.status_code == 202

    answers: list[Any] = [SSHConnectionError("no route"), "@@TEST@@ started\n"]

    async def run(_machine: Any, _secret: Any, command: str, *_args: Any) -> CommandResult:
        assert "WD-1" in command
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return CommandResult(0, answer)

    async def secret(*_args: Any) -> str:
        return ""

    monkeypatch.setattr(tasks, "run_command", run)
    monkeypatch.setattr(tasks, "resolve_machine_credential", secret)
    assert (await tasks._start_disk_test(disk_id, "short", "jana"))["ok"] is False
    assert "no route" in (await client.get(f"/disks/{disk_id}")).text
    assert (await tasks._start_disk_test(disk_id, "short", "jana"))["ok"] is True
    # Under way: neither another one by hand nor by the clock.
    assert (await tasks._start_disk_test(disk_id, "long", None))["ok"] is False
    assert await tasks._start_due_disk_tests() == 0

    async with db_session_factory() as db:
        machine = (await db.scalars(select(Machine))).one()
        started = datetime.now(UTC)
        steps = [
            (_log(("short", "passed", 1), running=True), []),
            (_log(("short", "failed", 9), ("short", "passed", 1)), ["test_failed"]),
            (_log(("short", "failed", 9), ("short", "passed", 1)), []),
        ]
        for minute, (reading, expected) in enumerate(steps, 1):
            machine.smart_devices = [_device(reading)]
            events = await disk_history.record(
                db, machine, TH, started + timedelta(minutes=minute)
            )
            assert [e.kind for e in events] == expected
            await db.commit()
        assert events == []
        event = (await db.scalars(select(DiskEvent).where(DiskEvent.kind == "test_failed"))).one()
        assert event.severity == "critical"

    page = await client.get(f"/disks/{disk_id}")
    assert page.status_code == 200 and "Self-test FAILED (short)" in page.text
    detail = (await client.get(f"/api/v1/disks/{disk_id}", headers=headers)).json()
    assert detail["tests"]["last"]["status"] == "failed"
    assert detail["prediction"]["risk"] == "high"


def test_a_test_without_a_result_is_given_up() -> None:
    disk = _disk(uuid.uuid4(), "x")
    disk_tests.started(disk, "short", None, NOW)
    current = {"self_test": _log()}
    assert disk_tests.finish(disk, current, NOW + timedelta(hours=2)) == []
    found = disk_tests.finish(disk, current, NOW + timedelta(days=2))
    assert found == [("test_no_result", "info", {"test": "short"})]
    assert "pending" not in (disk.tests or {})
