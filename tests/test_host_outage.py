"""One notification for a Proxmox VE host and the guests that went down with
it (`app.services.host_outage`)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

import app.services.notifications as notifications_module
from app.core.security import encrypt_secret
from app.db.models.app_settings import AppSettings
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.db.models.notification_log import NotificationLog
from app.db.models.notification_rule import NotificationEventType, NotificationRule
from app.db.models.role import Role
from app.db.models.user import User
from app.services import host_outage
from app.ssh.reachability import ReachabilityResult
from app.tasks.reachability_jobs import _check_machine_reachability_now, _ping_all_machines

ADDRESSES = {"pve1": "10.0.0.1", "web": "10.0.0.2", "db": "10.0.0.3", "other": "10.0.0.9"}


class Fleet:
    def __init__(self, factory: Any, sent: list[tuple[str, str]], down: set[str]) -> None:
        self.factory, self.sent, self.down = factory, sent, down

    async def sweep(self) -> list[tuple[str, str]]:
        """Everything is due again; returns the messages sent."""
        self.sent.clear()
        async with self.factory() as db:
            await db.execute(update(Machine).values(last_ping_at=None))
            await db.commit()
        await _ping_all_machines()
        return list(self.sent)

    async def machine(self, name: str) -> Machine:
        async with self.factory() as db:
            found: Machine = (
                await db.scalars(select(Machine).where(Machine.name == name))
            ).one()
            return found

    async def age_samples(self, by: timedelta) -> None:
        async with self.factory() as db:
            await db.execute(
                update(MachineReachabilitySample).values(
                    checked_at=datetime.now(UTC) - by
                )
            )
            await db.commit()

    async def suppressed(self) -> list[tuple[str | None, str]]:
        async with self.factory() as db:
            rows = await db.scalars(
                select(NotificationLog).where(NotificationLog.status == "suppressed")
            )
            return sorted((r.machine_name, r.target) for r in rows.all())


@pytest.fixture
async def fleet(db_session_factory: Any, monkeypatch: Any) -> Fleet:
    sent: list[tuple[str, str]] = []
    down: set[str] = set()

    async def _reachable(address: str, port: int) -> ReachabilityResult:
        up = next(n for n, a in ADDRESSES.items() if a == address) not in down
        return ReachabilityResult(reachable=up, latency_ms=1.0 if up else None)

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    monkeypatch.setattr("app.tasks.reachability_jobs.check_reachable", _reachable)
    monkeypatch.setattr(
        notifications_module,
        "send_smtp_message",
        lambda _settings, _to, subject, body: sent.append((subject, body)),
    )
    async with db_session_factory() as db:
        db.add(
            AppSettings(
                id=1,
                smtp_enabled=True,
                smtp_host="smtp.example.com",
                smtp_password_encrypted=encrypt_secret("x"),
            )
        )
        user = User(username="oncall", auth_provider="local", email="oncall@example.com",
                    role=Role(name="oncall"))
        db.add(user)
        for name, address in ADDRESSES.items():
            machine = Machine(
                name=name, ip_address=address, port=22, username="root",
                auth_method=AuthMethod.PASSWORD, is_reachable=True,
            )
            if name == "pve1":
                machine.pve_version = "9.1"
                machine.pve_guests = [
                    {"vmid": 101, "name": "web", "type": "qemu", "status": "running"},
                    {"vmid": 102, "name": "db", "type": "lxc", "status": "running"},
                    {"vmid": 103, "name": "unmanaged", "type": "lxc", "status": "running"},
                ]
            db.add(machine)
        rule = NotificationRule(
            name="all",
            enabled=True,
            event_types=[
                NotificationEventType.MACHINE_UNREACHABLE.value,
                NotificationEventType.MACHINE_REACHABLE_AGAIN.value,
            ],
        )
        rule.users = [user]
        db.add(rule)
        await db.commit()
    return Fleet(db_session_factory, sent, down)


async def test_a_host_speaks_for_its_guests(fleet):
    fleet.down |= {"pve1", "web", "db"}
    messages = await fleet.sweep()
    assert [s for s, _ in messages] == ["debcontrol: pve1 is unreachable"]
    assert "VM/CT (2): db, web" in messages[0][1]
    reason = 'runs on "pve1", which reported it'
    assert await fleet.suppressed() == [("db", reason), ("web", reason)]

    fleet.down.clear()
    messages = await fleet.sweep()
    assert [s for s, _ in messages] == ["debcontrol: pve1 is reachable again"]
    assert (await fleet.machine("web")).outage_host_id is None


async def test_an_ordinary_outage_is_reported_as_before(fleet):
    fleet.down |= {"web", "other"}
    subjects = {s for s, _ in await fleet.sweep()}
    assert subjects == {"debcontrol: web is unreachable", "debcontrol: other is unreachable"}


@pytest.mark.parametrize("first", ["web", "pve1"])
async def test_whoever_is_noticed_first_the_message_is_one(fleet, first):
    """ "Check now" on one machine: the others' turn had not come yet."""
    fleet.down |= {"pve1", "web", "db"}
    await _check_machine_reachability_now(str((await fleet.machine(first)).id))
    assert [s for s, _ in fleet.sent] == ["debcontrol: pve1 is unreachable"]
    assert "VM/CT (2): db, web" in fleet.sent[0][1]
    assert (await fleet.machine("db")).is_reachable is False


async def test_a_guest_that_follows_later_belongs_to_the_same_outage(fleet):
    await fleet.sweep()  # Its history says that the host was there a moment ago.
    fleet.down |= {"pve1", "db"}
    assert len(await fleet.sweep()) == 1
    fleet.down.add("web")
    assert await fleet.sweep() == []


async def test_a_guest_failing_long_after_its_host_is_news(fleet):
    fleet.down.add("pve1")
    await fleet.sweep()
    await fleet.age_samples(host_outage.TOGETHER * 2)
    fleet.down.add("web")
    assert [s for s, _ in await fleet.sweep()] == ["debcontrol: web is unreachable"]


async def test_a_guest_left_behind_is_reported_after_a_while(fleet):
    fleet.down |= {"pve1", "web", "db"}
    await fleet.sweep()
    fleet.down.remove("pve1")
    assert [s for s, _ in await fleet.sweep()] == ["debcontrol: pve1 is reachable again"]
    await fleet.age_samples(host_outage.LEFT_BEHIND * 2)
    subjects = {s for s, _ in await fleet.sweep()}
    assert subjects == {"debcontrol: web is unreachable", "debcontrol: db is unreachable"}
    # Said once, and its return is news again too.
    assert await fleet.sweep() == []
    fleet.down.clear()
    assert len(await fleet.sweep()) == 2


async def test_a_rule_for_the_guest_alone_still_fires(fleet, db_session_factory):
    async with db_session_factory() as db:
        rule = (await db.scalars(select(NotificationRule))).one()
        web = (await db.scalars(select(Machine).where(Machine.name == "web"))).one()
        rule.machines = [web]
        await db.commit()
    fleet.down |= {"pve1", "web", "db"}
    assert [s for s, _ in await fleet.sweep()] == ["debcontrol: web is unreachable"]


async def test_only_the_node_a_guest_runs_on_is_its_host(db_session_factory):
    guests = [{"vmid": 7, "name": "app", "node": "n2", "type": "lxc"}]
    async with db_session_factory() as db:
        for name in ("n1", "n2", "app"):
            db.add(
                Machine(
                    name=name, ip_address=f"10.1.0.{len(name)}", port=22, username="root",
                    auth_method=AuthMethod.PASSWORD,
                    pve_version=None if name == "app" else "9.1",
                    pve_guests=None if name == "app" else guests,
                    pve_cluster=None if name == "app" else {
                        "nodes": [{"name": n, "local": n == name} for n in ("n1", "n2")]
                    },
                )
            )
        await db.commit()
        ids = {m.name: m.id for m in (await db.scalars(select(Machine))).all()}
        assert await host_outage.host_of_guest(db) == {ids["app"]: ids["n2"]}


