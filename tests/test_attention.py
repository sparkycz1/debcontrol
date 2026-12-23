"""What needs attention in one list (`app.services.attention`), snoozing a
problem wherever it is shown, and the numbers in the menu."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db import session as db_session
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_health_snooze import MachineHealthSnooze
from app.db.models.notification_log import NotificationLog
from app.db.models.notification_rule import NotificationEventType
from app.db.models.role import Permission
from app.db.models.user import User
from app.services import attention, machine_health, nav_counts
from app.tasks import reachability_jobs
from app.web import templating
from tests.test_acknowledgements import _capture_webhook, _rule
from tests.test_api_v1_extended import _api_token

REBOOT = {
    "key": "updates.reboot", "category": "updates", "severity": "warning",
    "message": "reboot_required", "params": {}, "tab": "updates",
}
UNIT = {
    "key": "services.unit:nginx.service", "category": "services", "severity": "warning",
    "message": "unit_failed", "params": {"unit": "nginx.service"}, "tab": "logs",
}


def _machine(name: str, *findings: dict[str, Any], **values: Any) -> Machine:
    return Machine(
        name=name, ip_address="10.0.0.1", port=22, username="root",
        auth_method=AuthMethod.PASSWORD,
        health={"at": datetime.now(UTC).isoformat(), "findings": list(findings)},
        health_status="warning" if findings else "ok",
        **{"is_reachable": True, **values},
    )


async def _admin(db: Any) -> User:
    user: User = (await db.execute(select(User).limit(1))).scalar_one()
    return user


async def _seed(factory: Any, *rows: Any) -> list[uuid.UUID]:
    async with factory() as db:
        db.add_all(rows)
        await db.commit()
        return [row.id for row in rows]


async def test_the_same_problem_is_one_entry_and_the_worst_comes_first(
    client: Any, db_session_factory: Any
) -> None:
    now = datetime.now(UTC)
    await _seed(
        db_session_factory,
        _machine("web1", REBOOT, UNIT),
        _machine("web2", REBOOT),
        _machine("gone", is_reachable=False),
        _machine("fine"),
        EndpointCheck(name="shop", kind="http", target="https://shop.example.com",
                      last_ok=False, last_error="HTTP 502"),
        EndpointCheck(name="cert", kind="http", target="https://c.example.com", last_ok=True,
                      cert_warn_days=14, cert_expires_at=now + timedelta(days=10, hours=1)),
        EndpointCheck(name="known", kind="http", target="https://k.example.com", last_ok=False,
                      acknowledged_at=now),
    )
    async with db_session_factory() as db:
        gone = (await db.execute(select(Machine).where(Machine.name == "gone"))).scalar_one()
        gone.health_status = "critical"
        await db.commit()
        entries = await attention.listing(db, await _admin(db))
        by_group = {e.group: e for e in entries}

    assert [e.severity for e in entries] == ["critical"] * 2 + ["warning"] * 3
    reboot = by_group["warning:reboot_required"]
    assert reboot.single is None and [t.name for t in reboot.targets] == ["web1", "web2"]
    assert reboot.action is not None and reboot.action.url == "/machines?status=reboot"
    unit = by_group["warning:unit_failed"]
    assert unit.action is not None and "unit=nginx.service" in unit.action.url
    assert sum(1 for e in entries if e.category == "check") == 1
    assert sum(1 for e in entries if e.category == "certificate") == 1

    for path in ("/dashboard", "/health"):
        page = (await client.get(path)).text
        assert "Reboot needed" in page and "HTTP 502" in page
        assert 'data-snooze-group="warning:reboot_required"' in page


async def test_actions_need_their_own_permission(
    client: Any, db_session_factory: Any, login_as: Any
) -> None:
    user = await login_as(client, permissions={Permission.MACHINE_VIEW})
    await _seed(db_session_factory, _machine("web1", REBOOT))
    async with db_session_factory() as db:
        db.add(AppSettings(auto_backup_enabled=True, auto_backup_last_error="disk full"))
        await db.commit()
        viewer = await db.get(User, user.id)
        (entry,) = await attention.listing(db, viewer)
    # No power permission: only a way to look. debcontrol's own failed
    # backup is for accounts that see its settings.
    assert entry.action is not None and entry.action.label == "attention.action.open"


async def test_snoozing_a_problem_on_every_machine(
    client: Any, db_session_factory: Any
) -> None:
    ids = await _seed(
        db_session_factory, _machine("web1", REBOOT, UNIT), _machine("web2", REBOOT)
    )
    await client.get("/health")
    csrf = {"csrf_token": client.cookies.get("csrftoken")}

    response = await client.post(
        "/health/snooze",
        data={**csrf, "group": "warning:reboot_required", "duration": "3d",
              "note": "at the weekend", "origin": "dashboard"},
        follow_redirects=False,
    )
    refused = await client.post(
        "/health/snooze", data={**csrf, "group": "warning:unit_failed", "duration": "forever"}
    )

    assert response.status_code == 303 and response.headers["location"] == "/dashboard"
    assert refused.status_code == 422
    async with db_session_factory() as db:
        rows = (await db.execute(select(MachineHealthSnooze))).scalars().all()
        assert {r.machine_id for r in rows} == set(ids)
        assert {r.finding_key for r in rows} == {"updates.reboot"}
        web2 = await db.get(Machine, ids[1])
        assert web2.health_status == "ok"
        (entry,) = (
            await db.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "machine.health.snooze")
            )
        ).scalars()
        assert entry.details["machine_count"] == 2


async def test_api_attention_and_group_snooze(client: Any, db_session_factory: Any) -> None:
    await _seed(db_session_factory, _machine("web1", REBOOT), _machine("web2", REBOOT))
    headers = await _api_token(client)

    (entry,) = (await client.get("/api/v1/attention", headers=headers)).json()
    done = await client.post(
        "/api/v1/health/snoozes", headers=headers, json={"group": entry["group"], "hours": 5}
    )
    again = await client.post(
        "/api/v1/health/snoozes", headers=headers, json={"group": entry["group"]}
    )

    assert entry["machine_count"] == 2 and entry["text"] == "Reboot needed"
    assert done.status_code == 201 and len(done.json()["machines"]) == 2
    assert again.status_code == 404
    assert (await client.get("/api/v1/attention", headers=headers)).json() == []


async def test_a_restricted_account_snoozes_only_its_own_machines(
    db_session_factory: Any,
) -> None:
    ids = await _seed(db_session_factory, _machine("web1", REBOOT))
    async with db_session_factory() as db:
        done = await attention.snooze_group(
            db, "warning:reboot_required", group_ids={uuid.uuid4()}, hours=1, by="a", note=None
        )
        machine = await db.get(Machine, ids[0])
        assert done == [] and await machine_health.snoozes_for(db, machine.id) == []


async def test_snoozing_unreachable_is_acknowledging_the_machine(
    client: Any, db_session_factory: Any
) -> None:
    (machine_id,) = await _seed(
        db_session_factory, _machine("gone", is_reachable=False)
    )
    headers = await _api_token(client)
    url = f"/api/v1/machines/{machine_id}/health/snoozes"

    done = await client.post(
        url, headers=headers, json={"key": "connection.unreachable", "note": "moving house"}
    )
    health = (await client.get("/api/v1/health", headers=headers)).json()
    async with db_session_factory() as db:
        machine = await db.get(Machine, machine_id)
        assert machine.acknowledged_note == "moving house" and machine.health_status == "ok"
    cleared = await client.delete(f"{url}/connection.unreachable", headers=headers)

    assert done.status_code == 201 and done.json()["snooze"]["note"] == "moving house"
    assert [s["finding_key"] for s in health["snoozes"]] == ["connection.unreachable"]
    assert health["machines"] == []
    assert cleared.status_code == 204
    async with db_session_factory() as db:
        machine = await db.get(Machine, machine_id)
        assert machine.acknowledged_at is None and machine.health_status == "critical"


async def test_a_snoozed_problem_withholds_its_own_notification(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services.notifications import notify

    posted = _capture_webhook(monkeypatch)
    async with db_session_factory() as db:
        machine = _machine("web1", REBOOT, UNIT)
        db.add_all([
            machine,
            _rule(NotificationEventType.SERVICE_FAILED, NotificationEventType.REBOOT_REQUIRED),
        ])
        await db.commit()
        await machine_health.snooze(db, machine, str(UNIT["key"]), hours=1, by="alice")
        await db.commit()

        async def failed(units: str) -> None:
            await notify(db, NotificationEventType.SERVICE_FAILED, machine=machine,
                         context={"units": units, "details": units})

        await failed("nginx.service")
        assert posted == []
        history = (await db.execute(select(NotificationLog))).scalars().all()
        assert {row.target for row in history} == {"snoozed by alice"}
        # Another unit failed as well: that is news.
        await failed("nginx.service, cron.service")
        assert len(posted) == 1
        # A different problem of the same machine is not covered.
        await notify(db, NotificationEventType.REBOOT_REQUIRED, machine=machine)
        assert len(posted) == 2


async def test_an_acknowledgement_that_ran_out_counts_again(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.ssh.reachability import ReachabilityResult

    now = datetime.now(UTC)
    (machine_id,) = await _seed(
        db_session_factory,
        _machine("gone", is_reachable=False, acknowledged_at=now - timedelta(hours=2),
                 acknowledged_until=now - timedelta(hours=1), acknowledged_by="alice"),
    )

    async def still_down(*args: Any) -> ReachabilityResult:
        return ReachabilityResult(reachable=False, latency_ms=None)

    monkeypatch.setattr(reachability_jobs, "check_reachable", still_down)
    monkeypatch.setattr(db_session, "AsyncSessionLocal", db_session_factory)
    await reachability_jobs._ping_all_machines()

    async with db_session_factory() as db:
        machine = await db.get(Machine, machine_id)
        assert machine.acknowledged_at is None and machine.health_status == "critical"


async def test_menu_numbers(client: Any, db_session_factory: Any) -> None:
    await _seed(
        db_session_factory,
        _machine("web1", REBOOT, security_upgradable_count=3),
        EndpointCheck(name="shop", kind="http", target="https://s.example.com", last_ok=False),
    )
    nav_counts.reset()
    page = (await client.get("/machines")).text
    panel = (await client.get("/machines", headers={"HX-Request": "true"})).text

    assert page.count('class="nav-count') == 3
    assert "1 machine with a problem" in page and "nav-count-danger" in page
    assert 'class="nav-count' not in panel


def test_relative_times() -> None:
    now = datetime.now(UTC)
    shown = [
        str(templating._ago_markup(None, now - delta))
        for delta in (timedelta(seconds=5), timedelta(minutes=5), timedelta(hours=3),
                      timedelta(days=1), timedelta(days=4))
    ]
    assert [s.split(">")[1].split("<")[0] for s in shown] == [
        "just now", "5 min ago", "3 h ago", "1 day ago", "4 days ago"
    ]
    assert all("data-ago" in s and 'title="' in s for s in shown)
    old = str(templating._ago_markup(None, now - timedelta(days=90)))
    assert (now - timedelta(days=90)).strftime("%Y-%m-%d") in old
    assert str(templating._ago_markup(None, None)) == "—"
