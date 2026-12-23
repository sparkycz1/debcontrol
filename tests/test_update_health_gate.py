"""The update health gate and canary rollouts
(`app.services.update_health_gate`, `trigger_updates(canary=...)`,
`app.tasks.update_run_jobs._finish_update_run`)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.services import update_batches, update_health_gate
from app.services.machine_actions import trigger_updates
from app.ssh import health_gate as ssh_health_gate
from app.tasks import update_run_jobs


def _machine(name: str, ip: str) -> Machine:
    return Machine(
        name=name,
        ip_address=ip,
        port=22,
        username="root",
        auth_method=AuthMethod.PASSWORD,
        host_key_fingerprint="SHA256:x",
    )


async def _machines(db_session_factory: Any, count: int) -> list[uuid.UUID]:
    async with db_session_factory() as db:
        machines = [_machine(f"m{i}", f"10.0.9.{i}") for i in range(count)]
        db.add_all(machines)
        await db.commit()
        return [m.id for m in machines]


# --- reading and comparing -----------------------------------------------------


def test_parse_reads_both_sections_and_tells_unknown_apart() -> None:
    reading = ssh_health_gate.parse(
        "===FAILED===\n@@OK\nfoo.service\n===CONTAINERS===\n@@OK\nweb\ndb\n"
    )
    assert reading == {"failed_units": ["foo.service"], "containers": ["db", "web"]}
    # No systemd, no readable Docker: unknown, not "nothing".
    assert ssh_health_gate.parse("===FAILED===\n===CONTAINERS===\n") == {
        "failed_units": None,
        "containers": None,
    }


def test_compare_counts_only_what_got_worse() -> None:
    before = {
        "failed_units": ["old.service"],
        "containers": ["web", "db"],
        "checks": {"a": {"name": "Shop", "ok": True}, "b": {"name": "Old", "ok": False}},
    }
    same = {
        "failed_units": ["old.service"],
        "containers": ["web", "db", "new"],
        "checks": {"a": {"name": "Shop", "ok": True}, "b": {"name": "Old", "ok": False}},
    }
    assert update_health_gate.compare(before, same)["outcome"] == update_health_gate.SAME

    worse = {
        "failed_units": ["old.service", "nginx.service"],
        "containers": ["web"],
        "checks": {"a": {"name": "Shop", "ok": False}, "b": {"name": "Old", "ok": False}},
    }
    diff = update_health_gate.compare(before, worse)
    assert diff == {
        "outcome": update_health_gate.WORSE,
        "failed_units": ["nginx.service"],
        "stopped_containers": ["db"],
        "failing_checks": ["Shop"],
    }
    assert "nginx.service" in update_health_gate.summary(diff)

    # Nothing readable either time: unknown, never worse.
    blank: dict[str, Any] = {"failed_units": None, "containers": None, "checks": {}}
    assert update_health_gate.compare(blank, blank)["outcome"] == update_health_gate.UNKNOWN
    assert update_health_gate.compare(None, worse)["outcome"] == update_health_gate.UNKNOWN


@pytest.mark.parametrize(
    ("target", "host"),
    [
        ("https://web1.example.com/health", "web1.example.com"),
        ("10.0.0.5:443", "10.0.0.5"),
        ("[2001:db8::1]:22", "2001:db8::1"),
        ("10.0.0.5", "10.0.0.5"),
    ],
)
def test_host_of_a_check_target(target: str, host: str) -> None:
    assert update_health_gate._host_of(target) == host


async def test_machine_checks_are_its_own(db_session_factory: Any) -> None:
    async with db_session_factory() as db:
        machine = _machine("web1", "10.0.0.5")
        other = _machine("web10", "10.0.0.50")
        db.add_all([machine, other])
        await db.flush()
        db.add_all(
            [
                EndpointCheck(name="By IP", kind="tcp", target="10.0.0.5:443"),
                EndpointCheck(name="By name", kind="http", target="https://web1/"),
                EndpointCheck(name="From it", kind="http", target="http://x/",
                              source_machine_id=machine.id),
                # A longer address and name that merely contain it: not its own.
                EndpointCheck(name="Other", kind="tcp", target="10.0.0.50:443"),
                EndpointCheck(name="Other name", kind="http", target="https://web10/"),
                EndpointCheck(name="Push", kind="push", target="10.0.0.5"),
                EndpointCheck(name="Off", kind="ping", target="10.0.0.5", enabled=False),
            ]
        )
        await db.commit()
        names = [c.name for c in await update_health_gate.machine_checks(db, machine)]
    assert names == ["By IP", "By name", "From it"]


# --- canary waves --------------------------------------------------------------


async def test_canary_starts_one_machine_then_the_rest(
    db_session_factory: Any, celery_calls: Any
) -> None:
    ids = await _machines(db_session_factory, 3)
    async with db_session_factory() as db:
        machines = list((await db.execute(select(Machine).where(Machine.id.in_(ids)))).scalars())
        await trigger_updates(
            db, machines, UpgradeStrategy.FULL_UPGRADE, canary=True, health_gate=True
        )
        runs = list((await db.execute(select(MachineUpdateRun))).scalars())
    assert sorted(r.rollout_position or 0 for r in runs) == [0, 1, 1]
    assert all(r.health_gate for r in runs)
    assert update_batches.rollout_mode(runs) == update_batches.ROLLOUT_CANARY
    started = [c for c in celery_calls if c[0] == "app.tasks.jobs.run_machine_update"]
    canary = next(r for r in runs if r.rollout_position == 0)
    assert [c[1][0] for c in started] == [str(canary.id)]


async def test_one_machine_canary_is_just_a_run(
    db_session_factory: Any, celery_calls: Any
) -> None:
    ids = await _machines(db_session_factory, 1)
    async with db_session_factory() as db:
        machines = list((await db.execute(select(Machine).where(Machine.id.in_(ids)))).scalars())
        await trigger_updates(db, machines, UpgradeStrategy.FULL_UPGRADE, canary=True)
        runs = list((await db.execute(select(MachineUpdateRun))).scalars())
    assert [r.rollout_position for r in runs] == [None]
    assert update_batches.rollout_mode(runs) == update_batches.ROLLOUT_ALL


async def _finished_canary(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch, after: dict[str, Any]
) -> tuple[str, list[str]]:
    ids = await _machines(db_session_factory, 3)
    async with db_session_factory() as db:
        machines = list((await db.execute(select(Machine).where(Machine.id.in_(ids)))).scalars())
        await trigger_updates(
            db, machines, UpgradeStrategy.FULL_UPGRADE, canary=True, health_gate=True
        )
        runs = list((await db.execute(select(MachineUpdateRun))).scalars())
        canary = next(r for r in runs if r.rollout_position == 0)
        canary.status = UpdateRunStatus.SUCCEEDED
        canary.health_before = {"failed_units": [], "containers": ["web"], "checks": {}}
        await db.commit()
        rest = [str(r.id) for r in runs if r.rollout_position == 1]
        canary_id = str(canary.id)

    async def _capture(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return dict(after)

    async def _no_wait(_seconds: float) -> None:
        return None

    async def _secret(*_args: Any) -> None:
        return None

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    monkeypatch.setattr(update_health_gate, "capture", _capture)
    monkeypatch.setattr(update_run_jobs, "resolve_machine_credential", _secret)
    monkeypatch.setattr("app.tasks.update_run_jobs.asyncio.sleep", _no_wait)
    await update_run_jobs._finish_update_run(canary_id)
    return canary_id, rest


async def test_a_healthy_canary_starts_the_rest_together(
    db_session_factory: Any, celery_calls: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary_id, rest = await _finished_canary(
        db_session_factory,
        monkeypatch,
        {"failed_units": [], "containers": ["web"], "checks": {}},
    )
    started = [c[1][0] for c in celery_calls if c[0] == "app.tasks.jobs.run_machine_update"]
    assert sorted(started[-2:]) == sorted(rest)
    async with db_session_factory() as db:
        canary = await db.get(MachineUpdateRun, uuid.UUID(canary_id))
        assert canary is not None and canary.health_outcome == update_health_gate.SAME
        assert "as healthy as before" in (canary.output or "")


async def test_a_less_healthy_canary_stops_the_rest(
    db_session_factory: Any, celery_calls: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary_id, rest = await _finished_canary(
        db_session_factory,
        monkeypatch,
        {"failed_units": ["nginx.service"], "containers": [], "checks": {}},
    )
    started = [c[1][0] for c in celery_calls if c[0] == "app.tasks.jobs.run_machine_update"]
    assert not set(started) & set(rest)
    async with db_session_factory() as db:
        canary = await db.get(MachineUpdateRun, uuid.UUID(canary_id))
        assert canary is not None and canary.health_outcome == update_health_gate.WORSE
        assert (canary.health_after or {})["diff"]["stopped_containers"] == ["web"]
        for run_id in rest:
            run = await db.get(MachineUpdateRun, uuid.UUID(run_id))
            assert run is not None and run.status == UpdateRunStatus.FAILED
            assert "less healthy" in (run.error or "") and "nginx.service" in (run.error or "")


# --- forms and API -------------------------------------------------------------


async def test_group_form_and_api_pass_the_gate_and_rollout(
    client: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    from tests.test_api_v1_extended import _api_token

    await _machines(db_session_factory, 3)
    page = await client.get("/machine-groups/all")
    assert 'name="health_gate"' in page.text and 'value="canary"' in page.text
    csrf = client.cookies.get("csrftoken")
    response = await client.post(
        "/machine-groups/all/updates",
        data={
            "strategy": "full_upgrade",
            "health_gate": "true",
            "rollout": "canary",
            "csrf_token": csrf,
        },
    )
    assert response.status_code == 303
    async with db_session_factory() as db:
        runs = list((await db.execute(select(MachineUpdateRun))).scalars())
    assert all(r.health_gate for r in runs)
    assert update_batches.rollout_mode(runs) == update_batches.ROLLOUT_CANARY

    headers = await _api_token(client)
    api = await client.post(
        "/api/v1/machine-groups/all/updates",
        json={"strategy": "full_upgrade", "health_gate": True, "rollout": "one_by_one"},
        headers=headers,
    )
    assert api.status_code == 200, api.text
    bad = await client.post(
        "/api/v1/machine-groups/all/updates",
        json={"strategy": "full_upgrade", "rollout": "sideways"},
        headers=headers,
    )
    assert bad.status_code == 422
