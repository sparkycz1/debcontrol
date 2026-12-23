"""The Tasks page, its icon and its API (`app.services.task_center`)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from app.db.models.config_backup import ConfigBackupRun
from app.db.models.docker import DockerJob
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.db.models.role import Permission
from app.db.models.runbook import RunbookRun, RunbookRunStatus
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from app.db.models.scheduled_task_run import ScheduledTaskRun, ScheduledTaskRunStatus
from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus
from app.db.models.tune_up import TuneUpRun
from app.services import nav_counts, task_center
from tests.test_api_v1_extended import _api_token

EVERYTHING = {
    Permission.MACHINE_VIEW, Permission.RUNBOOK_RUN, Permission.SCHEDULING_VIEW
}


@pytest.fixture
async def seeded(db_session_factory: Any) -> dict[str, Any]:
    """Two machines in two groups; `web` has one of everything."""
    now = datetime.now(UTC)
    ids: dict[str, Any] = {"batch": uuid.uuid4()}
    async with db_session_factory() as db:
        machines = {}
        for index, name in enumerate(("web", "db")):
            group = MachineGroup(name=f"g-{name}")
            db.add(group)
            await db.flush()
            machines[name] = Machine(
                name=name, ip_address=f"10.0.0.{index + 1}", port=22, username="root",
                auth_method=AuthMethod.PASSWORD, group_id=group.id,
            )
            ids[f"group-{name}"] = group.id
        db.add_all(machines.values())
        await db.flush()
        web, other = machines["web"].id, machines["db"].id
        ids |= {"web": web, "db": other}
        update = MachineUpdateRun(
            machine_id=web, strategy=UpgradeStrategy.SECURITY, status=UpdateRunStatus.RUNNING,
            started_at=now - timedelta(minutes=3), created_at=now - timedelta(minutes=5),
        )
        db.add_all([
            update,
            DockerJob(machine_id=other, kind="prune", status="pending", target="images",
                      started_by="jana", created_at=now - timedelta(minutes=1)),
            DockerJob(machine_id=web, kind="container_update", status="blocked", target="nginx",
                      error="2 critical", created_at=now - timedelta(hours=1)),
            DockerJob(machine_id=web, kind="prune", status="failed", target="ancient",
                      created_at=now - timedelta(days=9)),
            TuneUpRun(machine_id=web, batch_id=ids["batch"], status="cancelled",
                      created_at=now - timedelta(hours=2)),
            ConfigBackupRun(machine_id=web, status="partial", created_at=now - timedelta(hours=3)),
            SecurityAudit(machine_id=web, status=SecurityAuditStatus.FAILED, error="no sudo",
                          created_at=now - timedelta(hours=4)),
            RunbookRun(machine_id=web, batch_id=ids["batch"], runbook_name="Rotate logs",
                       status=RunbookRunStatus.PENDING, created_at=now - timedelta(minutes=2)),
        ])
        schedule = ScheduledTask(
            name="Nightly", action="system_update", cron_expression="0 3 * * *",
            target_type=ScheduleTargetType.MACHINE, target_machine_id=web,
        )
        db.add(schedule)
        await db.flush()
        db.add(ScheduledTaskRun(
            scheduled_task_id=schedule.id, action="system_update",
            status=ScheduledTaskRunStatus.FAILED, summary="0 started, 1 skipped",
            started_at=now, finished_at=now, created_at=now - timedelta(hours=5),
        ))
        await db.commit()
        ids["update"] = update.id
        ids["schedule"] = schedule.id
    return ids


async def _list(db_session_factory: Any, user: Any, view: str) -> list[task_center.Task]:
    async with db_session_factory() as db:
        return await task_center.listing(db, user, view)


async def test_every_kind_in_one_list(client, login_as, db_session_factory, seeded):
    user = await login_as(client, permissions=EVERYTHING)
    active = await _list(db_session_factory, user, "active")
    assert [(t.kind, t.state) for t in active] == [
        ("update", "running"), ("docker", "waiting"), ("runbook", "waiting")
    ]
    assert active[0].url == f"/machines/{seeded['web']}/updates/{seeded['update']}"
    assert active[0].seconds == pytest.approx(180, abs=5)

    failed = await _list(db_session_factory, user, "failed")
    assert [(t.kind, t.error) for t in failed] == [
        ("docker", "2 critical"), ("audit", "no sudo"), ("schedule", "0 started, 1 skipped")
    ]
    everything = await _list(db_session_factory, user, "all")
    assert {t.kind for t in everything} == set(task_center.KINDS)
    assert [t.state for t in everything if t.kind in ("tune_up", "config_backup")] == [
        "cancelled", "done"
    ]
    assert "ancient" not in {t.target for t in everything}


async def test_only_what_the_account_may_open(client, login_as, db_session_factory, seeded):
    user = await login_as(
        client,
        username="db-only",
        permissions=EVERYTHING,
        group_ids={seeded["group-db"]},
    )
    assert [t.kind for t in await _list(db_session_factory, user, "all")] == ["docker"]
    page = (await client.get("/tasks?view=all")).text
    assert "images" in page
    assert "Rotate logs" not in page
    assert "Nightly" not in page

    plain = await login_as(client, username="viewer", permissions={Permission.MACHINE_VIEW})
    kinds = {t.kind for t in await _list(db_session_factory, plain, "all")}
    assert kinds == set(task_center.KINDS) - {"runbook", "schedule"}
    async with db_session_factory() as db:
        assert (await nav_counts.for_user(db, plain))["/tasks"][0] == 2
        assert (await nav_counts.for_user(db, user))["/tasks"][0] == 1

    await login_as(client, username="nobody", permissions={Permission.AUDIT_VIEW})
    assert (await client.get("/tasks")).status_code == 403
    assert 'id="tasks-badge"' not in (await client.get("/audit")).text


async def test_the_page_in_both_languages(client, db_session_factory, seeded):
    page = (await client.get("/tasks")).text
    assert "Prune" in page or "Clean" in page
    assert f"/machines/{seeded['web']}/updates/{seeded['update']}" in page
    for locale, word in (("cs", "Běží a čeká"), ("en", "Running and waiting")):
        csrf = client.cookies.get("csrftoken")
        await client.post("/account/locale", data={"locale": locale, "csrf_token": csrf})
        for view in task_center.VIEWS:
            page = (await client.get(f"/tasks?view={view}")).text
            assert word in page
            assert "tasks." not in page.replace("tasks.css", "")
    only = (await client.get("/tasks?view=failed&kind=audit")).text
    assert "no sudo" in only
    assert "2 critical" not in only
    assert (await client.get("/tasks?view=nonsense&kind=nonsense")).status_code == 200
    panel = (await client.get("/tasks/panel?view=failed")).text
    assert panel.lstrip().startswith(("{#", "<div id=\"tasks-panel\"", "<div"))


async def test_the_icon_counts_and_rests(client, db_session_factory, seeded):
    page = (await client.get("/dashboard")).text
    assert "3 tasks running or waiting" in page
    badge = (await client.get("/tasks/badge", headers={"HX-Request": "true"})).text
    assert 'hx-trigger="every 15s"' in badge
    async with db_session_factory() as db:
        for model, value in (
            (MachineUpdateRun, UpdateRunStatus.SUCCEEDED),
            (DockerJob, "succeeded"),
            (RunbookRun, RunbookRunStatus.SUCCEEDED),
        ):
            for row in (await db.scalars(model.__table__.select().with_only_columns(model.id))):
                (await db.get(model, row)).status = value
        await db.commit()
    nav_counts.reset()
    badge = (await client.get("/tasks/badge")).text
    assert "hx-get" not in badge


async def test_the_api(client, seeded):
    headers = await _api_token(client)
    tasks = (await client.get("/api/v1/tasks", headers=headers)).json()
    assert [t["state"] for t in tasks] == ["running", "waiting", "waiting"]
    assert tasks[0]["detail"] == "security"
    docker = await client.get("/api/v1/tasks?view=failed&kind=docker", headers=headers)
    assert [t["target"] for t in docker.json()] == ["nginx"]
    assert (await client.get("/api/v1/tasks?view=x", headers=headers)).status_code == 422
    assert len((await client.get("/api/v1/tasks?view=all&limit=2", headers=headers)).json()) == 2
