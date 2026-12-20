"""A stored cron expression that a newer croniter no longer accepts (8.0
rejects e.g. `5,5#3` in day-of-week) must not turn "enable" into a 500:
the web toggle keeps the task disabled and sends the user to the edit form
with the reason, the API answers 422."""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from tests.test_api_v1_extended import _api_token

# Accepted by croniter 7, rejected by croniter 8.
STALE_EXPRESSION = "0 3 * * 5,5#3"


async def _stale_task(factory: async_sessionmaker[AsyncSession]) -> uuid.UUID:
    async with factory() as db:
        task = ScheduledTask(
            name="stale-cron",
            action="check_updates",
            action_params={},
            target_type=ScheduleTargetType.ALL_MACHINES,
            cron_expression=STALE_EXPRESSION,
            is_enabled=False,
        )
        db.add(task)
        await db.commit()
        return task.id


async def test_web_toggle_sends_stale_expression_to_edit_form(client, db_session_factory):
    task_id = await _stale_task(db_session_factory)
    await client.get("/scheduling/new")
    csrf_token = client.cookies.get("csrftoken")

    toggled = await client.post(f"/scheduling/{task_id}/toggle", data={"csrf_token": csrf_token})

    assert toggled.status_code == 303
    location = toggled.headers["location"]
    assert location.startswith(f"/scheduling/{task_id}/edit?cron_error=")
    edit = await client.get(location)
    assert edit.status_code == 200
    assert "no longer valid" in edit.text, location
    async with db_session_factory() as db:
        task = await db.get(ScheduledTask, task_id)
        assert task is not None
        assert task.is_enabled is False
        assert task.next_run_at is None


async def test_edit_form_ignores_unsigned_cron_error(client, db_session_factory):
    task_id = await _stale_task(db_session_factory)
    edit = await client.get(f"/scheduling/{task_id}/edit?cron_error=injected-text")
    assert edit.status_code == 200
    assert "injected-text" not in edit.text


async def test_api_enable_stale_expression_is_422(client, db_session_factory):
    headers = await _api_token(client)
    task_id = await _stale_task(db_session_factory)

    enable = await client.post(f"/api/v1/scheduling/{task_id}/enable", headers=headers)

    assert enable.status_code == 422
    assert "can't be scheduled" in enable.json()["detail"]
    async with db_session_factory() as db:
        task = await db.get(ScheduledTask, task_id)
        assert task is not None
        assert task.is_enabled is False


async def test_api_rejects_expression_that_never_fires(client):
    """Valid syntax with no possible date (Feb 31st) is a 422 on save, not
    a 500 when the next run is computed."""
    headers = await _api_token(client)
    create = await client.post(
        "/api/v1/scheduling",
        json={
            "name": "never",
            "action": "check_updates",
            "target_type": "all_machines",
            "cron_expression": "0 0 31 2 *",
            "is_enabled": True,
        },
        headers=headers,
    )
    assert create.status_code == 422
    assert "never fires" in create.text
