"""Waiting for a worker must not keep the request's database connection."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from sqlalchemy import select

from app.db import session as db_session
from app.db.models.machine_group import MachineGroup
from app.db.session import _request_session, _RequestSession, release_request_connection
from app.tasks.wait import task_answer


class _Answer:
    def get(self, timeout: float) -> str:
        return f"answer within {timeout}"

    def forget(self) -> None:
        self.forgotten = True


@pytest.fixture
def in_request(db_session_factory: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(db_session, "AsyncSessionLocal", db_session_factory)
    yield
    _request_session.set(None)


async def test_a_read_is_ended_before_the_wait(in_request, db_session_factory):
    async for db in db_session.get_db():
        group = MachineGroup(name="kept")
        db.add(group)
        await db.commit()
        await db.execute(select(MachineGroup))
        assert db.in_transaction()
        answers = await asyncio.gather(*(task_answer(_Answer(), timeout=n) for n in (1, 2, 3)))
        assert answers == ["answer within 1", "answer within 2", "answer within 3"]
        assert not db.in_transaction()
        assert group.name == "kept"  # loaded objects stay usable


async def test_an_answer_does_not_stay_in_redis():
    """A file from a Docker volume can be 50 MB."""
    answer = _Answer()
    await task_answer(answer, timeout=1)
    assert answer.forgotten


async def test_unsaved_changes_are_left_to_the_route(db_session_factory):
    async with db_session_factory() as db:
        token = _request_session.set(_RequestSession(db))
        try:
            await db.execute(select(MachineGroup))
            db.add(MachineGroup(name="not yet"))
            await release_request_connection()
            assert db.in_transaction()
            await db.rollback()
        finally:
            _request_session.reset(token)


async def test_nothing_to_release_outside_a_request():
    await release_request_connection()
