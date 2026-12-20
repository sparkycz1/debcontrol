"""A streamed AI turn end to end: the draft the chat page shows while the
worker writes, the doorbell rung when the reply is stored, and Stop
(`app.services.ai_live`, `app.tasks.ai_jobs`, `POST .../stop`,
`GET .../draft`)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select

from app.ai.base import ChatTurnResult
from app.db.models.ai_message import AiMessage, AiMessageRole
from app.main import app
from app.services import ai_live
from app.tasks import ai_jobs
from tests.test_ai_streaming import FakeLiveRedis
from tests.test_ai_web import (
    ALL_AI_PERMISSIONS,
    FakeClient,
    create_conversation,
    get_user,
    install_fake_client,
    setup_provider,
    text_turn,
    use_test_db,
)

__all__ = ["use_test_db"]  # the fixture, re-used from test_ai_web


class _FakeAioredis:
    def __init__(self, redis: FakeLiveRedis) -> None:
        self._redis = redis

    def from_url(self, *_args: Any, **_kwargs: Any) -> FakeLiveRedis:
        return self._redis


@pytest.fixture
def live_redis(monkeypatch: pytest.MonkeyPatch) -> FakeLiveRedis:
    redis = FakeLiveRedis()
    monkeypatch.setattr(ai_live, "aioredis", _FakeAioredis(redis))
    monkeypatch.setattr(ai_live, "_STOP_CHECK_EVERY_SECONDS", 0)
    monkeypatch.setattr(ai_jobs, "_STOP_POLL_SECONDS", 0.01)
    return redis


async def _conversation_awaiting_reply(db_session_factory: Any) -> uuid.UUID:
    user = await get_user(db_session_factory)
    provider_id, model_id = await setup_provider(db_session_factory)
    conversation_id = await create_conversation(db_session_factory, user.id, provider_id, model_id)
    async with db_session_factory() as db:
        db.add(
            AiMessage(
                conversation_id=conversation_id,
                role=AiMessageRole.USER,
                content="hi",
                provider_native=[{"role": "user", "content": "hi"}],
            )
        )
        await db.commit()
    return conversation_id


async def _assistant_messages(db_session_factory: Any, conversation_id: uuid.UUID) -> list[Any]:
    async with db_session_factory() as db:
        result = await db.execute(
            select(AiMessage).where(
                AiMessage.conversation_id == conversation_id,
                AiMessage.role == AiMessageRole.ASSISTANT,
            )
        )
        return list(result.scalars().all())


async def test_a_turn_streams_its_draft_and_rings_when_stored(
    client, db_session_factory, use_test_db, monkeypatch, live_redis
):
    conversation_id = await _conversation_awaiting_reply(db_session_factory)
    install_fake_client(monkeypatch, [text_turn("Hello there")])

    outcome = await ai_jobs._run_turn(str(conversation_id), allow_tools=True)

    assert outcome["ok"] is True
    kinds = [kind for _channel, kind in live_redis.published]
    assert kinds[0] == "ai-draft" and kinds[-1] == "ai-done"
    assert {channel for channel, _kind in live_redis.published} == {
        ai_live.channel_for(conversation_id)
    }
    assert live_redis.values == {}  # the draft is gone once the reply is stored
    [reply] = await _assistant_messages(db_session_factory, conversation_id)
    assert reply.content == "Hello there"


class _StoppedMidway(FakeClient):
    """Writes a little, then the owner presses Stop while it 'thinks'."""

    def __init__(self, redis: FakeLiveRedis, conversation_id: uuid.UUID) -> None:
        super().__init__([])
        self.redis = redis
        self.conversation_id = conversation_id
        self.cancelled = False

    async def send(self, *args: Any, on_text: Any = None, **kwargs: Any) -> ChatTurnResult:
        await on_text("Partial answer")
        await ai_live.request_stop(self.redis, self.conversation_id)
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        raise AssertionError("not stopped")


async def test_stop_cancels_the_call_and_keeps_the_partial_text(
    client, db_session_factory, use_test_db, monkeypatch, live_redis
):
    conversation_id = await _conversation_awaiting_reply(db_session_factory)
    fake = _StoppedMidway(live_redis, conversation_id)
    monkeypatch.setattr(ai_jobs, "build_client", lambda config: fake)

    outcome = await ai_jobs._run_turn(str(conversation_id), allow_tools=True)

    assert outcome == {"ok": False, "error": "stopped", "stopped": True}
    assert fake.cancelled
    [reply] = await _assistant_messages(db_session_factory, conversation_id)
    assert reply.content == "Partial answer\n\n*Stopped.*"
    assert reply.provider_native is None and reply.pending_actions is None
    assert live_redis.values == {}
    assert live_redis.published[-1][1] == "ai-done"


async def test_a_stop_before_the_first_call_sends_nothing(
    client, db_session_factory, use_test_db, monkeypatch, live_redis
):
    conversation_id = await _conversation_awaiting_reply(db_session_factory)
    fake = install_fake_client(monkeypatch, [text_turn("never")])
    await ai_live.request_stop(live_redis, conversation_id)

    await ai_jobs._run_turn(str(conversation_id), allow_tools=True)

    assert fake.calls == []
    [reply] = await _assistant_messages(db_session_factory, conversation_id)
    assert reply.content == "*Stopped.*"


async def test_the_draft_route_shows_the_text_so_far_to_the_owner_only(
    client, login_as, db_session_factory
):
    conversation_id = await _conversation_awaiting_reply(db_session_factory)
    await app.state.redis.set(f"debcontrol:ai:draft:{conversation_id}", "Hello <b>there</b>")

    draft = await client.get(f"/ai/conversations/{conversation_id}/draft")
    assert draft.status_code == 200
    assert "Hello &lt;b&gt;there&lt;/b&gt;" in draft.text  # text, never markup

    page = await client.get(f"/ai/conversations/{conversation_id}")
    assert f'data-live-doorbell="/ai/conversations/{conversation_id}/live/ws"' in page.text
    assert f'hx-get="/ai/conversations/{conversation_id}/draft"' in page.text
    assert f'action="/ai/conversations/{conversation_id}/stop"' in page.text

    await login_as(client, permissions=ALL_AI_PERMISSIONS, username="someone-else")
    other = await client.get(f"/ai/conversations/{conversation_id}/draft")
    assert other.status_code == 404


async def test_stop_needs_csrf_and_only_asks_while_a_reply_is_awaited(
    client, db_session_factory
):
    conversation_id = await _conversation_awaiting_reply(db_session_factory)
    stop_key = f"debcontrol:ai:stop:{conversation_id}"
    await client.get(f"/ai/conversations/{conversation_id}")
    csrf_token = client.cookies.get("csrftoken")

    refused = await client.post(f"/ai/conversations/{conversation_id}/stop", data={})
    assert refused.status_code == 403
    assert await app.state.redis.get(stop_key) is None

    stopped = await client.post(
        f"/ai/conversations/{conversation_id}/stop",
        data={"csrf_token": csrf_token},
        headers={"HX-Request": "true"},
    )
    assert stopped.status_code == 204
    assert await app.state.redis.get(stop_key) == "1"

    # Answered: nothing left to stop.
    app.state.redis._values.pop(stop_key)
    async with db_session_factory() as db:
        db.add(AiMessage(conversation_id=conversation_id, role=AiMessageRole.ASSISTANT,
                         content="done", provider_native=None))
        await db.commit()
    late = await client.post(
        f"/ai/conversations/{conversation_id}/stop", data={"csrf_token": csrf_token}
    )
    assert late.status_code == 303
    assert await app.state.redis.get(stop_key) is None
