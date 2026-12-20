"""An AI reply while it is being written: the draft text, the Stop button,
and the doorbell that tells the open chat page to look.

The worker (`app.tasks.ai_jobs._run_turn`) streams the model's answer
(`BaseAiClient.send(on_text=...)`) into a `DraftWriter`, which keeps the
text so far in Redis under the conversation's draft key (with a short TTL,
so a worker that dies leaves nothing behind for long) and rings the
conversation's own channel with `{"kind": "ai-draft"}`, throttled. The
browser (static/js/live-fleet.js, opened on the socket
`/ai/conversations/{id}/live/ws`) turns that into a re-fetch of
`GET /ai/conversations/{id}/draft`, which reads the key — only for the
conversation's owner. Like every other live update here, the push is a
doorbell and never carries the text itself.

Stop: `POST /ai/conversations/{id}/stop` sets the stop key; the worker
checks it while it waits for the provider and between tool rounds, cancels
the provider call (closing the HTTP stream) and keeps what was written so
far, marked as stopped.

Everything here is best-effort: a Redis hiccup costs the live preview or a
prompt stop, never the reply itself.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

import redis.asyncio as aioredis

from app.core.config import get_settings

logger = logging.getLogger(__name__)

KIND_DRAFT = "ai-draft"
KIND_DONE = "ai-done"

_CHANNEL_PREFIX = "debcontrol:live:ai:"
_DRAFT_PREFIX = "debcontrol:ai:draft:"
_STOP_PREFIX = "debcontrol:ai:stop:"
# A turn may take up to ~8 minutes (several provider calls in a row); the
# keys outlive it a little and then go away on their own.
KEY_TTL_SECONDS = 600
# The draft a page shows is capped: a runaway answer can't fill Redis.
MAX_DRAFT_CHARS = 64_000
# Ring the page at most this often while text streams in.
_PUBLISH_EVERY_SECONDS = 0.4
# And look for a Stop at most this often.
_STOP_CHECK_EVERY_SECONDS = 0.5


def channel_for(conversation_id: uuid.UUID | str) -> str:
    return f"{_CHANNEL_PREFIX}{conversation_id}"


def _draft_key(conversation_id: uuid.UUID | str) -> str:
    return f"{_DRAFT_PREFIX}{conversation_id}"


def _stop_key(conversation_id: uuid.UUID | str) -> str:
    return f"{_STOP_PREFIX}{conversation_id}"


async def request_stop(redis: Any, conversation_id: uuid.UUID) -> None:
    """Ask the worker writing this conversation's reply to stop."""
    try:
        await redis.set(_stop_key(conversation_id), "1", ex=KEY_TTL_SECONDS)
    except Exception:
        logger.warning("ai_live: could not ask %s to stop", conversation_id)


async def read_draft(redis: Any, conversation_id: uuid.UUID) -> str | None:
    """The reply written so far, or None (none streaming, or no Redis)."""
    try:
        value = await redis.get(_draft_key(conversation_id))
    except Exception:
        logger.warning("ai_live: could not read the draft of %s", conversation_id)
        return None
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value)


class DraftWriter:
    """One turn's live state on the worker side. Use as an async context
    manager; `finish()` runs on exit (draft removed, page rung once more)."""

    def __init__(self, conversation_id: uuid.UUID | str, client: Any | None = None) -> None:
        self._id = str(conversation_id)
        self._client = client
        self._owns_client = client is None
        self._text = ""
        self._last_publish = 0.0
        self._last_stop_check = 0.0
        self._stopped = False

    async def __aenter__(self) -> DraftWriter:
        if self._client is None:
            try:
                self._client = aioredis.from_url(get_settings().redis_url)
            except Exception:
                logger.warning("ai_live: no Redis for conversation %s", self._id)
        # Not the stop key: a Stop pressed while this turn still waited
        # for a worker counts. `finish()` clears both.
        await self._quietly("delete", _draft_key(self._id))
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.finish()

    @property
    def text(self) -> str:
        """Everything streamed in this turn so far."""
        return self._text

    async def reset(self) -> None:
        """A new provider round starts: the bubble shows only its text."""
        self._text = ""

    async def append(self, chunk: str) -> None:
        if not chunk:
            return
        self._text = (self._text + chunk)[:MAX_DRAFT_CHARS]
        now = time.monotonic()
        if now - self._last_publish < _PUBLISH_EVERY_SECONDS:
            return
        await self.flush()

    async def flush(self) -> None:
        self._last_publish = time.monotonic()
        await self._quietly("set", _draft_key(self._id), self._text, ex=KEY_TTL_SECONDS)
        await self._ring(KIND_DRAFT)

    async def stop_requested(self) -> bool:
        if self._stopped:
            return True
        now = time.monotonic()
        if now - self._last_stop_check < _STOP_CHECK_EVERY_SECONDS:
            return False
        self._last_stop_check = now
        value = await self._quietly("get", _stop_key(self._id))
        self._stopped = value is not None
        return self._stopped

    async def finish(self) -> None:
        await self._quietly("delete", _draft_key(self._id), _stop_key(self._id))
        await self._ring(KIND_DONE)
        if self._owns_client and self._client is not None:
            client, self._client = self._client, None
            try:
                await client.aclose()
            except Exception:
                logger.debug("ai_live: closing Redis failed", exc_info=True)

    async def _ring(self, kind: str) -> None:
        await self._quietly("publish", channel_for(self._id), json.dumps({"kind": kind}))

    async def _quietly(self, method: str, *args: Any, **kwargs: Any) -> Any:
        if self._client is None:
            return None
        try:
            return await getattr(self._client, method)(*args, **kwargs)
        except Exception:
            logger.warning("ai_live: Redis %s failed for conversation %s", method, self._id)
            return None


async def publish(conversation_id: uuid.UUID | str, kind: str) -> None:
    """Best-effort one-off ring of a conversation's channel."""
    try:
        client: aioredis.Redis = aioredis.from_url(get_settings().redis_url)
        try:
            await client.publish(channel_for(conversation_id), json.dumps({"kind": kind}))
        finally:
            await client.aclose()
    except Exception:
        logger.warning("ai_live: failed to publish %r for %s", kind, conversation_id)
