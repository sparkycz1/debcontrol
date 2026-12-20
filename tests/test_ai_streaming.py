"""Streamed AI replies: each provider client's `send(on_text=...)` against
a recorded server-sent event stream (`httpx2.MockTransport`, no network),
returning the same `ChatTurnResult` a whole answer gives — plus the draft
and Stop plumbing in `app.services.ai_live`."""

from __future__ import annotations

import json
from typing import Any

import httpx2

from app.ai.base import ToolDefinition
from app.ai.providers import AnthropicClient, GeminiClient, OpenAICompatibleClient
from app.db.models.ai_provider import AiProviderKind
from app.services import ai_live

TOOLS = [
    ToolDefinition(
        name="list_machines",
        description="List machines.",
        parameters={"type": "object", "properties": {}, "required": []},
    )
]


def _sse(events: list[tuple[str | None, dict[str, Any] | str]]) -> bytes:
    lines: list[str] = []
    for name, data in events:
        if name:
            lines.append(f"event: {name}")
        lines.append("data: " + (data if isinstance(data, str) else json.dumps(data)))
        lines.append("")
    return ("\n".join(lines) + "\n").encode()


def _stream_response(body: bytes) -> httpx2.Response:
    return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=body)


class _Pieces:
    def __init__(self) -> None:
        self.pieces: list[str] = []

    async def __call__(self, piece: str) -> None:
        self.pieces.append(piece)


async def test_anthropic_streams_text_and_returns_the_whole_turn() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured["body"] = json.loads(request.content)
        return _stream_response(
            _sse(
                [
                    ("message_start", {"type": "message_start", "message": {
                        "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                        "content": [], "stop_reason": None, "stop_sequence": None,
                        "usage": {"input_tokens": 9, "output_tokens": 1}}}),
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "Hello "}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "there"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("content_block_start", {"type": "content_block_start", "index": 1,
                        "content_block": {"type": "tool_use", "id": "tu_1",
                                          "name": "list_machines", "input": {}}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 1}),
                    ("message_delta", {"type": "message_delta",
                        "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                        "usage": {"output_tokens": 7}}),
                    ("message_stop", {"type": "message_stop"}),
                ]
            )
        )

    sink = _Pieces()
    client = AnthropicClient("k", transport=httpx2.MockTransport(handler))
    result = await client.send([{"role": "user", "content": "hi"}], TOOLS, "m", "S", on_text=sink)

    assert captured["body"]["stream"] is True
    assert sink.pieces == ["Hello ", "there"]
    assert result.text == "Hello there"
    assert [(c.id, c.name) for c in result.tool_calls] == [("tu_1", "list_machines")]
    assert (result.input_tokens, result.output_tokens) == (9, 7)
    assert result.raw_assistant_message["content"][0] == {"type": "text", "text": "Hello there"}


def _openai_chunk(delta: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m",
        "choices": [{"index": 0, "delta": delta, "finish_reason": extra.pop("finish", None)}],
        **extra,
    }


async def test_openai_streams_text_and_tool_calls_without_the_chunk_index() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured["body"] = json.loads(request.content)
        return _stream_response(
            _sse(
                [
                    (None, _openai_chunk({"role": "assistant", "content": "Hel"})),
                    (None, _openai_chunk({"content": "lo"})),
                    (None, _openai_chunk({"tool_calls": [{"index": 0, "id": "call_1",
                        "type": "function", "function": {"name": "list_machines",
                                                         "arguments": '{"group'}}]})),
                    (None, _openai_chunk({"tool_calls": [{"index": 0,
                        "function": {"arguments": '_name": "web"}'}}]}, finish="tool_calls")),
                    (None, {"id": "c1", "object": "chat.completion.chunk", "created": 1,
                            "model": "m", "choices": [],
                            "usage": {"prompt_tokens": 5, "completion_tokens": 4,
                                      "total_tokens": 9}}),
                    (None, "[DONE]"),
                ]
            )
        )

    sink = _Pieces()
    client = OpenAICompatibleClient(
        None, "https://llm.internal/v1", AiProviderKind.OPENAI_COMPATIBLE,
        transport=httpx2.MockTransport(handler),
    )
    result = await client.send([], TOOLS, "m", "S", on_text=sink)

    assert captured["body"]["stream"] is True
    assert captured["body"]["stream_options"] == {"include_usage": True}
    assert sink.pieces == ["Hel", "lo"]
    assert result.text == "Hello"
    assert result.tool_calls[0].arguments == {"group_name": "web"}
    assert (result.input_tokens, result.output_tokens) == (5, 4)
    replay = result.raw_assistant_message
    assert replay["tool_calls"] == [
        {"id": "call_1", "type": "function",
         "function": {"name": "list_machines", "arguments": '{"group_name": "web"}'}}
    ]


async def test_openai_falls_back_to_a_whole_answer_when_streaming_is_refused() -> None:
    calls: list[bool] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        streaming = bool(json.loads(request.content).get("stream"))
        calls.append(streaming)
        if streaming:
            return httpx2.Response(400, json={"error": {"message": "stream_options unsupported"}})
        return httpx2.Response(
            200, json={"choices": [{"message": {"role": "assistant", "content": "Hi"}}],
                       "usage": {}}
        )

    client = OpenAICompatibleClient(
        None, "https://llm.internal/v1", AiProviderKind.OPENAI_COMPATIBLE,
        transport=httpx2.MockTransport(handler),
    )
    result = await client.send([], [], "m", "S", on_text=_Pieces())

    assert calls == [True, False]
    assert result.text == "Hi"


async def test_gemini_streams_text_and_keeps_call_parts_as_they_came() -> None:
    def chunk(parts: list[dict[str, Any]], usage: dict[str, int] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"candidates": [{"content": {"role": "model", "parts": parts}}]}
        if usage:
            body["usageMetadata"] = usage
        return body

    call_part = {"functionCall": {"name": "list_machines", "id": "fc_1", "args": {}},
                 "thoughtSignature": "c2ln"}

    def handler(request: httpx2.Request) -> httpx2.Response:
        assert "streamGenerateContent" in str(request.url)
        return _stream_response(
            _sse(
                [
                    (None, chunk([{"text": "Hel"}])),
                    (None, chunk([{"text": "lo"}])),
                    (None, chunk([call_part],
                                 {"promptTokenCount": 3, "candidatesTokenCount": 2})),
                ]
            )
        )

    sink = _Pieces()
    client = GeminiClient("g", transport=httpx2.MockTransport(handler))
    result = await client.send(
        [{"role": "user", "parts": [{"text": "hi"}]}], TOOLS, "gemini-x", "S", on_text=sink
    )

    assert sink.pieces == ["Hel", "lo"]
    assert result.text == "Hello"
    assert result.tool_calls[0].name == "list_machines"
    assert (result.input_tokens, result.output_tokens) == (3, 2)
    assert result.raw_assistant_message == {
        "role": "model",
        "parts": [{"text": "Hello"}, call_part],
    }


# --- app.services.ai_live ------------------------------------------------------


class FakeLiveRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.published: list[tuple[str, str]] = []

    async def set(self, key: str, value: str, ex: int | None = None) -> bool:
        self.values[key] = value
        return True

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def delete(self, *keys: str) -> int:
        return sum(1 for key in keys if self.values.pop(key, None) is not None)

    async def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, json.loads(message)["kind"]))
        return 1

    async def aclose(self) -> None:
        return None


async def test_draft_writer_keeps_the_text_and_rings_the_page() -> None:
    redis = FakeLiveRedis()
    async with ai_live.DraftWriter("c1", redis) as live:
        await live.append("Hello")
        assert await ai_live.read_draft(redis, "c1") == "Hello"  # type: ignore[arg-type]
        await live.append(" there")  # within the throttle: kept, not yet written
        assert live.text == "Hello there"
        await live.flush()
        assert await ai_live.read_draft(redis, "c1") == "Hello there"  # type: ignore[arg-type]
        assert not await live.stop_requested()

    # Done: the draft is gone and the page was told.
    assert redis.values == {}
    channel = ai_live.channel_for("c1")
    assert redis.published == [(channel, "ai-draft"), (channel, "ai-draft"), (channel, "ai-done")]


async def test_a_stop_pressed_before_the_worker_started_still_counts() -> None:
    redis = FakeLiveRedis()
    await ai_live.request_stop(redis, "c1")  # type: ignore[arg-type]
    async with ai_live.DraftWriter("c1", redis) as live:
        assert await live.stop_requested()
    assert redis.values == {}
