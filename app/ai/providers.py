"""Clients for the five supported AI providers.

**Every provider goes through an official Python SDK** rather than this
app hand-building requests against documented wire formats: `anthropic`
(Anthropic), `openai` (plain OpenAI, OpenRouter's OpenAI-compatible API,
and any self-hosted/proxied "OpenAI-compatible" endpoint — litellm, vLLM,
a corporate gateway — which speak the identical wire format), and
`google-genai` (Gemini). Each SDK's own request/response typing,
retry/backoff behavior and error types, instead of this app re-deriving
them from documentation. `OpenAICompatibleClient` wraps one `AsyncOpenAI`
instance for the OpenAI-shaped kinds (differing only in base URL and
whether a key is required); `OpenRouterClient` is a thin subclass of it.

All three SDKs build on `httpx2`, the same HTTP client the rest of this
app uses. `http_client=`/`httpx_async_client=` (whichever the given SDK
calls it) is how `tests/test_ai_providers.py` injects an
`httpx2.MockTransport` and reaches no real network, for every client here.

**The API key never leaves this module.** It arrives decrypted from
`app.core.security.decrypt_secret`, goes straight into the SDK client
constructor, and is never logged, never rendered, and never put into an
exception message — errors are built from the provider's own status code
and message only, via `_wrap_provider_error` (every client here funnels
through it).

Two explicit timeouts, not one blanket number: listing models is a quick
admin action on the Settings page (15s), while a chat turn can legitimately
involve a slow model producing a long answer (90s).

`provider_native` messages (what's stored in `AiMessage.provider_native`
and replayed verbatim into the next turn — see `app.ai.base`) stay plain
JSON-serializable dicts even where an SDK has its own typed model classes,
via `.model_dump(mode="json", exclude_none=True[, by_alias=True])` on
whatever the SDK handed back. This keeps old rows written before a given
SDK migration (still the hand-built wire-format shape) and new rows
written after it interchangeable — a conversation started before this
migration replays its history the same way a new one does, because both
are just the wire format's own JSON, never a Python SDK object.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

import httpx2

from app.ai.base import (
    AiProviderError,
    BaseAiClient,
    ChatTurnResult,
    ImageInput,
    ModelInfo,
    TextSink,
    ToolCall,
    ToolDefinition,
)
from app.core.lazy_import import lazy_import
from app.core.security import DecryptionError, decrypt_secret
from app.db.models.ai_provider import AiProviderConfig, AiProviderKind

# The three SDKs are imported on first use (see app.core.lazy_import): they
# cost about 110 MB per process, and every Celery worker child imports this
# module through app.tasks.jobs whether or not an AI provider is configured.
if TYPE_CHECKING:
    import anthropic
    import openai
    from google import genai
else:
    anthropic = lazy_import("anthropic")
    openai = lazy_import("openai")
    genai = lazy_import("google.genai")

logger = logging.getLogger(__name__)

# No `/v1` suffix, unlike the OpenAI-family base URLs below — the
# `anthropic` SDK's routes already include their own `/v1/...` prefix, so a
# base URL that also ends in `/v1` doubles it (`/v1/v1/messages`).
ANTHROPIC_API_BASE = "https://api.anthropic.com"
OPENAI_API_BASE = "https://api.openai.com/v1"
OPENROUTER_API_BASE = "https://openrouter.ai/api/v1"
# Gemini's default base URL is baked into `google-genai` itself (same
# `v1beta` host this used to hit by hand) — no constant needed here anymore.

# Plain floats (total-time budgets), not `httpx.Timeout`/`httpx2.Timeout`
# objects with separate connect/read phases — every SDK here accepts either,
# and a single number is enough: what actually matters is "give up after N
# seconds," not tuning the connect phase separately from the read phase.
MODELS_TIMEOUT_SECONDS = 15.0
CHAT_TIMEOUT_SECONDS = 90.0
# google-genai's `HttpOptions.timeout` wants milliseconds, not seconds.
_GEMINI_MODELS_TIMEOUT_MS = int(MODELS_TIMEOUT_SECONDS * 1000)
_GEMINI_CHAT_TIMEOUT_MS = int(CHAT_TIMEOUT_SECONDS * 1000)
_GEMINI_API_VERSION = "v1beta"

MAX_OUTPUT_TOKENS = 4096

# Anthropic's list-models endpoint pages at 20 by default; ask for the
# documented maximum so a real catalog fits in as few pages as possible —
# the SDK's own `AsyncPage` handles walking `has_more`/`last_id` beyond that.
_ANTHROPIC_PAGE_LIMIT = 1000

# Enough of a failing response body to diagnose the problem, not enough to
# dump a provider's entire error document into an audit-visible message.
_ERROR_BODY_CHARS = 400


def _wrap_provider_error(provider: str, exc: Exception) -> AiProviderError:
    """Every SDK-based client here funnels its exceptions through this one
    helper, so an operator sees a consistently-shaped message regardless of
    which client hit the problem. Every SDK's HTTP-level error class here
    carries a `.message`, and an HTTP status code under one of two
    attribute names depending on the SDK (`anthropic.AnthropicError`/
    `openai.OpenAIError` use
    `.status_code`; `google.genai.errors.APIError` uses `.code`) — both
    attributes are simply absent on a connection/timeout error, which is
    what the fallback branch is for."""
    status_code = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    message = str(getattr(exc, "message", None) or exc)[:_ERROR_BODY_CHARS].strip()
    if status_code is not None:
        return AiProviderError(f"{provider} returned HTTP {status_code}: {message}")
    return AiProviderError(f"{provider} request failed: {message}")


class AnthropicClient(BaseAiClient):
    """Anthropic's official SDK (`anthropic.AsyncAnthropic`) — the Messages
    API (`.messages.create`) and Models API (`.models.list`, which handles
    `has_more`/`last_id` pagination internally when iterated)."""

    kind_value = AiProviderKind.ANTHROPIC.value

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = ANTHROPIC_API_BASE,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        http_client = httpx2.AsyncClient(transport=transport) if transport is not None else None
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key, base_url=base_url, http_client=http_client
        )

    async def list_models(self) -> list[ModelInfo]:
        models: list[ModelInfo] = []
        try:
            page = await self._client.models.list(
                limit=_ANTHROPIC_PAGE_LIMIT, timeout=MODELS_TIMEOUT_SECONDS
            )
            models.extend(
                [
                    ModelInfo(id=entry.id, display_name=entry.display_name or None)
                    async for entry in page
                ]
            )
        except anthropic.AnthropicError as exc:
            raise _wrap_provider_error("Anthropic", exc) from exc
        return models

    async def send(
        self,
        messages: list[Any],
        tools: list[ToolDefinition],
        model: str,
        system_prompt: str,
        *,
        on_text: TextSink | None = None,
    ) -> ChatTurnResult:
        kwargs: dict[str, Any] = {}
        if tools:
            kwargs["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters,
                }
                for tool in tools
            ]
            kwargs["tool_choice"] = {"type": "auto"}

        params: dict[str, Any] = {
            "model": model,
            "max_tokens": MAX_OUTPUT_TOKENS,
            "system": system_prompt,
            "messages": messages,
            "timeout": CHAT_TIMEOUT_SECONDS,
            **kwargs,
        }
        try:
            if on_text is None:
                response = await self._client.messages.create(**params)
            else:
                # The same Messages call as a server-sent event stream; the
                # SDK assembles the final message exactly as `create` returns it.
                async with self._client.messages.stream(**params) as stream:
                    async for piece in stream.text_stream:
                        await on_text(piece)
                    response = await stream.get_final_message()
        except anthropic.AnthropicError as exc:
            raise _wrap_provider_error("Anthropic", exc) from exc

        # `exclude_none=True`: the SDK's typed blocks carry several
        # optional fields (e.g. `citations`, `toolset_name`) that are
        # `None` here and were never part of the raw wire format this app
        # used to build by hand — dropping them keeps `provider_native`
        # (replayed verbatim next turn) the same minimal shape as before.
        blocks = [
            block.model_dump(mode="json", exclude_none=True) for block in response.content
        ]
        texts = [str(b["text"]) for b in blocks if b.get("type") == "text" and b.get("text")]
        tool_calls = [
            ToolCall(
                id=str(b.get("id") or uuid.uuid4()),
                name=str(b.get("name") or ""),
                arguments=b["input"] if isinstance(b.get("input"), dict) else {},
            )
            for b in blocks
            if b.get("type") == "tool_use"
        ]

        return ChatTurnResult(
            text="\n\n".join(texts) if texts else None,
            tool_calls=tool_calls,
            input_tokens=response.usage.input_tokens if response.usage else 0,
            output_tokens=response.usage.output_tokens if response.usage else 0,
            # The exact content-block array, echoed back verbatim next turn.
            raw_assistant_message={"role": "assistant", "content": blocks},
        )

    def build_user_message(self, text: str, images: Sequence[ImageInput] = ()) -> Any:
        if not images:
            return {"role": "user", "content": text}
        blocks: list[dict[str, Any]] = [
            {
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": image.media_type,
                    "data": image.base64(),
                },
            }
            for image in images
        ]
        if text:
            blocks.append({"type": "text", "text": text})
        return {"role": "user", "content": blocks}

    def build_tool_result_messages(
        self, result: ChatTurnResult, outputs: list[tuple[ToolCall, str]]
    ) -> list[Any]:
        return [
            result.raw_assistant_message,
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": call.id, "content": output}
                    for call, output in outputs
                ],
            },
        ]


class OpenAICompatibleClient(BaseAiClient):
    """The OpenAI official SDK (`openai.AsyncOpenAI`) — `.chat.completions`
    + `.models.list`.

    Used for two provider kinds — plain OpenAI, and any self-hosted/proxied
    OpenAI-compatible endpoint (litellm, vLLM, a corporate gateway) — which
    differ only in base URL and whether a key is required; `OpenRouterClient`
    is a thin subclass for OpenRouter's OpenAI-compatible API. `AsyncOpenAI` itself requires
    *some* string for `api_key` (raises at construction otherwise, unlike
    the raw-httpx version of this client, which could just omit the
    header) — a self-hosted endpoint's model listing may need no real key
    at all, so a harmless placeholder stands in for one when none is
    configured. A chat turn against a provider that actually needs a real
    key still fails normally, with that provider's own 401.
    """

    _NO_KEY_PLACEHOLDER = "unset"

    def __init__(
        self,
        api_key: str | None,
        base_url: str,
        kind: AiProviderKind,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self.kind_value = kind.value
        self._label = {
            AiProviderKind.OPENAI: "OpenAI",
            AiProviderKind.OPENAI_COMPATIBLE: "The OpenAI-compatible endpoint",
            AiProviderKind.OPENROUTER: "OpenRouter",
        }.get(kind, kind.value)
        http_client = httpx2.AsyncClient(transport=transport) if transport is not None else None
        self._client = openai.AsyncOpenAI(
            api_key=api_key or self._NO_KEY_PLACEHOLDER,
            base_url=base_url,
            http_client=http_client,
        )

    async def list_models(self) -> list[ModelInfo]:
        try:
            page = await self._client.models.list(timeout=MODELS_TIMEOUT_SECONDS)
            return [ModelInfo(id=entry.id) async for entry in page]
        except openai.OpenAIError as exc:
            raise _wrap_provider_error(self._label, exc) from exc

    async def send(
        self,
        messages: list[Any],
        tools: list[ToolDefinition],
        model: str,
        system_prompt: str,
        *,
        on_text: TextSink | None = None,
    ) -> ChatTurnResult:
        kwargs: dict[str, Any] = {}
        if tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters,
                    },
                }
                for tool in tools
            ]
            kwargs["tool_choice"] = "auto"

        params: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
            "timeout": CHAT_TIMEOUT_SECONDS,
            **kwargs,
        }
        delivered = False

        async def relay(piece: str) -> None:
            nonlocal delivered
            delivered = True
            if on_text is not None:
                await on_text(piece)

        try:
            if on_text is None:
                response = await self._client.chat.completions.create(**params)
            else:
                try:
                    response = await self._stream_completion(params, relay)
                except openai.OpenAIError:
                    # An OpenAI-compatible server that can't stream (or
                    # rejects `stream_options`): the same call, whole.
                    if delivered:
                        raise
                    response = await self._client.chat.completions.create(**params)
        except openai.OpenAIError as exc:
            raise _wrap_provider_error(self._label, exc) from exc

        choice = response.choices[0] if response.choices else None
        # `exclude_none=True`: drops fields like `refusal`/`audio` that are
        # `None` here and weren't part of the raw wire format this client
        # used to build by hand — keeps `provider_native` (replayed verbatim
        # next turn) the same minimal shape as before.
        message: dict[str, Any] = (
            choice.message.model_dump(mode="json", exclude_none=True) if choice else {}
        )
        for entry in message.get("tool_calls") or []:
            # A streamed answer's tool calls still carry the chunk position
            # they were assembled from; it isn't part of a request message.
            entry.pop("index", None)

        tool_calls: list[ToolCall] = []
        for entry in message.get("tool_calls") or []:
            function = entry.get("function") or {}
            raw_arguments = function.get("arguments")
            try:
                arguments = json.loads(raw_arguments) if raw_arguments else {}
            except ValueError:
                # A model can emit malformed JSON here. Treat it as an empty
                # argument set rather than failing the whole turn — the tool
                # layer validates its own arguments anyway, and will report a
                # useful "missing target" back to the model.
                logger.warning("Discarding unparseable tool-call arguments from %s", self._label)
                arguments = {}
            tool_calls.append(
                ToolCall(
                    id=str(entry.get("id") or uuid.uuid4()),
                    name=str(function.get("name") or ""),
                    arguments=arguments if isinstance(arguments, dict) else {},
                )
            )

        usage = response.usage
        content = message.get("content")
        return ChatTurnResult(
            text=str(content) if content else None,
            tool_calls=tool_calls,
            input_tokens=usage.prompt_tokens if usage else 0,
            output_tokens=usage.completion_tokens if usage else 0,
            raw_assistant_message=message,
        )

    async def _stream_completion(self, params: dict[str, Any], relay: TextSink) -> Any:
        """`chat.completions.create(stream=True)`, assembled by the SDK's
        own stream state into the `ChatCompletion` a plain call returns
        (the `.stream()` helper itself only accepts `strict` tools)."""
        from openai.lib.streaming.chat import ChatCompletionStreamState

        state: ChatCompletionStreamState[Any] = ChatCompletionStreamState()
        stream = await self._client.chat.completions.create(
            **params, stream=True, stream_options={"include_usage": True}
        )
        async with stream:
            async for chunk in stream:
                state.handle_chunk(chunk)
                for choice in chunk.choices:
                    if choice.delta and choice.delta.content:
                        await relay(choice.delta.content)
        return state.current_completion_snapshot

    def build_user_message(self, text: str, images: Sequence[ImageInput] = ()) -> Any:
        return _openai_user_message(text, images)

    def build_tool_result_messages(
        self, result: ChatTurnResult, outputs: list[tuple[ToolCall, str]]
    ) -> list[Any]:
        return [
            result.raw_assistant_message,
            *(
                {"role": "tool", "tool_call_id": call.id, "content": output}
                for call, output in outputs
            ),
        ]


class OpenRouterClient(OpenAICompatibleClient):
    """OpenRouter through the `openai` SDK, pointed at OpenRouter's
    OpenAI-compatible API (`OPENROUTER_API_BASE`), on `httpx2` like every
    other client here.

    OpenRouter's wire format is OpenAI's (chat completions, tool calls,
    usage, `/models`), so everything but the base URL, the label and two
    details is `OpenAICompatibleClient`'s own code:

    - listing models needs no key: without one, that request leaves the
      `Authorization` header out entirely (`openai.Omit`) instead of
      sending the placeholder (a chat turn without a key still gets
      OpenRouter's own 401, as before);
    - OpenRouter's `/models` entries carry a human-readable `name`, kept as
      the model's display name (the SDK keeps unknown fields as extras).

    OpenRouter's own SDK (`openrouter`) was used here before 0.153.2; it
    builds on plain `httpx`, the only reason that package was a dependency.
    """

    def __init__(
        self, api_key: str | None, *, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        super().__init__(
            api_key, OPENROUTER_API_BASE, AiProviderKind.OPENROUTER, transport=transport
        )
        self._has_key = bool(api_key)

    async def list_models(self) -> list[ModelInfo]:
        extra_headers = None if self._has_key else {"Authorization": openai.Omit()}
        try:
            page = await self._client.models.list(
                timeout=MODELS_TIMEOUT_SECONDS, extra_headers=extra_headers
            )
            models: list[ModelInfo] = []
            async for entry in page:
                name = (entry.model_extra or {}).get("name")
                models.append(
                    ModelInfo(id=entry.id, display_name=name if isinstance(name, str) else None)
                )
            return models
        except openai.OpenAIError as exc:
            raise _wrap_provider_error(self._label, exc) from exc


class GeminiClient(BaseAiClient):
    """Google's official SDK (`google-genai`, `google.genai.Client`) —
    `.aio.models.generate_content` + `.aio.models.list`.

    `contents`/`tools` are still built as the same plain camelCase-or-not
    dicts this client always sent (`{"role": ..., "parts": [...]}`,
    `functionCall`/`functionResponse` parts) — `google-genai`'s pydantic
    models accept either the wire format's camelCase or their own
    snake_case field names on the way in (`populate_by_name`), so nothing
    about the message-building/tool-result logic below needed to change,
    only the transport calling it. `automatic_function_calling` is
    explicitly disabled: this app's own agentic loop (`app.ai.tools`)
    decides when a tool actually runs — including a human confirmation step
    for anything sensitive — and the SDK executing a declared function on
    its own would bypass that entirely. In practice it likely never would
    have (auto-calling only triggers for tools declared as native Python
    callables, not the plain dict declarations built here), but there is no
    reason to rely on that.
    """

    kind_value = AiProviderKind.GEMINI.value

    def __init__(
        self, api_key: str, *, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        http_options = genai.types.HttpOptions(
            # google-genai 3 moved its default to `v1`, which lacks the
            # `*-latest` model aliases an existing install may have picked;
            # `v1beta` is the API this client was written and tested against.
            api_version=_GEMINI_API_VERSION,
            httpx_async_client=httpx2.AsyncClient(transport=transport)
            if transport is not None
            else None,
        )
        self._client = genai.Client(api_key=api_key, http_options=http_options)

    async def list_models(self) -> list[ModelInfo]:
        models: list[ModelInfo] = []
        try:
            pager = await self._client.aio.models.list(
                config=genai.types.ListModelsConfig(
                    http_options=genai.types.HttpOptions(timeout=_GEMINI_MODELS_TIMEOUT_MS)
                )
            )
            async for entry in pager:
                # Only models that can actually answer a chat turn — the
                # catalog also lists embedding-only and other
                # non-generative models.
                if "generateContent" not in (entry.supported_actions or []):
                    continue
                if not entry.name:
                    continue
                models.append(
                    ModelInfo(
                        id=entry.name.removeprefix("models/"),
                        display_name=entry.display_name,
                    )
                )
        except genai.errors.APIError as exc:
            raise _wrap_provider_error("Gemini", exc) from exc
        return models

    async def send(
        self,
        messages: list[Any],
        tools: list[ToolDefinition],
        model: str,
        system_prompt: str,
        *,
        on_text: TextSink | None = None,
    ) -> ChatTurnResult:
        config = genai.types.GenerateContentConfig(
            system_instruction=system_prompt,
            automatic_function_calling=genai.types.AutomaticFunctionCallingConfig(disable=True),
            http_options=genai.types.HttpOptions(timeout=_GEMINI_CHAT_TIMEOUT_MS),
            tools=(
                [{"function_declarations": [_gemini_declaration(t) for t in tools]}]
                if tools
                else None
            ),
        )

        try:
            if on_text is None:
                response = await self._client.aio.models.generate_content(
                    model=model, contents=messages, config=config
                )
                candidates = response.candidates or []
                content = candidates[0].content if candidates and candidates[0].content else None
                parts = content.parts or [] if content else []
                usage = response.usage_metadata
            else:
                parts, usage = await self._stream_parts(model, messages, config, on_text)
        except genai.errors.APIError as exc:
            raise _wrap_provider_error("Gemini", exc) from exc

        # `by_alias=True`: keeps the camelCase (`functionCall`, ...) shape
        # this client has always stored in `provider_native`, so an older
        # conversation's history (written before this SDK migration) and a
        # new one are byte-for-byte the same shape on replay.
        part_dicts = _merge_text_parts(
            [p.model_dump(mode="json", exclude_none=True, by_alias=True) for p in parts]
        )

        texts: list[str] = []
        tool_calls: list[ToolCall] = []
        for part in parts:
            if part.text and not part.thought:
                texts.append(part.text)
            if part.function_call is not None:
                tool_calls.append(
                    ToolCall(
                        id=str(part.function_call.id or uuid.uuid4()),
                        name=part.function_call.name or "",
                        arguments=part.function_call.args or {},
                    )
                )

        return ChatTurnResult(
            # Streamed text arrives in pieces of one answer: no separator.
            text=("" if on_text is not None else "\n\n").join(texts) if texts else None,
            tool_calls=tool_calls,
            input_tokens=(usage.prompt_token_count or 0) if usage else 0,
            output_tokens=(usage.candidates_token_count or 0) if usage else 0,
            raw_assistant_message={"role": "model", "parts": part_dicts},
        )

    async def _stream_parts(
        self, model: str, messages: list[Any], config: Any, on_text: TextSink
    ) -> tuple[list[Any], Any]:
        """`generate_content_stream`: every part of every chunk, in order
        (a function call's `thoughtSignature` must be echoed back as it
        came), and the usage from the last chunk that has it."""
        parts: list[Any] = []
        usage = None
        stream = await self._client.aio.models.generate_content_stream(
            model=model, contents=messages, config=config
        )
        async for chunk in stream:
            if chunk.usage_metadata is not None:
                usage = chunk.usage_metadata
            candidates = chunk.candidates or []
            content = candidates[0].content if candidates and candidates[0].content else None
            for part in (content.parts or []) if content else []:
                # Thought summaries (only with `include_thoughts`, never
                # asked for here) are not the answer.
                if part.text and not part.function_call and not part.thought:
                    await on_text(part.text)
                parts.append(part)
        return parts, usage

    def build_user_message(self, text: str, images: Sequence[ImageInput] = ()) -> Any:
        parts: list[dict[str, Any]] = [
            {"inlineData": {"mimeType": image.media_type, "data": image.base64()}}
            for image in images
        ]
        if text or not parts:
            parts.append({"text": text})
        return {"role": "user", "parts": parts}

    def build_tool_result_messages(
        self, result: ChatTurnResult, outputs: list[tuple[ToolCall, str]]
    ) -> list[Any]:
        responses: list[dict[str, Any]] = []
        for call, output in outputs:
            function_response: dict[str, Any] = {
                "name": call.name,
                "response": {"result": output},
            }
            # Only echo an id the provider actually gave us — a synthesized
            # UUID would be a value Gemini never issued.
            if _looks_like_provider_id(call.id):
                function_response["id"] = call.id
            responses.append({"functionResponse": function_response})
        return [
            result.raw_assistant_message,
            {"role": "user", "parts": responses},
        ]


def _openai_user_message(text: str, images: Sequence[ImageInput]) -> dict[str, Any]:
    """The OpenAI chat-completions user turn — also OpenRouter's: plain text,
    or content parts with each picture as a `data:` URL."""
    if not images:
        return {"role": "user", "content": text}
    parts: list[dict[str, Any]] = [
        {
            "type": "image_url",
            "image_url": {"url": f"data:{image.media_type};base64,{image.base64()}"},
        }
        for image in images
    ]
    if text:
        parts.insert(0, {"type": "text", "text": text})
    return {"role": "user", "content": parts}


def _merge_text_parts(parts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A streamed Gemini answer arrives as many small text parts; adjacent
    plain ones (nothing but `text`) become one, the shape a whole answer
    has. A part with anything else (a call, a thought signature) is kept
    as it came."""
    merged: list[dict[str, Any]] = []
    for part in parts:
        if set(part) == {"text"} and merged and set(merged[-1]) == {"text"}:
            merged[-1] = {"text": merged[-1]["text"] + part["text"]}
        else:
            merged.append(dict(part))
    return merged


def _gemini_declaration(tool: ToolDefinition) -> dict[str, Any]:
    """One `functionDeclaration`. `parameters` is omitted entirely for a
    tool that takes none — Gemini's schema dialect is a subset of JSON
    Schema, and a declaration with an empty `properties` object is not the
    documented way to say "no arguments"; leaving the key out is."""
    declaration: dict[str, Any] = {"name": tool.name, "description": tool.description}
    if tool.parameters.get("properties"):
        declaration["parameters"] = tool.parameters
    return declaration


def _looks_like_provider_id(value: str) -> bool:
    """True unless the id is one this app synthesized locally (a UUID4)."""
    try:
        uuid.UUID(value)
    except ValueError:
        return True
    return False


def decrypted_api_key(config: AiProviderConfig) -> str | None:
    """The provider's API key in plaintext, or None if none is stored.

    The only place this value is produced. Callers hand it straight to a
    client constructor; it must never be returned to a template, a response
    body, or a log line.
    """
    if config.api_key_encrypted is None:
        return None
    try:
        return decrypt_secret(config.api_key_encrypted)
    except DecryptionError as exc:
        raise AiProviderError(
            "The stored API key for this provider could not be decrypted — "
            "re-enter it on the Settings page."
        ) from exc


def build_client(config: AiProviderConfig) -> BaseAiClient:
    """Construct the right client for a provider row. Raises
    `AiProviderError` if the row isn't usable (missing key or base URL).

    No `transport=` passthrough here (an earlier version had one, never
    actually used by any caller) — tests construct the client class they
    need directly instead of going through this factory.
    """
    api_key = decrypted_api_key(config)

    if config.kind == AiProviderKind.ANTHROPIC:
        if not api_key:
            raise AiProviderError("No Anthropic API key is configured.")
        return AnthropicClient(api_key)

    if config.kind == AiProviderKind.GEMINI:
        if not api_key:
            raise AiProviderError("No Gemini API key is configured.")
        return GeminiClient(api_key)

    if config.kind == AiProviderKind.OPENAI:
        if not api_key:
            raise AiProviderError("No OpenAI API key is configured.")
        return OpenAICompatibleClient(api_key, OPENAI_API_BASE, AiProviderKind.OPENAI)

    if config.kind == AiProviderKind.OPENROUTER:
        # Listing models needs no key; a chat turn does. Not enforced here,
        # so an admin can still fetch the catalog before pasting a key —
        # `OpenRouterClient` then sends no `Authorization` header at all.
        return OpenRouterClient(api_key)

    if not config.base_url:
        raise AiProviderError("This OpenAI-compatible provider has no base URL configured.")
    return OpenAICompatibleClient(api_key, config.base_url, AiProviderKind.OPENAI_COMPATIBLE)
