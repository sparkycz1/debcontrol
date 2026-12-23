"""`POST /api/mcp`, the read-only door for external AI clients
(`app.web.routes.mcp`)."""

from __future__ import annotations

import base64
from typing import Any

import pytest
from sqlalchemy import select

from app.ai.tools import TOOL_SPECS
from app.db import session as db_session
from app.db.models.api_token import ApiToken
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry
from app.db.models.machine import AuthMethod, Machine
from app.db.models.role import Permission
from app.tasks import log_search as log_search_tasks
from app.web.routes import mcp
from tests.test_api_v1_extended import _api_token

URL = "/api/mcp"
META = {
    "io.modelcontextprotocol/protocolVersion": mcp.MODERN_VERSION,
    "io.modelcontextprotocol/clientCapabilities": {},
}
READ_ONLY = {name for name, spec in TOOL_SPECS.items() if not spec.mutating}


@pytest.fixture
async def door(client, db_session_factory):
    """Turned on; the headers of a token that may only read."""
    async with db_session_factory() as db:
        db.add(Machine(name="web1", ip_address="10.0.0.5", username="root",
                       auth_method=AuthMethod.PASSWORD, host_key_fingerprint="SHA256:x"))
        await db.commit()
    await client.get("/settings?tab=ai")
    csrf = client.cookies.get("csrftoken")
    form = {"csrf_token": csrf, "mcp_enabled": "1"}
    saved = await client.post("/settings/external-ai", data=form)
    assert saved.status_code == 303
    headers = await _api_token(client)
    async with db_session_factory() as db:
        for token in (await db.scalars(select(ApiToken))).all():
            token.read_only = True
        await db.commit()
    return headers


def _legacy(
    method: str, params: dict[str, Any] | None = None, id: object = 1
) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}}


async def _modern(
    client: Any, headers: dict[str, str], method: str,
    params: dict[str, Any] | None = None, **changed: str,
) -> Any:
    params = {**(params or {}), "_meta": META}
    sent = {**headers, "MCP-Protocol-Version": mcp.MODERN_VERSION, "Mcp-Method": method}
    if "name" in params:
        sent["Mcp-Name"] = params["name"]
    sent |= changed
    return await client.post(URL, json=_legacy(method, params), headers=sent)


async def test_closed_until_it_is_turned_on(client, db_session_factory):
    headers = await _api_token(client)
    assert (await client.post(URL, json=_legacy("ping"), headers=headers)).status_code == 404
    on = await client.patch("/api/v1/settings", json={"mcp_enabled": True}, headers=headers)
    assert on.json()["changed"] == ["mcp_enabled"]
    assert (await client.post(URL, json=_legacy("ping"), headers=headers)).json()["result"] == {}
    async with db_session_factory() as db:
        assert (await db.scalars(select(AppSettings))).one().mcp_enabled is True
        actions = (await db.scalars(select(AuditLogEntry.action))).all()
    assert "settings.mcp.update" in actions


async def test_who_may_ask(client, door):
    ping = _legacy("ping")
    assert (await client.post(URL, json=ping)).status_code == 401
    wrong = {"Authorization": "Bearer nonsense"}
    assert (await client.post(URL, json=ping, headers=wrong)).status_code == 401
    foreign = {**door, "Origin": "https://evil.example"}
    assert (await client.post(URL, json=ping, headers=foreign)).status_code == 403
    own = {**door, "Origin": "http://testserver"}
    assert (await client.post(URL, json=ping, headers=own)).status_code == 200
    assert (await client.get(URL, headers=door)).status_code == 405
    # The same token still can't change anything anywhere else.
    refused = await client.patch("/api/v1/settings", json={"mcp_enabled": False}, headers=door)
    assert refused.status_code == 403


async def test_the_older_handshake(client, door):
    hello = await client.post(
        URL, json=_legacy("initialize", {"protocolVersion": "2025-06-18"}), headers=door
    )
    assert hello.json()["result"]["protocolVersion"] == "2025-06-18"
    unknown = await client.post(
        URL, json=_legacy("initialize", {"protocolVersion": "1999-01-01"}), headers=door
    )
    assert unknown.json()["result"]["protocolVersion"] == mcp.LEGACY_VERSIONS[0]
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    accepted = await client.post(URL, json=note, headers=door)
    assert (accepted.status_code, accepted.content) == (202, b"")
    listed = await client.post(
        URL, json=_legacy("tools/list"), headers={**door, "MCP-Protocol-Version": "2025-06-18"}
    )
    tools = listed.json()["result"]["tools"]
    assert {tool["name"] for tool in tools} == READ_ONLY
    assert all(tool["annotations"]["readOnlyHint"] for tool in tools)
    nope = await client.post(URL, json=_legacy("resources/list"), headers=door)
    assert (nope.status_code, nope.json()["error"]["code"]) == (200, mcp.METHOD_NOT_FOUND)


async def test_the_stateless_protocol(client, door):
    found = (await _modern(client, door, "server/discover")).json()["result"]
    assert mcp.MODERN_VERSION in found["supportedVersions"]
    assert found["resultType"] == "complete" and found["cacheScope"] == "private"
    called = await _modern(client, door, "tools/call", {"name": "list_machines", "arguments": {}})
    result = called.json()["result"]
    assert "web1" in result["content"][0]["text"] and result["isError"] is False
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "debcontrol"
    encoded = "=?base64?" + base64.b64encode(b"list_machines").decode() + "?="
    again = await _modern(
        client, door, "tools/call", {"name": "list_machines"}, **{"Mcp-Name": encoded}
    )
    assert again.status_code == 200
    unknown = await _modern(client, door, "prompts/list")
    assert (unknown.status_code, unknown.json()["error"]["code"]) == (404, mcp.METHOD_NOT_FOUND)


@pytest.mark.parametrize(
    "changed",
    [{"MCP-Protocol-Version": "2025-06-18"}, {"Mcp-Method": "tools/list"},
     {"Mcp-Name": "reboot"}, {"Mcp-Name": "=?base64?%%%?="}],
)
async def test_headers_must_agree_with_the_body(client, door, changed):
    refused = await _modern(client, door, "tools/call", {"name": "list_machines"}, **changed)
    assert (refused.status_code, refused.json()["error"]["code"]) == (400, mcp.HEADER_MISMATCH)


async def test_an_unknown_version(client, door):
    body = _legacy("tools/list", {"_meta": {
        **META, "io.modelcontextprotocol/protocolVersion": "2030-01-01"
    }})
    headers = {**door, "MCP-Protocol-Version": "2030-01-01", "Mcp-Method": "tools/list"}
    refused = await client.post(URL, json=body, headers=headers)
    assert refused.status_code == 400
    error = refused.json()["error"]
    assert error["code"] == mcp.UNSUPPORTED_VERSION and error["data"]["requested"] == "2030-01-01"
    bare = await client.post(URL, json=_legacy("server/discover"), headers=door)
    assert (bare.status_code, bare.json()["error"]["code"]) == (400, mcp.INVALID_PARAMS)


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [(b"{", 400, mcp.PARSE_ERROR), (b"[]", 400, mcp.INVALID_REQUEST),
     (b"[" * 100_000, 400, mcp.PARSE_ERROR),
     (b'{"jsonrpc":"2.0","id":{},"method":"ping"}', 400, mcp.INVALID_REQUEST),
     (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}', 400, mcp.INVALID_REQUEST),
     (b" " * 300_000, 413, mcp.INVALID_REQUEST)],
)
async def test_what_is_not_a_message(client, door, body, status, code):
    refused = await client.post(URL, content=body, headers=door)
    assert (refused.status_code, refused.json()["error"]["code"]) == (status, code)


@pytest.mark.parametrize("name", sorted(set(TOOL_SPECS) - READ_ONLY))
async def test_nothing_that_changes_a_machine(client, door, name, celery_calls):
    arguments = {"target_type": "machine", "target_name": "web1", "command": "id"}
    refused = await client.post(
        URL, json=_legacy("tools/call", {"name": name, "arguments": arguments}), headers=door
    )
    assert refused.json()["error"]["code"] == mcp.INVALID_PARAMS
    assert celery_calls.names == []


async def test_only_what_the_account_may(client, door, login_as):
    await login_as(client, permissions={Permission.MACHINE_VIEW}, api_access_enabled=True)
    headers = await _api_token(client)
    tools = (await client.post(URL, json=_legacy("tools/list"), headers=headers)).json()
    names = {tool["name"] for tool in tools["result"]["tools"]}
    assert "get_problems" in names and not names & {"search_logs", "get_service_logs"}
    refused = await client.post(
        URL, json=_legacy("tools/call", {"name": "search_logs", "arguments": {"text": "a"}}),
        headers=headers,
    )
    assert "Unknown tool" in refused.json()["error"]["message"]


async def test_reading_logs_is_audited(
    client, door, db_session_factory, monkeypatch
):
    monkeypatch.setattr(db_session, "AsyncSessionLocal", db_session_factory)

    async def search(machine_ids: list[str], **_: Any) -> dict[str, Any]:
        return {"lines": [{"machine_id": machine_ids[0], "at_us": 1_000_000, "source": "sshd",
                           "message": "secret line", "priority": 6}],
                "problems": {}, "cut": [], "more": False}

    monkeypatch.setattr(log_search_tasks, "_search_logs", search)

    async def ask(arguments: dict[str, Any]) -> str:
        answer = await client.post(
            URL, json=_legacy("tools/call", {"name": "search_logs", "arguments": arguments}),
            headers=door,
        )
        return str(answer.json()["result"]["content"][0]["text"])

    assert "web1 sshd: secret line" in await ask({"text": "secret", "range": "24h"})
    assert "at least one" in await ask({})
    assert "not a valid" in await ask({"unit": "a;b"})
    assert "No machines" in await ask({"text": "a", "machine_names": "nothing"})
    async with db_session_factory() as db:
        entry = (
            await db.scalars(select(AuditLogEntry).where(AuditLogEntry.action == "logs.search"))
        ).one()
    assert entry.details["via"] == "mcp" and "External AI" in entry.actor
    assert entry.ip_address
    assert "secret line" not in str(entry.details)


async def test_a_failing_tool_is_an_answer(client, door, monkeypatch):
    async def fail(*_args, **_kwargs):
        raise RuntimeError("internal detail")

    monkeypatch.setattr(mcp, "execute_read_only_tool", fail)
    answer = await client.post(
        URL, json=_legacy("tools/call", {"name": "list_groups"}), headers=door
    )
    assert answer.json()["result"]["isError"] is True and "internal detail" not in answer.text


async def test_what_needs_attention(client, door, db_session_factory):
    answer = await client.post(
        URL, json=_legacy("tools/call", {"name": "get_problems"}), headers=door
    )
    assert answer.json()["result"]["isError"] is False
