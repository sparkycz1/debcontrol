"""One search through the journals of several machines
(`app.services.log_search`)."""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select

from app.db import session as db_session
from app.db.models.audit_log import AuditLogEntry
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.role import Permission
from app.services import log_search
from app.ssh import logs as ssh_logs
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.tasks import log_search as tasks
from app.web.routes import log_search as log_search_routes
from tests.test_api_v1_extended import _api_token

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
SEARCH = "app.tasks.log_search.search_logs"


async def _machines(factory: Any, *names: str, **values: Any) -> dict[str, str]:
    async with factory() as db:
        rows = [
            Machine(**{
                "name": name, "ip_address": f"10.0.0.{n}", "username": "root",
                "auth_method": AuthMethod.PASSWORD, "host_key_fingerprint": "SHA256:x", **values,
            })
            for n, name in enumerate(names, 1)
        ]
        db.add_all(rows)
        await db.commit()
        return {m.name: str(m.id) for m in rows}


def _entry(at: int, message: str, priority: int = 3) -> str:
    return json.dumps({
        "__REALTIME_TIMESTAMP": str(at * 1_000_000), "MESSAGE": message,
        "PRIORITY": str(priority), "SYSLOG_IDENTIFIER": "nginx", "_PID": "1",
    })


@pytest.fixture
def journals(monkeypatch, db_session_factory):
    """`journals[name] = (exit status, stdout, stderr)` or an exception."""
    answers: dict[str, Any] = {}
    commands: list[str] = []
    monkeypatch.setattr(db_session, "AsyncSessionLocal", db_session_factory)

    @asynccontextmanager
    async def connect(machine, *_):
        answer = answers[machine.name]
        if isinstance(answer, Exception):
            raise answer

        async def run(command, **_):
            commands.append(command)
            if answer == "hangs":
                await asyncio.sleep(60)
            status, out, err = answer
            return SimpleNamespace(exit_status=status, stdout=out, stderr=err)

        yield SimpleNamespace(run=run)

    monkeypatch.setattr(tasks, "machine_connection", connect)
    return SimpleNamespace(answers=answers, commands=commands)


ASKED: dict[str, Any] = {
    "text": "failed (1)", "unit": "", "priority": "err", "since": 100, "until": 200,
}


async def test_lines_of_all_machines_in_one_order(journals, db_session_factory):
    ids = await _machines(db_session_factory, "a", "b", "quiet", "shut", "old", "locked")
    journals.answers |= {
        "a": (0, "\n".join([_entry(110, "one"), _entry(130, "three")]), ""),
        "b": (0, _entry(120, "two"), ""),
        "quiet": (1, "", ""),
        "shut": SSHConnectionError("no route"),
        "old": (127, "", "journalctl: not found"),
        "locked": (1, "", "No journal files were opened due to insufficient permissions."),
    }
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert [(line["message"], line["machine_id"]) for line in found["lines"]] == [
        ("one", ids["a"]), ("two", ids["b"]), ("three", ids["a"])
    ]
    assert found["problems"] == {
        ids["shut"]: "unreachable", ids["old"]: "no_journal", ids["locked"]: "no_access",
    }
    assert found["cut"] == [] and found["more"] is False
    command = journals.commands[0]
    # Literal text, exact times, nothing for the shell to read.
    assert "-g 'failed\\ \\(1\\)'" in command
    assert "--since @100 --until @200" in command and "-p err" in command


async def test_a_machine_known_to_be_off_is_not_waited_for(journals, db_session_factory):
    off = await _machines(db_session_factory, "off", is_reachable=False)
    new = await _machines(db_session_factory, "new", host_key_fingerprint=None)
    found = await tasks._search_logs([off["off"], new["new"]], **ASKED)
    assert found["problems"] == {off["off"]: "unreachable", new["new"]: "no_host_key"}
    assert journals.commands == []


async def test_a_slow_machine_does_not_hold_the_others(
    journals, db_session_factory, monkeypatch
):
    monkeypatch.setattr(tasks, "SEARCH_SECONDS", 0.2)
    ids = await _machines(db_session_factory, "a", "slow")
    journals.answers |= {"a": (0, _entry(110, "one"), ""), "slow": "hangs"}
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert len(found["lines"]) == 1 and found["problems"] == {ids["slow"]: "too_slow"}


async def test_only_the_newest_are_kept(journals, db_session_factory, monkeypatch):
    monkeypatch.setattr(log_search, "MAX_LINES", 3)
    monkeypatch.setattr(log_search, "MAX_LINES_PER_MACHINE", 2)
    ids = await _machines(db_session_factory, "a", "b")
    journals.answers |= {
        "a": (0, "\n".join([_entry(110, "1"), _entry(140, "4")]), ""),
        "b": (0, "\n".join([_entry(120, "2"), _entry(130, "3")]), ""),
    }
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert [line["message"] for line in found["lines"]] == ["2", "3", "4"]
    assert found["more"] is True and sorted(found["cut"]) == sorted(ids.values())


async def test_one_failure_does_not_cost_the_other_answers(
    journals, db_session_factory, monkeypatch
):
    ids = await _machines(db_session_factory, "a", "bug", "key")
    resolve = resolve_machine_credential

    async def broken_key(machine, session):
        if machine.name == "key":
            raise ValueError("can't be decrypted")
        return await resolve(machine, session)

    monkeypatch.setattr(tasks, "resolve_machine_credential", broken_key)
    journals.answers |= {"a": (0, _entry(110, "one"), ""), "bug": KeyError("bug")}
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert [line["message"] for line in found["lines"]] == ["one"]
    assert found["problems"] == {ids["bug"]: "failed", ids["key"]: "failed"}


@pytest.mark.parametrize(("complaint", "code"), [
    ("Hint: You are currently not seeing messages from other users and the system.", "no_access"),
    ("Compiled without pattern matching support", "failed"),
    ("No journal files were found.", "no_journal"),
])
async def test_an_incomplete_answer_says_so(journals, db_session_factory, complaint, code):
    ids = await _machines(db_session_factory, "a")
    journals.answers["a"] = (1, _entry(110, "own"), complaint)
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert len(found["lines"]) == 1 and found["problems"] == {ids["a"]: code}


async def test_hidden_own_logins_still_count_towards_the_limit(
    journals, db_session_factory, monkeypatch
):
    monkeypatch.setattr(log_search, "MAX_LINES_PER_MACHINE", 2)
    monkeypatch.setattr(
        ssh_logs, "filter_own_sessions", lambda entries, **_: (entries[1:], 1)
    )
    ids = await _machines(db_session_factory, "a")
    journals.answers["a"] = (0, "\n".join([_entry(110, "1"), _entry(120, "2")]), "")
    found = await tasks._search_logs(list(ids.values()), **ASKED)
    assert len(found["lines"]) == 1 and found["cut"] == [ids["a"]]
    # The newest of the period, not the first ones.
    assert "--reverse" in journals.commands[0]


async def test_a_failed_search_is_shown_on_the_page(client, db_session_factory, monkeypatch):
    await _machines(db_session_factory, "a")

    async def fail(*_, **__):
        raise RuntimeError("the worker died")

    monkeypatch.setattr(log_search_routes, "run_search", fail)
    page = await client.get("/logs/results?q=a")
    assert page.status_code == 200 and "The search failed" in page.text


def test_the_window_and_the_filters() -> None:
    query = log_search.make_query("  a \n b ", "ssh; rm", "loud", None, None, "6h", NOW)
    assert (query.text, query.unit, query.priority) == ("a b", "", "")
    assert query.since == NOW - timedelta(hours=6) and query.until == NOW
    earlier = NOW - timedelta(days=2)
    exact = log_search.make_query("", "", "", earlier, NOW - timedelta(days=1), "6h", NOW)
    assert exact.since == earlier and exact.is_empty
    backwards = log_search.make_query("a", "", "", NOW, earlier, "nonsense", NOW)
    assert backwards.since == NOW - timedelta(hours=1)


def test_highlighting_follows_journalctl() -> None:
    assert log_search.segments("An Error, error", "error") == [
        ("An ", False), ("Error", True), (", ", False), ("error", True)
    ]
    assert log_search.segments("An Error, error", "Error") == [
        ("An ", False), ("Error", True), (", error", False)
    ]


async def test_the_page_loads_the_answer_apart(client, db_session_factory):
    ids = await _machines(db_session_factory, "web1", "nas")
    client_calls = client._transport.app.state.celery_calls
    client_calls.result_for[SEARCH] = {
        "lines": [{"machine_id": ids["web1"], "at_us": 1_000_000, "source": "nginx",
                   "message": "<b>oops</b> Error", "priority": 3}],
        "problems": {ids["nas"]: "no_access"}, "cut": [], "more": False,
    }
    assert "hx-get" not in (await client.get("/logs")).text.split("<main")[1]
    page = await client.get("/logs?q=error&range=6h")
    assert "/logs/results?q=error&amp;range=6h" in page.text
    assert client_calls.names.count(SEARCH) == 0
    answer = await client.get("/logs/results?q=error&range=6h")
    assert "&lt;b&gt;oops" in answer.text and "<mark>Error</mark>" in answer.text
    assert "systemd-journal" in answer.text
    async with db_session_factory() as db:
        entry = (
            await db.scalars(select(AuditLogEntry).where(AuditLogEntry.action == "logs.search"))
        ).one()
    assert entry.details["search"] == "error" and entry.details["machines"] == ["nas", "web1"]
    assert "oops" not in json.dumps(entry.details) + entry.summary


async def test_nothing_to_look_for(client):
    assert "Enter a text" in (await client.get("/logs?range=6h")).text
    assert "not a valid name" in (await client.get("/logs?unit=a%3Bb")).text
    assert (await client.get("/logs/results?range=6h")).status_code == 422


async def test_choosing_machines(client, db_session_factory, login_as):
    async with db_session_factory() as db:
        group = MachineGroup(name="mine")
        db.add(group)
        await db.commit()
    mine = await _machines(db_session_factory, "web1", "web2", group_id=group.id)
    other = await _machines(db_session_factory, "web3", "nas")
    calls = client._transport.app.state.celery_calls
    calls.result_for[SEARCH] = {"lines": [], "problems": {}, "cut": [], "more": False}

    async def asked(query: str) -> set[str]:
        assert (await client.get(f"/logs/results?q=x&{query}")).status_code == 200
        return set(calls[-1][1][0])

    everything = {**mine, **other}
    assert await asked("") == set(everything.values())
    assert await asked("machines=web,") == {*mine.values(), other["web3"]}
    assert await asked("machines=web1, nas") == {mine["web1"], other["nas"]}
    assert await asked(f"group={group.id}") == set(mine.values())

    await login_as(client, permissions={Permission.ACTION_TERMINAL}, group_ids={group.id})
    assert await asked("machines=web") == set(mine.values())
    await login_as(client, permissions={Permission.MACHINE_VIEW}, username="viewer")
    assert (await client.get("/logs?q=x")).status_code == 403
    assert (await client.get("/logs/results?q=x")).status_code == 403


async def test_the_api(client, db_session_factory):
    ids = await _machines(db_session_factory, "web1")
    calls = client._transport.app.state.celery_calls
    calls.result_for[SEARCH] = {
        "lines": [{"machine_id": ids["web1"], "at_us": 1_500_000, "source": "a", "message": "m",
                   "priority": 6}],
        "problems": {}, "cut": [ids["web1"]], "more": True,
    }
    headers = await _api_token(client)
    api = "/api/v1/logs/search"
    data = (await client.get(f"{api}?q=m&machine_id={ids['web1']}", headers=headers)).json()
    assert data["machines_searched"] == 1 and data["older_lines_left_out"] is True
    assert data["lines"][0]["at"].startswith("1970-01-01T00:00:01.5")
    assert data["cut"] == [{"machine_id": ids["web1"], "machine_name": "web1"}]
    for bad in ("", "?unit=a%3Bb", "?q=a&since=2026-01-01T00:00:00Z", "?q=a&range=1y"):
        assert (await client.get(api + bad, headers=headers)).status_code == 422
    nobody = await client.get(f"{api}?q=m&machine_id={uuid.uuid4()}", headers=headers)
    assert nobody.json()["machines_searched"] == 0
