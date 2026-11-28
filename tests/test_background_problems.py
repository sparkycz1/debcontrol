"""0.153.0: knowing what broke, why, since when (Health -> Problems,
`app.services.background_problems`), command time-outs that say where
they hung, tune-up steps that name the failing part and the failed
containers, and one settings row per Lynis finding."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncssh
import pytest
from sqlalchemy import select

from app.db.models.background_problem import BackgroundProblem
from app.db.models.machine import AuthMethod, Machine
from app.services import background_problems, security_audit
from app.ssh.exceptions import CommandTimeoutError, describe_command_timeout
from tests.test_api_v1_extended import _api_token


async def _machine(db_session_factory: Any, name: str = "m1") -> uuid.UUID:
    async with db_session_factory() as db:
        machine = Machine(
            name=name,
            ip_address="10.0.0.5",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
        )
        db.add(machine)
        await db.commit()
        return machine.id


def test_classify() -> None:
    assert background_problems.classify(
        "The command on the machine did not finish in time (it was at SMART)."
    ) == "timeout"
    assert background_problems.classify("Connection refused") == "connection"
    assert background_problems.classify("Permission denied (publickey)") == "auth"
    assert background_problems.classify("Host key mismatch") == "host_key"
    assert background_problems.classify("dpkg is locked") == "error"


def test_a_command_timeout_names_the_section_it_reached() -> None:
    exc = asyncssh.TimeoutError(
        None, "cmd", None, None, None, None, "===CPU===\n3.0\n===SMART===\nsda PASSED\n", ""
    )
    described = describe_command_timeout(exc)
    assert isinstance(described, CommandTimeoutError)
    assert described.section == "SMART"
    assert "it was at SMART" in str(described)
    empty = describe_command_timeout(
        asyncssh.TimeoutError(None, "cmd", None, None, None, None, "", "")
    )
    assert empty.section is None and "no output yet" in str(empty)


async def test_a_failure_opens_repeats_count_and_a_success_closes(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine(db_session_factory)
    outcomes: Iterator[dict[str, Any]] = iter(
        [
            {"ok": False, "error": "Connection refused"},
            {"ok": False, "error": "The command on the machine did not finish in time."},
            {"ok": True},
            {"ok": False, "error": "No pinned host key fingerprint yet."},
        ]
    )

    @background_problems.track("facts")
    async def collect(mid: str) -> dict[str, Any]:
        return next(outcomes)

    await collect(str(machine_id))
    await collect(str(machine_id))
    async with db_session_factory() as db:
        problem = (await db.execute(select(BackgroundProblem))).scalar_one()
        assert problem.count == 2 and problem.kind == "timeout"
        assert problem.resolved_at is None and problem.source == "facts"
        assert await background_problems.open_count(db, machine_id) == 1

    await collect(str(machine_id))
    await collect(str(machine_id))  # not a breakage: nothing new
    async with db_session_factory() as db:
        rows = (await db.execute(select(BackgroundProblem))).scalars().all()
        assert len(rows) == 1 and rows[0].resolved_at is not None
        assert await background_problems.open_count(db, machine_id) == 0


async def test_a_crash_is_recorded_and_raised(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine(db_session_factory)

    @background_problems.track("monitoring")
    async def collect(mid: str) -> dict[str, Any]:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await collect(str(machine_id))
    await background_problems.record_task_failure(
        "app.tasks.jobs.something", ValueError("bad"), [str(machine_id)], {}
    )
    await background_problems.record_task_failure("app.tasks.jobs.sweep", KeyError("x"), [], {})
    async with db_session_factory() as db:
        rows = {
            p.source: p for p in (await db.execute(select(BackgroundProblem))).scalars().all()
        }
    assert rows["monitoring"].message == "boom"
    assert rows["task:app.tasks.jobs.something"].machine_id == machine_id
    assert rows["task:app.tasks.jobs.something"].message == "ValueError: bad"
    assert rows["task:app.tasks.jobs.sweep"].machine_id is None


async def test_old_closed_problems_are_purged(db_session_factory: Any) -> None:
    machine_id = await _machine(db_session_factory)
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        for days in (40, 2):
            db.add(
                BackgroundProblem(
                    machine_id=machine_id,
                    source="facts",
                    kind="error",
                    message="x",
                    first_at=now - timedelta(days=days + 1),
                    last_at=now - timedelta(days=days),
                    resolved_at=now - timedelta(days=days),
                )
            )
        await db.commit()
        assert await background_problems.purge(db, now) == 1


async def test_the_page_and_the_api(client: Any, db_session_factory: Any) -> None:
    machine_id = await _machine(db_session_factory, "box")
    async with db_session_factory() as db:
        await background_problems.record(
            db, machine_id, "monitoring", "The command did not finish in time (it was at SMART)."
        )
        await background_problems.record(db, None, "task:app.tasks.jobs.x", "KeyError: 'a'")
    page = await client.get("/health/problems")
    assert page.status_code == 200
    assert "box" in page.text and "it was at SMART" in page.text
    assert "app.tasks.jobs.x" in page.text
    one = await client.get(f"/health/problems?machine={machine_id}")
    assert "app.tasks.jobs.x" not in one.text
    overview = await client.get(f"/machines/{machine_id}/health-panel")
    assert f"/health/problems?machine={machine_id}" in overview.text

    headers = await _api_token(client)
    body = (await client.get("/api/v1/background-problems", headers=headers)).json()
    assert {p["source"] for p in body} == {"monitoring", "task:app.tasks.jobs.x"}
    mine = (
        await client.get(
            f"/api/v1/background-problems?machine_id={machine_id}", headers=headers
        )
    ).json()
    assert [p["kind"] for p in mine] == ["timeout"] and mine[0]["open"] is True


def test_each_lynis_finding_shows_its_own_setting() -> None:
    details = [
        {"test": "SSH-7408", "field": "LogLevel", "value": "INFO", "prefval": "VERBOSE"},
        {"test": "SSH-7408", "field": "MaxAuthTries", "value": "6", "prefval": "3"},
    ]
    own = security_audit.finding_details({"detail": "MaxAuthTries (set 6 to 3)"}, details)
    assert [d["field"] for d in own] == ["MaxAuthTries"]
    assert security_audit.finding_details({"detail": ""}, details) == details
    assert security_audit.finding_details({"detail": "Something else"}, details) == details


async def test_tune_up_parts_name_what_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services import tune_up as tune_up_service
    from app.tasks import tune_up as task

    async def ok(mid: str) -> dict[str, Any]:
        return {"ok": True}

    async def timed_out(mid: str) -> dict[str, Any]:
        return {"ok": False, "error": "did not finish in time (it was at DOCKER)"}

    async def crash(mid: str) -> dict[str, Any]:
        raise TimeoutError

    ctx = task._Ctx(
        run_id=uuid.uuid4(),
        machine_id=uuid.uuid4(),
        options=tune_up_service.Options(),
        started_by="t",
        held=False,
    )
    assert await task._parts(ctx, [("facts", ok)]) is None
    failed = await task._parts(ctx, [("facts", ok), ("monitoring", timed_out), ("updates", ok)])
    assert failed == {"error": "did not finish in time (it was at DOCKER)", "part": "monitoring"}
    crashed = await task._parts(ctx, [("updates", crash)])
    assert crashed == {"error": "TimeoutError", "part": "updates"}


def test_a_repeated_lynis_finding_is_shown_and_counted_once() -> None:
    from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus

    same = {"test": "SSH-7408", "text": "Consider hardening SSH configuration", "detail": "X11"}
    audit = SecurityAudit(
        machine_id=uuid.uuid4(), status=SecurityAuditStatus.SUCCEEDED, suggestions=[same, same]
    )
    view = security_audit.annotate(audit, set())
    assert sum(len(g.findings) for g in view["suggestions"]) == 1
    assert security_audit.counts(audit, set()).suggestions == 1
