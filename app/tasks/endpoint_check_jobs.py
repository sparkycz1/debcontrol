"""Endpoint checks: probing the ones that are due and recording heartbeats
(`app.services.endpoint_checks`)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.services.endpoint_checks import (
    ProbeResult,
    apply_latency_limit,
    apply_result,
    evaluate_push,
    is_due,
    push_result,
    run_probe,
)
from app.services.notifications import notify
from app.services.remote_probes import probe_from_machine
from app.ssh.credentials import resolve_machine_credential
from app.tasks.celery_app import celery_app


async def _run_endpoint_check(check_id: str) -> dict[str, Any]:
    """Probe one TLS/HTTP endpoint check from this worker, store the result
    and fire whatever notifications the transition calls for (see
    `app.services.endpoint_checks.apply_result`)."""
    async with db_session.AsyncSessionLocal() as session:
        check = await session.get(EndpointCheck, uuid.UUID(check_id))
        if check is None:
            return {"ok": False, "error": "Check not found."}
        now = datetime.now(UTC)
        if check.kind == "push":
            # Not probed: whether a heartbeat is overdue.
            pending = evaluate_push(check, now)
            if pending is None:
                return {"ok": True, "up": None}
            return await _record_endpoint_result(session, check, pending, now)
        if check.source_machine is not None:
            # From a managed machine, over its SSH connection.
            app_settings = await get_or_create_app_settings(session)
            result = apply_latency_limit(
                await probe_from_machine(
                    check,
                    check.source_machine,
                    await resolve_machine_credential(check.source_machine, session),
                    app_settings.ssh_connect_timeout,
                ),
                check.max_latency_ms,
            )
        else:
            result = await run_probe(check)
        return await _record_endpoint_result(session, check, result, datetime.now(UTC))


async def _record_endpoint_result(
    session: AsyncSession, check: EndpointCheck, result: ProbeResult, now: datetime
) -> dict[str, Any]:
    """Store one result of `check` (latest state and history row), commit,
    then send whatever notifications the transition calls for."""
    events = apply_result(check, result, now)
    session.add(
        EndpointCheckResult(
            check_id=check.id,
            checked_at=now,
            ok=result.ok,
            status_code=result.status_code,
            latency_ms=result.latency_ms,
            error=(result.error or None) and result.error[:500],
        )
    )
    await session.commit()
    for event_type, context in events:
        await notify(session, event_type, context=context, check=check)
    return {"ok": True, "up": result.ok}


@celery_app.task(name="app.tasks.jobs.run_endpoint_check", time_limit=180)
def run_endpoint_check(check_id: str) -> dict[str, Any]:
    return asyncio.run(_run_endpoint_check(check_id))


async def _receive_endpoint_push(
    check_id: str, ok: bool, message: str | None, received_at: str
) -> dict[str, Any]:
    """One heartbeat of a push check (`app/web/routes/check_push.py`),
    recorded like any probe result — the route only enqueues it, so a slow
    notification channel never holds up the caller's script."""
    async with db_session.AsyncSessionLocal() as session:
        check = await session.get(EndpointCheck, uuid.UUID(check_id))
        if check is None or check.kind != "push" or not check.enabled:
            return {"ok": False, "error": "Check not found."}
        at = datetime.fromisoformat(received_at)
        check.last_push_at = at
        return await _record_endpoint_result(session, check, push_result(ok, message), at)


@celery_app.task(name="app.tasks.jobs.receive_endpoint_push", time_limit=120)
def receive_endpoint_push(
    check_id: str, ok: bool, message: str | None, received_at: str
) -> dict[str, Any]:
    return asyncio.run(_receive_endpoint_push(check_id, ok, message, received_at))


async def _run_due_endpoint_checks() -> None:
    """Every minute — enqueue each enabled check whose own interval has
    elapsed, one task per check, never awaited inline."""
    now = datetime.now(UTC)
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(EndpointCheck).where(EndpointCheck.enabled.is_(True))
        )
        due = [str(check.id) for check in result.scalars().all() if is_due(check, now)]
    for check_id in due:
        run_endpoint_check.delay(check_id)


@celery_app.task(name="app.tasks.jobs.run_due_endpoint_checks")
def run_due_endpoint_checks() -> None:
    asyncio.run(_run_due_endpoint_checks())
