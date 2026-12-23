"""The live cards of a machine's Overview: top processes, the detail of one,
signalling it, and the connectivity test. Nothing is stored."""

from __future__ import annotations

import asyncio
from typing import Any

import asyncssh

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.ssh import connectivity as connectivity_probe
from app.ssh import processes
from app.ssh.exceptions import SSHConnectionError
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_TASK_TIME_LIMIT_SECONDS, machine_and_secret
from app.tasks.runner import run_in_worker_loop


async def _list_machine_processes(
    machine_id: str, sort: str, limit: int, include_args: bool
) -> dict[str, Any]:
    """The Overview's top processes, read now (`app.ssh.processes`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            listing = await processes.read_processes(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                "memory" if sort == "memory" else "cpu",
                limit,
                include_args=include_args,
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {"ok": True, **listing.as_dict()}


@celery_app.task(
    name="app.tasks.jobs.list_machine_processes", time_limit=SSH_TASK_TIME_LIMIT_SECONDS
)
def list_machine_processes(
    machine_id: str, sort: str = "cpu", limit: int = 25, include_args: bool = False
) -> dict[str, Any]:
    return run_in_worker_loop(_list_machine_processes(machine_id, sort, limit, include_args))


async def _machine_process_detail(
    machine_id: str, pid: int, include_args: bool
) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            detail = await processes.read_process(
                machine, secret, app_settings.ssh_connect_timeout, pid, include_args=include_args
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {"ok": True, "process": detail}


@celery_app.task(
    name="app.tasks.jobs.machine_process_detail", time_limit=SSH_TASK_TIME_LIMIT_SECONDS
)
def machine_process_detail(
    machine_id: str, pid: int, include_args: bool = False
) -> dict[str, Any]:
    return run_in_worker_loop(_machine_process_detail(machine_id, pid, include_args))


async def _signal_machine_process(
    machine_id: str, pid: int, start_ticks: int, signal: str
) -> dict[str, Any]:
    """Send TERM or KILL to one process — only if it is still the one
    shown (same start time). The caller audits the outcome."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "outcome": "error", "error": found}
        machine, secret = found
        try:
            outcome = await processes.send_signal(
                machine, secret, app_settings.ssh_connect_timeout, pid, start_ticks, signal
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError, ValueError) as exc:
            return {"ok": False, "outcome": "error", "error": str(exc) or type(exc).__name__}
        return {"ok": outcome == "ok", "outcome": outcome}


@celery_app.task(
    name="app.tasks.jobs.signal_machine_process", time_limit=SSH_TASK_TIME_LIMIT_SECONDS
)
def signal_machine_process(
    machine_id: str, pid: int, start_ticks: int, signal: str
) -> dict[str, Any]:
    return asyncio.run(_signal_machine_process(machine_id, pid, start_ticks, signal))


async def _test_machine_connectivity(machine_id: str) -> dict[str, Any]:
    """The Overview's "Test connectivity": gateway, internet target, DNS
    and NTP from the machine, now, with more pings than a sample."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        found = await machine_and_secret(session, machine_id)
        if isinstance(found, str):
            return {"ok": False, "error": found}
        machine, secret = found
        try:
            reading = await connectivity_probe.run_test(
                machine,
                secret,
                app_settings.ssh_connect_timeout,
                app_settings.connectivity_internet_target,
                app_settings.connectivity_dns_name,
            )
        except (SSHConnectionError, asyncssh.Error, OSError, TimeoutError) as exc:
            return {"ok": False, "error": str(exc) or type(exc).__name__}
        return {
            "ok": True,
            "internet_target": app_settings.connectivity_internet_target,
            "dns_name": app_settings.connectivity_dns_name,
            **reading,
        }


@celery_app.task(
    name="app.tasks.jobs.test_machine_connectivity", time_limit=SSH_TASK_TIME_LIMIT_SECONDS
)
def test_machine_connectivity(machine_id: str) -> dict[str, Any]:
    return run_in_worker_loop(_test_machine_connectivity(machine_id))
