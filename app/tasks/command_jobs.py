"""Single commands on a machine: the connection test, a one-off command, a
runbook, power, Wake-on-LAN and the actions on a Proxmox guest."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import Machine
from app.db.models.runbook import RunbookRun, RunbookRunStatus
from app.services import wake_on_lan
from app.services.live_updates import KIND_RUNBOOK, publish_fleet_event
from app.ssh.client import test_connection
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.power import PowerAction, send_power_command
from app.ssh.proxmox import clean_notes as proxmox_clean_notes
from app.ssh.proxmox import find_guest as proxmox_find_guest
from app.ssh.proxmox_actions import run_guest_action, run_guest_notes
from app.tasks.celery_app import celery_app
from app.tasks.common import (
    SSH_COMMAND_EXTRA_SECONDS,
    SSH_TASK_TIME_LIMIT_SECONDS,
    UPDATE_TASK_TIME_LIMIT_SECONDS,
    truncate_output,
)
from app.tasks.monitoring_jobs import sample_machine_monitoring

logger = logging.getLogger(__name__)


# How long one step of a runbook may take.
_RUNBOOK_STEP_SECONDS = 600


async def _test_machine_connection(machine_id: str) -> dict[str, Any]:
    """Full SSH connection test for the "Test connection" button: connect
    (with strict pinned host-key verification) and run `uname -a`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}

        secret = await resolve_machine_credential(machine, session)

        try:
            output = await test_connection(machine, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("test_machine_connection failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(name="app.tasks.jobs.test_machine_connection")
def test_machine_connection(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_test_machine_connection(machine_id))


async def _run_remote_ssh_command(machine_id: str, command: str) -> dict[str, Any]:
    """Run one arbitrary command on one machine and return its exit status
    and output — the execution half of the AI assistant's
    `run_ssh_command` tool (`app.ai.tools`), and of the `run_command`
    scheduled action (`app.scheduling.builtin_actions`, via
    `app.services.machine_actions.run_custom_command_on_machines`).

    **This task performs no authorization of its own, and must never be
    enqueued from anywhere that hasn't done it.** Two call sites, two
    different points in time where that authorization happens:
    - The confirm route in `app.web.routes.ai`, which re-checks
      `Permission.ACTION_TERMINAL` on the confirming user immediately
      before enqueueing, after that user has seen the literal command
      string — the same trust boundary the interactive terminal has:
      reaching this point means a human with terminal rights asked for
      this exact command, right now.
    - A `run_command` scheduled task, authorized once at creation/edit
      time (`app.web.routes.scheduling` requires `action.terminal` in
      addition to `scheduling.manage` for that one action) rather than at
      every fire — the same "authorized when set up, then runs
      unattended" shape `reboot`/`shutdown`/`system_update` scheduled
      actions already have.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_machine_credential(machine, session)

        try:
            result = await run_command(
                machine,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_remote_ssh_command failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "machine": machine.name,
            "exit_status": result.exit_status,
            "output": result.output,
        }


@celery_app.task(
    name="app.tasks.jobs.run_remote_ssh_command",
    # Deliberately far shorter than the apt tasks' `UPDATE_TIMEOUT_SECONDS`:
    # an ad-hoc command isn't expected to run for half an hour, and a
    # runaway one shouldn't tie up a worker child as if it were a
    # dist-upgrade. Long enough to connect plus a minute of work.
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_remote_ssh_command(machine_id: str, command: str) -> dict[str, Any]:
    return asyncio.run(_run_remote_ssh_command(machine_id, command))


async def _run_proxmox_guest_action(machine_id: str, vmid: int, action: str) -> dict[str, Any]:
    """Start / shut down / reboot / stop one Proxmox VE guest, then take a
    fresh monitoring sample so the Proxmox tab shows the new state."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        guest = proxmox_find_guest(machine.pve_guests, vmid)
        if guest is None:
            return {"ok": False, "error": f"No guest {vmid} on {machine.name}."}
        secret = await resolve_machine_credential(machine, session)
        try:
            status, output = await run_guest_action(
                machine, secret, guest, action, app_settings.ssh_connect_timeout
            )
        except (SSHConnectionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
    sample_machine_monitoring.delay(machine_id)
    if status != 0:
        return {"ok": False, "error": output or f"pvesh exited with status {status}."}
    return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.run_proxmox_guest_action",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_proxmox_guest_action(machine_id: str, vmid: int, action: str) -> dict[str, Any]:
    return asyncio.run(_run_proxmox_guest_action(machine_id, vmid, action))


async def _set_proxmox_guest_notes(machine_id: str, vmid: int, notes: str) -> dict[str, Any]:
    """Write one Proxmox VE guest's notes (its `description`), then keep
    them in `Machine.pve_guest_details` so the page shows them before the
    next facts refresh."""
    notes = proxmox_clean_notes(notes)
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        guest = proxmox_find_guest(machine.pve_guests, vmid)
        if guest is None:
            return {"ok": False, "error": f"No guest {vmid} on {machine.name}."}
        secret = await resolve_machine_credential(machine, session)
        try:
            status, output = await run_guest_notes(
                machine, secret, guest, notes, app_settings.ssh_connect_timeout
            )
        except (SSHConnectionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        if status != 0:
            return {"ok": False, "error": output or f"pvesh exited with status {status}."}
        details = dict(machine.pve_guest_details or {})
        entry = dict(details.get(str(vmid)) or {})
        entry["notes"] = notes
        details[str(vmid)] = entry
        machine.pve_guest_details = details
        await session.commit()
    return {"ok": True, "notes": notes}


@celery_app.task(
    name="app.tasks.jobs.set_proxmox_guest_notes",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_proxmox_guest_notes(machine_id: str, vmid: int, notes: str) -> dict[str, Any]:
    return asyncio.run(_set_proxmox_guest_notes(machine_id, vmid, notes))


async def _wake_machine(machine_id: str) -> dict[str, Any]:
    """Send a Wake-on-LAN packet for one machine through another managed
    machine on its network (`app.services.wake_on_lan`). Whether the
    machine comes up shows in the reachability check over the next
    minutes; this only reports that the packet went out."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        plan = await wake_on_lan.plan_for(session, machine)
        if plan is None:
            return {
                "ok": False,
                "error": (
                    "No way to wake this machine: its network card is not known yet, or no "
                    "reachable managed machine is on the same network."
                ),
            }
        relay = await session.get(Machine, plan.relay_id)
        if relay is None:
            return {"ok": False, "error": "The relay machine is gone."}
        secret = await resolve_machine_credential(relay, session)
        try:
            result = await run_command(
                relay,
                secret,
                wake_on_lan.build_command(plan),
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            return {"ok": False, "error": f"Could not send through {relay.name}: {exc}"}
        if wake_on_lan.NO_TOOL_MARKER in result.output:
            return {
                "ok": False,
                "error": (
                    f"{relay.name} has neither python3 nor wakeonlan/etherwake to send the packet."
                ),
            }
        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"{relay.name} could not send the packet: {result.output[-300:]}",
            }
        return {"ok": True, "relay": relay.name}


@celery_app.task(name="app.tasks.jobs.wake_machine", time_limit=SSH_TASK_TIME_LIMIT_SECONDS)
def wake_machine(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_wake_machine(machine_id))


async def _run_runbook(run_id: str) -> None:
    """Run one `RunbookRun`: its commands in order on its machine, each
    one's output appended as it finishes, stopping at the first that exits
    non-zero (`app.services.runbooks`).

    **No authorization happens here**: a run exists only because a route
    checked `runbook.run` and the machine's visibility before creating it,
    and the commands on it were rendered then."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(RunbookRun, uuid.UUID(run_id))
        if run is None or run.status != RunbookRunStatus.PENDING:
            return
        machine = await session.get(Machine, run.machine_id)
        run.status = RunbookRunStatus.RUNNING
        run.started_at = datetime.now(UTC)
        await session.commit()
        await publish_fleet_event(KIND_RUNBOOK)

        output: list[str] = []
        error: str | None = None
        if machine is None or not machine.host_key_fingerprint:
            error = "The machine has no confirmed host key."
        else:
            secret = await resolve_machine_credential(machine, session)
            for index, step in enumerate(run.commands or [], start=1):
                command = str(step.get("command") or "")
                name = str(step.get("name") or f"Step {index}")
                output.append(f"=== {index}. {name} ===\n$ {command}")
                try:
                    result = await run_command(
                        machine,
                        secret,
                        command,
                        app_settings.ssh_connect_timeout,
                        app_settings.ssh_connect_timeout + _RUNBOOK_STEP_SECONDS,
                    )
                except (SSHConnectionError, TimeoutError) as exc:
                    error = f'Step {index} ("{name}") could not run: {exc}'
                    break
                output.append(result.output.rstrip())
                run.output = truncate_output("\n".join(output))
                await session.commit()
                await publish_fleet_event(KIND_RUNBOOK)
                if result.exit_status != 0:
                    error = (
                        f'Step {index} ("{name}") exited with status {result.exit_status}; '
                        "the steps after it were not run."
                    )
                    break
        run.output = truncate_output("\n".join(output)) if output else None
        run.error = error[:1024] if error else None
        run.status = RunbookRunStatus.FAILED if error else RunbookRunStatus.SUCCEEDED
        run.finished_at = datetime.now(UTC)
        await session.commit()
        await publish_fleet_event(KIND_RUNBOOK)


@celery_app.task(
    name="app.tasks.jobs.run_runbook",
    time_limit=UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def run_runbook(run_id: str) -> None:
    asyncio.run(_run_runbook(run_id))


async def _send_machine_power_command(machine_id: str, action: str) -> dict[str, Any]:
    """Reboot or shut down one machine. Fire-and-forget — see
    `app.ssh.power` for why there's no persistent result to report beyond
    ok/error; the reachability check reflects the actual outcome over the
    following minutes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)

        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}

        secret = await resolve_machine_credential(machine, session)

        try:
            await send_power_command(
                machine, secret, PowerAction(action), app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            logger.warning(
                "send_machine_power_command(%s) failed for %s: %s", action, machine.name, exc
            )
            return {"ok": False, "error": str(exc)}

        return {"ok": True}


@celery_app.task(name="app.tasks.jobs.send_machine_power_command")
def send_machine_power_command(machine_id: str, action: str) -> dict[str, Any]:
    return asyncio.run(_send_machine_power_command(machine_id, action))
