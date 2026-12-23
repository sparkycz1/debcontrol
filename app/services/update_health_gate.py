"""The update health gate: is a machine as healthy after its update as it
was before?

With the gate on (`MachineUpdateRun.health_gate`), the update task takes a
picture right before the upgrade starts (`capture`, stored in
`health_before`) and another once the update — and a reboot it needed —
is over (`health_after`, in `app.tasks.update_run_jobs._finish_update_run`). The
picture holds:

- the systemd units in the failed state,
- the running Docker containers,
- the result of the machine's endpoint checks, probed there and then:
  the checks that run from the machine (`source_machine_id`) and those
  whose target names its address, name or host name. A push check is
  left out (nothing to probe).

`compare` says what got worse: a unit that failed since, a container that
ran before and doesn't now, a check that was up and is down. Anything that
was already broken before the update is not held against it, and
something that couldn't be read either time is "unknown", never "worse".
A worse run stops the rest of a rolling or canary rollout
(`app.services.machine_actions.trigger_updates`); the run page shows the
difference.

Services and containers can take a moment after a reboot, so the "after"
picture is retaken a few times while it still looks worse
(`AFTER_ATTEMPTS`, `AFTER_RETRY_SECONDS`).
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import Machine
from app.services.endpoint_checks import apply_latency_limit, run_probe
from app.services.remote_probes import probe_from_machine
from app.ssh import health_gate as ssh_health_gate
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError

logger = logging.getLogger(__name__)

SAME = "same"
WORSE = "worse"
UNKNOWN = "unknown"
OUTCOMES = (SAME, WORSE, UNKNOWN)

# At most this many endpoint checks per machine are probed.
MAX_CHECKS = 20
AFTER_ATTEMPTS = 4
AFTER_RETRY_SECONDS = 30


def _host_of(target: str) -> str:
    """The host part of a check's target, lowercased: a URL's host name,
    `host:port`'s host, or the target itself (ping/DNS)."""
    value = target.strip().lower()
    if "://" in value:
        return (urlsplit(value).hostname or "").lower()
    if value.startswith("["):  # [v6]:port
        return value[1:].split("]", 1)[0]
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


def _names_of(machine: Machine) -> set[str]:
    names = {machine.ip_address, machine.name, machine.discovered_hostname}
    return {str(n).strip().lower() for n in names if n and str(n).strip()}


async def machine_checks(session: AsyncSession, machine: Machine) -> list[EndpointCheck]:
    """The enabled, probeable checks that belong to `machine` (see the
    module docstring), by name, at most `MAX_CHECKS`."""
    names = _names_of(machine)
    clauses = [EndpointCheck.source_machine_id == machine.id]
    clauses += [EndpointCheck.target.ilike(f"%{name}%") for name in names]
    rows = (
        await session.execute(
            select(EndpointCheck)
            .where(EndpointCheck.enabled.is_(True), EndpointCheck.kind != "push", or_(*clauses))
            .order_by(EndpointCheck.name)
        )
    ).scalars()
    found = [
        check
        for check in rows
        if check.source_machine_id == machine.id or _host_of(check.target) in names
    ]
    return found[:MAX_CHECKS]


async def _probe(
    check: EndpointCheck, secret_for: dict[Any, str | None], connect_timeout: int
) -> bool:
    try:
        if check.source_machine is not None:
            source = check.source_machine
            result = apply_latency_limit(
                await probe_from_machine(check, source, secret_for.get(source.id), connect_timeout),
                check.max_latency_ms,
            )
        else:
            result = await run_probe(check)
    except Exception:
        # Deliberately broad: a probe that blew up is a check that is down,
        # and one check must never stop the gate.
        logger.warning("Health gate probe of check %s failed", check.id, exc_info=True)
        return False
    return bool(result.ok)


async def capture(
    session: AsyncSession, machine: Machine, secret: str | None, timeout_seconds: int
) -> dict[str, Any]:
    """One picture of `machine`'s health (module docstring). Never raises
    for an unreachable machine: what couldn't be read is None."""
    picture: dict[str, Any] = {
        "at": datetime.now(UTC).isoformat(),
        "failed_units": None,
        "containers": None,
        "checks": {},
    }
    try:
        reading = await ssh_health_gate.read(machine, secret, timeout_seconds)
    except (SSHConnectionError, TimeoutError, OSError) as exc:
        picture["error"] = str(exc)[:300]
    else:
        picture["failed_units"] = reading["failed_units"]
        picture["containers"] = reading["containers"]
    checks = await machine_checks(session, machine)
    # The machine's own secret serves the checks that run from it; any
    # other source machine's is looked up once.
    secret_for: dict[Any, str | None] = {machine.id: secret}
    for check in checks:
        source = check.source_machine
        if source is not None and source.id not in secret_for:
            secret_for[source.id] = await resolve_machine_credential(source, session)
    results = await asyncio.gather(
        *(_probe(check, secret_for, timeout_seconds) for check in checks)
    )
    picture["checks"] = {
        str(check.id): {"name": check.name, "ok": ok}
        for check, ok in zip(checks, results, strict=True)
    }
    return picture


def compare(before: dict[str, Any] | None, after: dict[str, Any] | None) -> dict[str, Any]:
    """What got worse between two pictures: `{"outcome", "failed_units",
    "stopped_containers", "failing_checks"}` — the lists name only what is
    new since `before`."""
    before = before or {}
    after = after or {}
    readable = False
    new_failed: list[str] = []
    if before.get("failed_units") is not None and after.get("failed_units") is not None:
        readable = True
        new_failed = sorted(set(after["failed_units"]) - set(before["failed_units"]))
    stopped: list[str] = []
    if before.get("containers") is not None and after.get("containers") is not None:
        readable = True
        stopped = sorted(set(before["containers"]) - set(after["containers"]))
    failing: list[str] = []
    before_checks = before.get("checks") or {}
    after_checks = after.get("checks") or {}
    for check_id, was in before_checks.items():
        now = after_checks.get(check_id)
        if now is None:
            continue
        readable = True
        if was.get("ok") and not now.get("ok"):
            failing.append(str(now.get("name") or was.get("name") or check_id))
    outcome = WORSE if new_failed or stopped or failing else SAME if readable else UNKNOWN
    return {
        "outcome": outcome,
        "failed_units": new_failed,
        "stopped_containers": stopped,
        "failing_checks": sorted(failing),
    }


def summary(diff: dict[str, Any]) -> str:
    """One English line for the run log and the rollout stop reason."""
    parts = []
    if diff.get("failed_units"):
        parts.append("failed units: " + ", ".join(diff["failed_units"][:10]))
    if diff.get("stopped_containers"):
        parts.append("stopped containers: " + ", ".join(diff["stopped_containers"][:10]))
    if diff.get("failing_checks"):
        parts.append("failing checks: " + ", ".join(diff["failing_checks"][:10]))
    return "; ".join(parts)
