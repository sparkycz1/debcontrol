"""0.153.1: a slow step no longer costs the monitoring sample (or makes a
reachable machine look down), history survives a stretch without
samples, a container sees no host ARC, and finished one-shot containers
leave their stack "running"."""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncssh
import pytest

from app.db.models.machine import AuthMethod, Machine
from app.services import docker_overview, machine_health, vanished_series
from app.ssh import monitoring
from app.ssh.exceptions import CommandTimeoutError

NOW = datetime(2026, 11, 28, 15, 0, tzinfo=UTC)


def _machine(**kwargs: Any) -> Machine:
    return Machine(
        id=uuid.uuid4(),
        name="m",
        ip_address="10.0.0.5",
        port=22,
        username="root",
        auth_method=AuthMethod.PASSWORD,
        **kwargs,
    )


_MAIN = "===CPU===\n12.0 6.0 4.0 2.0\n===LOAD===\n0.5 0.4 0.3\n===RAM_KB===\n1000 500 100\n"


def _fake_connection(stdout: str) -> Any:
    class Conn:
        async def run(self, *args: Any, **kwargs: Any) -> Any:
            raise asyncssh.TimeoutError(None, "cmd", None, None, None, None, stdout, "")

    @contextlib.asynccontextmanager
    async def connection(*args: Any, **kwargs: Any) -> AsyncIterator[Conn]:
        yield Conn()

    return connection


async def test_a_sample_that_ran_out_of_time_at_the_end_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    machine = _machine(is_physical=False)
    monkeypatch.setattr(
        monitoring, "machine_connection", _fake_connection(_MAIN + "===CONNECTIVITY===\n")
    )
    sample = await monitoring.gather_monitoring_sample(machine, None, 10)
    assert sample["cpu_percent"] == 12.0 and sample["ram_total_bytes"] == 1000 * 1024
    assert sample["timed_out_at"] == "CONNECTIVITY"

    # Stopped in the middle: it would look like containers went away.
    monkeypatch.setattr(
        monitoring, "machine_connection", _fake_connection(_MAIN + "===DOCKER===\n@@PS\n")
    )
    with pytest.raises(CommandTimeoutError) as raised:
        await monitoring.gather_monitoring_sample(machine, None, 10)
    assert raised.value.section == "DOCKER"


def test_the_connectivity_probe_is_capped_and_waited_for_alone() -> None:
    wrapped = monitoring.connectivity_wrapped("true", "1.1.1.1", "debian.org")
    assert f"timeout {monitoring.PROBE_LIMIT_SECONDS} sh -c" in wrapped
    assert 'wait "$DC_CT_PID"' in wrapped and "wait;" not in wrapped
    from app.ssh import connectivity

    probe = connectivity.command("1.1.1.1", "debian.org")
    assert "$T timedatectl show" in probe and "$T chronyc" in probe


def test_a_timeout_is_a_warning_not_a_failed_connection() -> None:
    machine = _machine(
        health={"findings": [], "error": "did not finish in time", "error_count": 5,
                "error_kind": "timeout"}
    )
    finding = machine_health.stored_findings(machine)[0]
    assert (finding.message, finding.severity) == ("sample_timed_out", "warning")
    machine.health = {"findings": [], "error": "Connection refused", "error_count": 5}
    finding = machine_health.stored_findings(machine)[0]
    assert (finding.message, finding.severity) == ("ssh_failed", "critical")


def test_nothing_vanishes_while_no_sample_comes_in() -> None:
    machine = _machine(docker_containers=[])
    last = int((NOW - timedelta(days=3)).timestamp())
    seen = {"network_io": {"eth0": last}, "docker_stats": {"app": last}}
    # Three days without a sample: nothing is "gone".
    assert vanished_series.vanished(machine, seen, NOW) == {}
    older = last - 25 * 3600
    seen["docker_stats"]["deleted"] = older
    assert vanished_series.vanished(machine, seen, NOW) == {"docker_stats": {"deleted": older}}
    assert vanished_series.vanished(machine, {}, NOW) == {}


def test_a_container_does_not_subtract_its_hosts_arc() -> None:
    # 1 GB container, 300 MB in use, the host's 976 MB ARC visible.
    raw = "===RAM_KB===\n1000000 300000 100000\n===ZFS_ARC===\n999424000\n"
    sample = monitoring.parse_monitoring_output(raw)
    assert sample["ram_used_bytes"] == 300000 * 1024 and sample["ram_arc_bytes"] is None
    host = monitoring.parse_monitoring_output(
        "===RAM_KB===\n64000000 40000000 1000000\n===ZFS_ARC===\n20480000000\n"
    )
    assert host["ram_used_bytes"] == 40000000 * 1024 - 20480000000
    assert "/run/systemd/container" in monitoring.MONITORING_COMMAND


def test_finished_one_shot_containers_leave_the_stack_running() -> None:
    ps = [
        ('{"Names":"web","State":"running","Status":"Up 2 hours",'
         '"Labels":"com.docker.compose.project=dc,com.docker.compose.service=web"}'),
        ('{"Names":"migrate","State":"exited","Status":"Exited (0) 2 hours ago",'
         '"Labels":"com.docker.compose.project=dc,com.docker.compose.service=migrate"}'),
        ('{"Names":"crashed","State":"exited","Status":"Exited (1) 2 hours ago",'
         '"Labels":"com.docker.compose.project=dc,com.docker.compose.service=crashed"}'),
    ]
    raw = (
        "===DOCKER===\n@@PS\n" + "\n".join(ps)
        + "\n@@STATS\n@@NET\n@@STOPPED\n/migrate no\n/crashed unless-stopped\n@@EVENTS\n1\n"
    )
    sample = monitoring.parse_monitoring_output(raw)
    by_name = {c["name"]: c for c in sample["docker_containers"]}
    assert by_name["migrate"]["restart_policy"] == "no"
    assert "restart_policy" not in by_name["web"]
    states = [docker_overview.row_state(c) for c in sample["docker_containers"]]
    assert sorted(states) == ["completed", "exited", "running"]
    summary = docker_overview.stack_summary(
        [docker_overview.row_state(by_name[n]) for n in ("web", "migrate")]
    )
    assert summary["state"] == "running"
    assert "@@STOPPED" in monitoring.MONITORING_COMMAND


async def test_the_job_keeps_a_slow_machine_reachable(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.tasks import monitoring_jobs
    from tests.test_homelab_round import _add_machine

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _add_machine(db_session_factory, host_key_fingerprint="SHA256:" + "k" * 43)

    async def slow(*args: object, **kwargs: object) -> dict[str, Any]:
        raise CommandTimeoutError("did not finish in time (it was at DOCKER).", section="DOCKER")

    monkeypatch.setattr(monitoring_jobs, "gather_monitoring_sample", slow)
    for _ in range(3):
        await monitoring_jobs._sample_machine_monitoring(str(machine_id))
    async with db_session_factory() as db:
        machine = await db.get(Machine, machine_id)
        assert machine is not None and machine.health is not None
        assert machine.health["error_kind"] == "timeout"
        findings = machine_health.stored_findings(machine)
        assert findings[0].severity == "warning"


async def test_monitoring_sample_retries_once_after_a_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PostgreSQL broke a deadlock by ending this sample's transaction (seen
    on TimescaleDB at midnight UTC): it is taken once more, not reported."""
    from sqlalchemy.exc import DBAPIError

    from app.tasks import monitoring_jobs

    calls = 0

    async def flaky(machine_id: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise DBAPIError("INSERT ...", {}, Exception("deadlock detected"))
        return {"status": "ok"}

    async def no_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr(monitoring_jobs, "_take_monitoring_sample", flaky)
    monkeypatch.setattr("asyncio.sleep", no_sleep)
    assert await monitoring_jobs._sample_machine_monitoring("m1") == {"status": "ok"}
    assert calls == 2


async def test_monitoring_sample_other_database_errors_are_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy.exc import DBAPIError

    from app.tasks import monitoring_jobs

    calls = 0

    async def broken(machine_id: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        raise DBAPIError("INSERT ...", {}, Exception("disk full"))

    monkeypatch.setattr(monitoring_jobs, "_take_monitoring_sample", broken)
    with pytest.raises(DBAPIError):
        await monitoring_jobs._sample_machine_monitoring("m1")
    assert calls == 1
