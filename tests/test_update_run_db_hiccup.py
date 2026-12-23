"""An update run survives the database blinking while it follows the
update (`app.tasks.update_run_jobs._follow_update_run`): Docker restarting on
debcontrol's own host, a DNS hiccup. A failed live-output write is rolled
back and skipped instead of the next write dying on the broken transaction
(PendingRollbackError), and the run still ends with its real result."""

from __future__ import annotations

import socket
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.ssh import detached_updates
from app.tasks import update_run_jobs
from tests.test_homelab_round import _add_machine


def _dns_failure() -> OSError:
    return socket.gaierror(-3, "Temporary failure in name resolution")


async def _run(
    db_session_factory: Any,
    monkeypatch: Any,
    *,
    outputs: list[str],
    failing_commits: int,
) -> MachineUpdateRun:
    """Run one update whose follow reports `outputs` live; the first
    `failing_commits` commits made while following fail like a lost DB."""
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    monkeypatch.setattr(update_run_jobs, "_PROGRESS_COMMIT_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(update_run_jobs, "_DB_RETRY_DELAYS_SECONDS", (0.0,))
    machine_id = await _add_machine(db_session_factory, name="web1", ip_address="10.0.4.2")
    failing = {"left": 0}
    real_commit = AsyncSession.commit

    async def flaky_commit(self: AsyncSession) -> None:
        if failing["left"] > 0:
            failing["left"] -= 1
            raise _dns_failure()
        await real_commit(self)

    async def fake_start(*_args: Any, **_kwargs: Any) -> bool:
        return True

    async def fake_follow(*_args: Any, on_output: Any = None, **_kwargs: Any) -> Any:
        failing["left"] = failing_commits
        for text in outputs:
            await on_output(text)
        failing["left"] = 0
        return detached_updates.FollowResult("finished", 0, outputs[-1] if outputs else "ok")

    async def fake_packages(*_args: Any, **_kwargs: Any) -> dict[str, str]:
        return {}

    monkeypatch.setattr(AsyncSession, "commit", flaky_commit)
    monkeypatch.setattr(detached_updates, "start", fake_start)
    monkeypatch.setattr(detached_updates, "follow", fake_follow)
    monkeypatch.setattr(update_run_jobs, "capture_package_snapshot", fake_packages)
    async with db_session_factory() as db:
        run = MachineUpdateRun(machine_id=machine_id, strategy=UpgradeStrategy.UPGRADE)
        db.add(run)
        await db.commit()
        run_id = run.id
    await update_run_jobs._run_machine_update(str(run_id))
    async with db_session_factory() as db:
        stored: MachineUpdateRun | None = await db.get(MachineUpdateRun, run_id)
        assert stored is not None
        return stored


async def test_a_lost_live_output_write_does_not_break_the_run(
    db_session_factory: Any, monkeypatch: Any
) -> None:
    run = await _run(
        db_session_factory,
        monkeypatch,
        outputs=["Reading package lists", "Reading package lists\nDone"],
        failing_commits=1,
    )

    assert run.status == UpdateRunStatus.SUCCEEDED
    assert run.output is not None and "Done" in run.output


async def test_the_run_waits_for_the_database_after_the_last_write_failed(
    db_session_factory: Any, monkeypatch: Any
) -> None:
    run = await _run(
        db_session_factory, monkeypatch, outputs=["Reading package lists"], failing_commits=1
    )

    assert run.status == UpdateRunStatus.SUCCEEDED


async def test_a_database_that_stays_away_fails_the_task_for_the_stale_run_sweep(
    db_session_factory: Any, monkeypatch: Any
) -> None:
    async def never(*_args: Any, **_kwargs: Any) -> None:
        raise _dns_failure()

    monkeypatch.setattr(update_run_jobs, "_reload_after_db_loss", never)

    with pytest.raises(OSError, match="name resolution"):
        await _run(
            db_session_factory, monkeypatch, outputs=["Reading package lists"], failing_commits=1
        )


def test_connection_errors_cover_a_bare_dns_failure() -> None:
    assert isinstance(_dns_failure(), update_run_jobs.DB_CONNECTION_ERRORS)
