"""Background work of the Docker tab: running `DockerJob`s, reading a
machine's Docker for the pages, the file browser's reads and writes, and
the Git stacks' auto-sync.

**Jobs run detached on the machine** (`app.ssh.detached_jobs`): a task
starts the job's script and reads its log until it ends. When the task
stops first — the worker restarts, or the container being updated is one
debcontrol itself needs — the job carries on, and `reconcile_docker_jobs`
(every minute, and right after a worker starts) resumes reading it.

**One job at a time per machine.** A job only starts when no other job
runs on the same machine; the rest wait as "pending" and the next one
starts when the running one ends (`_start_next`). Two updates never
replace containers at the same time, a backup never runs while a stack
is being redeployed, and an "Update all" goes container by container.

**A job is claimed once.** Starting moves it from pending to running in
one statement under a lock on its machine's row; resuming takes it only
if its heartbeat is the one the sweep saw. The same job queued twice
runs once.

The same two-part shape as `app.tasks.common` describes: `async def _x()` does the
work and `@celery_app.task def x()` only `asyncio.run`s it. Sessions are
opened through `db_session.AsyncSessionLocal()` (fork safety).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import gzip
import logging
import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.docker import (
    DockerBackup,
    DockerJob,
    DockerJobKind,
    DockerJobStatus,
    DockerStack,
    StackSource,
)
from app.db.models.machine import Machine
from app.db.models.notification_rule import NotificationEventType
from app.services import (
    docker_acceptances,
    docker_backups,
    docker_daemon,
    docker_jobs,
    docker_scans,
    docker_stacks,
    docker_variables,
    self_host,
)
from app.services import docker_inventory_snapshot as inventory_snapshot
from app.services.docker_gate import evaluate as evaluate_gate
from app.services.docker_gate import normalize_gate
from app.services.image_versions import parse_image
from app.services.live_updates import KIND_DOCKER, publish_fleet_event, publish_machine_event
from app.services.notifications import notify
from app.services.update_policy import bump_target, normalize_policy, parse_version, within
from app.ssh import detached_jobs, docker_files, docker_images
from app.ssh import docker_daemon as docker_daemon_ssh
from app.ssh import docker_transfer as docker_transfer_ssh
from app.ssh.credentials import resolve_machine_credential
from app.ssh.docker_cli import (
    DOCKER_ACCESS_PROBE,
    DOCKER_NO_ACCESS_MARKER,
    NO_ACCESS_MESSAGE,
    DockerAccessError,
    DockerCommandError,
    is_image_id_valid,
    is_image_ref_valid,
    q,
    run_binary,
    run_script,
)
from app.ssh.docker_compose import (
    STACKS_DIR,
    build_read_file_command,
    build_remote_head_command,
    build_remove_script,
    build_stack_action_script,
    build_stack_restore_script,
    build_stack_up_script,
    build_write_file_script,
    parse_commit,
    parse_host_keys,
    parse_stack_images,
)
from app.ssh.docker_compose import failed_step as compose_failed_step
from app.ssh.docker_inventory import read_inventory
from app.ssh.docker_prune import (
    PruneOptions,
    build_prune_script,
    parse_reclaimed_bytes,
    parse_removed_counts,
)
from app.ssh.docker_resources import ResourceChange
from app.ssh.docker_resources import build_update_command as build_resources_command
from app.ssh.docker_scan import MAX_IMAGES as MAX_SCAN_IMAGES
from app.ssh.docker_scan import build_scan_script, parse_scan_output
from app.ssh.docker_update import (
    ContainerPlan,
    PullResult,
    build_create_payload,
    build_plan_command,
    build_pull_script,
    build_recreate_script,
    build_retag_command,
    parse_plan_output,
    parse_pull_output,
    parse_recreate_output,
    parse_ref_digests,
    plan_from_inspect,
)
from app.ssh.exceptions import HostKeyError, SSHConnectionError
from app.ssh.restic import (
    build_backup_script,
    build_check_script,
    build_forget_script,
    build_restore_script,
    build_restore_to_script,
    build_snapshots_script,
    build_verify_script,
    parse_backup_summary,
    parse_snapshots,
    parse_verify_output,
)
from app.ssh.restic import failed_step as restic_failed_step
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

AREA = "docker"

# The probe in front of every job script: in a job, no access is an error
# (exit 3), not the read-only "nothing to show" of `DOCKER_ACCESS_PROBE`.
_JOB_PROBE = DOCKER_ACCESS_PROBE.replace("exit 0", "exit 3")
# Cancelling a job signals its process group (`detached_jobs.build_stop_command`);
# a plain exit on SIGTERM lets the script's EXIT traps run (temporary files
# removed, stopped containers started again).
_STOP_TRAP = "trap 'exit 143' TERM HUP\n"

# How long each kind of job may run on the machine.
_TIMEOUTS: dict[str, int] = {
    DockerJobKind.CONTAINER_UPDATE: 45 * 60,
    DockerJobKind.CONTAINER_ROLLBACK: 20 * 60,
    DockerJobKind.STACK_ACTION: 30 * 60,
    DockerJobKind.STACK_DEPLOY: 45 * 60,
    DockerJobKind.STACK_CHECK: 15 * 60,
    DockerJobKind.IMAGE_SCAN: 2 * 60 * 60,
    DockerJobKind.IMAGE_PULL: 60 * 60,
    DockerJobKind.PRUNE: 60 * 60,
    DockerJobKind.BACKUP_RUN: 12 * 60 * 60,
    DockerJobKind.BACKUP_CHECK: 6 * 60 * 60,
    DockerJobKind.BACKUP_FORGET: 3 * 60 * 60,
    DockerJobKind.BACKUP_RESTORE: 12 * 60 * 60,
    DockerJobKind.BACKUP_VERIFY: 12 * 60 * 60,
    DockerJobKind.STACK_TRANSFER: 12 * 60 * 60,
    DockerJobKind.DAEMON_CONFIG: 5 * 60,
    DockerJobKind.DAEMON_RESTART: 10 * 60,
}
# Celery's kill switch, above the longest job.
_JOB_TASK_TIME_LIMIT = 12 * 60 * 60 + 30 * 60
_SHORT_TASK_TIME_LIMIT = 600

_HEARTBEAT_SECONDS = 20
_HEARTBEAT_STALE_SECONDS = 120
_PROGRESS_COMMIT_SECONDS = 2.0
# A pending job is nudged again at most this often, and given up after.
_KICK_AGAIN_SECONDS = 10 * 60
_PENDING_GIVE_UP = timedelta(hours=24)

RESUMED_NOTE = "[debcontrol] Reconnected after debcontrol restarted."


class _TryLaterError(Exception):
    """The job stays running; the next sweep comes back to it."""


class _JobFailedError(Exception):
    """The job ends as failed, with this message."""


class _NothingToDoError(Exception):
    """The job ends as skipped: there was nothing for it to do."""


class _NotUpdatableError(Exception):
    """The job ends as skipped: the container can't be updated by pulling
    (`note` says why: "pinned" or "local")."""

    def __init__(self, note: str, message: str) -> None:
        super().__init__(message)
        self.note = note


class _JobCancelledError(Exception):
    """The job ends as cancelled, on someone's request."""


@dataclass
class _Context:
    session: AsyncSession
    job: DockerJob
    machine: Machine
    secret: str | None
    connect_timeout: int
    result: dict[str, Any] = field(default_factory=dict)

    @property
    def params(self) -> dict[str, Any]:
        return dict(self.job.params or {})

    async def save(self) -> None:
        self.job.result = dict(self.result)
        await self.session.commit()

    async def short(self, script: str, *, run_seconds: int = 120) -> str:
        """Run a short Docker script; raises on no access or a failure."""
        output = await run_script(
            self.machine,
            self.secret,
            self.connect_timeout,
            script,
            run_timeout_seconds=run_seconds,
        )
        if output.exit_status != 0:
            raise DockerCommandError(output.output.strip()[-500:] or "The command failed.")
        return output.output


_GATE_MESSAGES = {
    "not_scanned": "the new image could not be scanned",
    "old_not_scanned": "the running image has no scan to compare with",
    "critical": "the new image has critical vulnerabilities",
    "high": "the new image has critical or high vulnerabilities",
    "worse": "the new image has more critical and high vulnerabilities than the running one",
}


def gate_message(gate: str, reason: str) -> str:
    return f"Stopped by the vulnerability gate ({gate}): {_GATE_MESSAGES.get(reason, reason)}."


def remote_id(job_id: uuid.UUID, phase: str) -> str:
    return str(uuid.uuid5(job_id, phase))


def _visible_output(text: str) -> str:
    """The job's output as stored and shown: the scanners' finding and
    package lines (thousands of them) are kept with the scan, not in the
    log."""
    return "\n".join(
        line for line in text.splitlines() if not line.startswith(("V\t", "P\t"))
    )


# --- Claiming, heartbeat, closing -------------------------------------------


async def _claim(session: AsyncSession, job: DockerJob) -> bool:
    """pending -> running, only when nothing else runs on the machine."""
    # Serializes claims for one machine (a no-op on SQLite in tests).
    await session.execute(
        select(Machine.id).where(Machine.id == job.machine_id).with_for_update()
    )
    busy = await session.execute(
        select(DockerJob.id)
        .where(
            DockerJob.machine_id == job.machine_id,
            DockerJob.status == DockerJobStatus.RUNNING,
            DockerJob.id != job.id,
        )
        .limit(1)
    )
    if busy.first() is not None:
        await session.rollback()
        return False
    now = datetime.now(UTC)
    claimed = await session.execute(
        update(DockerJob)
        .where(DockerJob.id == job.id, DockerJob.status == DockerJobStatus.PENDING)
        .values(status=DockerJobStatus.RUNNING, started_at=now, heartbeat_at=now)
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    return getattr(claimed, "rowcount", 0) == 1


@contextlib.asynccontextmanager
async def _heartbeat(job_id: uuid.UUID) -> AsyncGenerator[None]:
    async def beat() -> None:
        while True:
            await asyncio.sleep(_HEARTBEAT_SECONDS)
            try:
                async with db_session.AsyncSessionLocal() as beat_session:
                    await beat_session.execute(
                        update(DockerJob)
                        .where(DockerJob.id == job_id, DockerJob.status == DockerJobStatus.RUNNING)
                        .values(heartbeat_at=datetime.now(UTC))
                        .execution_options(synchronize_session=False)
                    )
                    await beat_session.commit()
            except Exception as exc:  # a missed beat must not stop the job
                logger.warning("Docker job %s heartbeat failed: %s", job_id, exc)

    task = asyncio.create_task(beat())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.wait({task})


async def _close(
    ctx: _Context, status: DockerJobStatus, error: str | None = None
) -> bool:
    """Record how the job ended — once. Returns False when someone else
    closed it first."""
    job = ctx.job
    closed = await ctx.session.execute(
        update(DockerJob)
        .where(DockerJob.id == job.id, DockerJob.status == DockerJobStatus.RUNNING)
        .values(
            status=status,
            error=error[:1024] if error else None,
            output=job.output,
            result=dict(ctx.result) or None,
            finished_at=datetime.now(UTC),
        )
        .execution_options(synchronize_session=False)
    )
    await ctx.session.commit()
    if getattr(closed, "rowcount", 0) != 1:
        return False
    await ctx.session.refresh(job)
    await _after_close(ctx, status)
    return True


async def _after_close(ctx: _Context, status: DockerJobStatus) -> None:
    job, machine, session = ctx.job, ctx.machine, ctx.session
    details = job.error or ""
    if job.kind == DockerJobKind.CONTAINER_UPDATE:
        event = {
            DockerJobStatus.SUCCEEDED: NotificationEventType.DOCKER_UPDATE_SUCCEEDED,
            DockerJobStatus.FAILED: NotificationEventType.DOCKER_UPDATE_FAILED,
            DockerJobStatus.BLOCKED: NotificationEventType.DOCKER_UPDATE_BLOCKED,
        }.get(status)
        if event is not None:
            await notify(
                session,
                event,
                machine=machine,
                context={"container": job.target, "details": details},
            )
    elif job.kind in (
        DockerJobKind.STACK_DEPLOY,
        DockerJobKind.STACK_ACTION,
        DockerJobKind.STACK_TRANSFER,
    ):
        if status in (DockerJobStatus.FAILED, DockerJobStatus.BLOCKED):
            await notify(
                session,
                NotificationEventType.DOCKER_STACK_FAILED,
                machine=machine,
                context={"stack": job.target, "details": details},
            )
    elif (
        job.kind in (DockerJobKind.BACKUP_RUN, DockerJobKind.BACKUP_VERIFY)
        and status == DockerJobStatus.FAILED
    ):
        await notify(
            session,
            NotificationEventType.DOCKER_BACKUP_FAILED,
            machine=machine,
            context={"backup": job.target, "details": details},
        )
    if job.kind in (
        DockerJobKind.CONTAINER_UPDATE,
        DockerJobKind.CONTAINER_ROLLBACK,
        DockerJobKind.STACK_ACTION,
        DockerJobKind.STACK_DEPLOY,
        DockerJobKind.PRUNE,
        DockerJobKind.BACKUP_RESTORE,
        DockerJobKind.IMAGE_PULL,
    ):
        # What runs changed: refresh the container list and image checks.
        from app.tasks import container_jobs, monitoring_jobs

        monitoring_jobs.sample_machine_monitoring.delay(str(machine.id))
        if status == DockerJobStatus.SUCCEEDED:
            container_jobs.check_machine_image_updates.delay(str(machine.id))
    await publish_machine_event(str(machine.id), KIND_DOCKER)
    await _start_next(session, machine.id)


async def _start_next(session: AsyncSession, machine_id: uuid.UUID) -> None:
    """Queue the machine's oldest pending job, if any."""
    result = await session.execute(
        select(DockerJob.id)
        .where(DockerJob.machine_id == machine_id, DockerJob.status == DockerJobStatus.PENDING)
        .order_by(DockerJob.created_at, DockerJob.id)
        .limit(1)
    )
    row = result.first()
    if row is not None:
        run_docker_job.delay(str(row[0]))


# --- Following one detached phase --------------------------------------------


async def _run_phase(
    ctx: _Context,
    phase: str,
    build: Callable[[], Awaitable[str]],
) -> tuple[int | None, str]:
    """Start the phase's script (unless this phase was started before —
    a resumed job) and read it to the end. Returns (exit status, output)."""
    job = ctx.job
    remote = remote_id(job.id, phase)
    timeout = _TIMEOUTS.get(job.kind, 30 * 60)
    if ctx.result.get("phase") != phase:
        # Asked to stop before this phase began: nothing of it has run.
        if await _cancel_requested(ctx):
            raise _JobCancelledError
        script = await build()
        await detached_jobs.start(
            ctx.machine, ctx.secret, AREA, remote, _STOP_TRAP + _JOB_PROBE + script,
            ctx.connect_timeout,
        )
        # Recorded after starting: a resumed job that finds this phase
        # follows it rather than starting it again.
        ctx.result["phase"] = phase
        ctx.result.setdefault("phases", []).append(phase)
        await ctx.save()
    earlier = job.output or ""
    last_commit = 0.0

    async def persist(text: str) -> None:
        nonlocal last_commit
        now = time.monotonic()
        if now - last_commit < _PROGRESS_COMMIT_SECONDS:
            return
        last_commit = now
        job.output = docker_jobs.truncate_output(earlier + _visible_output(text))
        await ctx.session.commit()

    started = job.started_at or datetime.now(UTC)
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    remaining = timeout - (datetime.now(UTC) - started).total_seconds()
    async def stop_requested() -> bool:
        return await _cancel_requested(ctx)

    followed = await detached_jobs.follow(
        ctx.machine,
        ctx.secret,
        AREA,
        remote,
        ctx.connect_timeout,
        max(remaining, 60),
        on_output=persist,
        stop_requested=(
            stop_requested if docker_jobs.phase_cancellable(job.kind, phase) else None
        ),
    )
    job.output = docker_jobs.truncate_output(earlier + _visible_output(followed.output))
    await ctx.session.commit()
    if followed.stopped and followed.state in ("finished", "lost", "missing"):
        raise _JobCancelledError
    if DOCKER_NO_ACCESS_MARKER in followed.output.splitlines()[:3]:
        raise DockerAccessError(NO_ACCESS_MESSAGE)
    if followed.state == "finished":
        if followed.exit_status == 3 and DOCKER_NO_ACCESS_MARKER in followed.output:
            raise DockerAccessError(NO_ACCESS_MESSAGE)
        return followed.exit_status, followed.output
    if followed.state == "timeout":
        raise _JobFailedError(
            f"The job did not finish within {timeout // 60} minutes. It may still be "
            "running on the machine."
        )
    if followed.state == "unreachable":
        if remaining > 0:
            raise _TryLaterError(followed.error or "unreachable")
        raise _JobFailedError(
            "The machine could not be reached to see how the job ended"
            + (f" ({followed.error})." if followed.error else ".")
        )
    if followed.state == "lost":
        raise _JobFailedError(
            "The job stopped on the machine before it finished (was the machine restarted?)."
        )
    raise _JobFailedError("The job's log on the machine is gone; how it ended is unknown.")


async def _cancel_requested(ctx: _Context) -> bool:
    requested = await ctx.session.scalar(
        select(DockerJob.cancel_requested_at).where(DockerJob.id == ctx.job.id)
    )
    return requested is not None


# --- Containers --------------------------------------------------------------


async def _inspect(
    ctx: _Context, name: str
) -> tuple[ContainerPlan, dict[str, Any], dict[str, Any]]:
    output = await ctx.short(build_plan_command(name))
    container, image = parse_plan_output(output)
    return plan_from_inspect(container, image, parse_ref_digests(output)), container, image


def _check_updatable(plan: ContainerPlan) -> None:
    """A container that can't be updated by pulling ends the job as skipped
    — that's how it was set up (a pinned digest, a local build), not a
    failure."""
    if plan.is_pinned:
        raise _NotUpdatableError(
            "pinned",
            "This container's image is pinned (by a digest or an image id), so it "
            "keeps exactly that image; change the pin in its definition to update it.",
        )
    if plan.is_local:
        raise _NotUpdatableError(
            "local",
            "This container's image was built on the machine, not pulled from a "
            "registry, so it can't be updated by pulling; rebuild it instead.",
        )


async def _job_container_update(ctx: _Context) -> None:
    name = ctx.job.target
    # Checked again when the job runs: the machine may have been recognised
    # as debcontrol's own host since the job was queued.
    await docker_jobs.check_container(ctx.session, ctx.machine, name)
    gate = normalize_gate(str(ctx.params.get("gate") or ""))
    # Only a scheduled update carries a policy (`app.services.update_policy`).
    policy = normalize_policy(str(ctx.params.get("policy") or ""))
    if ctx.result.get("phase") in (None, "pull"):

        async def build_pull() -> str:
            plan, _container, _image = await _inspect(ctx, name)
            _check_updatable(plan)
            scan_old = None
            if gate == "worse" and docker_scans.counts_of(
                await docker_scans.get_scan(ctx.session, ctx.machine.id, plan.image_id)
            ) is None:
                scan_old = plan.image_id
            # A container debcontrol recreates itself (not Compose's) moves
            # to the newest tag the policy allows, when there is one.
            target = None
            if policy != "any" and not plan.is_compose:
                try:
                    target = await bump_target(plan.ref, policy)
                except Exception:
                    logger.warning("Tag lookup for %s failed", plan.ref, exc_info=True)
            ctx.result.update(
                {
                    "ref": target or plan.ref,
                    "previous_image_id": plan.image_id,
                    "gate_policy": gate,
                }
            )
            if policy != "any":
                ctx.result["update_policy"] = policy
            if target:
                ctx.result["previous_ref"] = plan.ref
            return build_pull_script(
                target or plan.ref,
                current=plan.image_id,
                scan=gate != "off",
                scan_old=scan_old,
                versions=policy != "any",
            )

        status, output = await _run_phase(ctx, "pull", build_pull)
        pull = parse_pull_output(output)
        if pull.failed or status != 0:
            raise _JobFailedError("Pulling the image failed — see the output.")
        previous = str(ctx.result.get("previous_image_id") or "")
        ref = str(ctx.result.get("ref") or "")
        bumped = bool(ctx.result.get("previous_ref"))
        ctx.result["new_image_id"] = pull.new_id
        if not pull.new_id or not previous or pull.new_id == previous:
            ctx.result["note"] = "up_to_date"
            await _close(ctx, DockerJobStatus.SKIPPED)
            return
        if policy != "any" and not _policy_allows(ctx, policy, pull, bumped):
            # Like a stopped update: the tag points at what runs again. A
            # bumped tag is a different one, and the running one untouched.
            if not bumped:
                with contextlib.suppress(DockerCommandError, SSHConnectionError):
                    await ctx.short(build_retag_command(previous, ref))
            ctx.result["note"] = "policy"
            await _close(ctx, DockerJobStatus.SKIPPED, _policy_message(ctx, policy))
            return
        if gate != "off":
            found = parse_scan_output(output)
            counts = await docker_scans.store(
                ctx.session, ctx.machine.id, found, {ref: pull.new_id, previous: previous}
            )
            old_counts = counts.get(previous) or docker_scans.counts_of(
                await docker_scans.get_scan(ctx.session, ctx.machine.id, previous)
            )
            verdict = evaluate_gate(gate, counts.get(pull.new_id), old_counts)
            ctx.result["gate"] = verdict.as_dict()
            await ctx.save()
            if not verdict.allowed:
                # The tag points at what runs again: nothing deploys the
                # stopped image by accident.
                if not bumped:
                    with contextlib.suppress(DockerCommandError, SSHConnectionError):
                        await ctx.short(build_retag_command(previous, ref))
                await _close(ctx, DockerJobStatus.BLOCKED, gate_message(gate, verdict.reason))
                return

    async def build_recreate() -> str:
        plan, container, image = await _inspect(ctx, name)
        previous = str(ctx.result.get("previous_image_id") or plan.image_id)
        if plan.is_compose:
            return build_recreate_script(plan, previous_image_id=previous)
        payload, extra = build_create_payload(container, image)
        if ctx.result.get("previous_ref") and plan.ref == ctx.result.get("previous_ref"):
            # The tag bump: the same container on the newer tag.
            payload["Image"] = str(ctx.result.get("ref"))
        return build_recreate_script(
            plan, payload=payload, extra_networks=extra, previous_image_id=previous
        )

    status, output = await _run_phase(ctx, "recreate", build_recreate)
    await _finish_recreate(ctx, status, output)


def _policy_allows(ctx: _Context, policy: str, pull: PullResult, bumped: bool) -> bool:
    """The update policy's guard: the new image's declared version (or, for
    a tag bump without one, its tag) within the policy of the running
    one's (or its tag's)."""
    ref = str(ctx.result.get("ref") or "")
    old_ref = str(ctx.result.get("previous_ref") or ref)
    old = parse_version(pull.old_version) or _tag_version(old_ref)
    new = parse_version(pull.new_version) or (_tag_version(ref) if bumped else None)
    ctx.result["versions"] = {"old": pull.old_version, "new": pull.new_version}
    return within(policy, old, new)


def _tag_version(ref: str) -> tuple[int, ...] | None:
    parsed = parse_image(ref)
    return parse_version(parsed.tag) if parsed is not None else None


def _policy_message(ctx: _Context, policy: str) -> str:
    versions = dict(ctx.result.get("versions") or {})
    old, new = versions.get("old") or "?", versions.get("new") or "?"
    allowed = "the same major version" if policy == "minor" else "the same major.minor version"
    return (
        f"Not updated: the update policy allows only {allowed}, and the new image "
        f"declares version {new} (running {old}). An image that declares no version "
        "is not updated under a limited policy."
    )


async def _finish_recreate(ctx: _Context, status: int | None, output: str) -> None:
    outcome = parse_recreate_output(output)
    ctx.result["restored"] = outcome.restored
    if status == 0 and outcome.done:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    if outcome.restored:
        message = "The new container did not start or stay up; the previous one was put back."
    elif outcome.failed_step:
        message = f"The update failed at step \"{outcome.failed_step}\" — see the output."
    else:
        message = "The update failed — see the output."
    await _close(ctx, DockerJobStatus.FAILED, message)


async def _job_container_rollback(ctx: _Context) -> None:
    name = ctx.job.target
    target = str(ctx.params.get("image_id") or "")
    await docker_jobs.check_container(ctx.session, ctx.machine, name)
    if not is_image_id_valid(target):
        raise _JobFailedError("There is no previous image to roll back to.")

    async def build() -> str:
        plan, container, image = await _inspect(ctx, name)
        try:
            await ctx.short(f"$D image inspect --format '{{{{.Id}}}}' {q(target)}")
        except DockerCommandError as exc:
            raise _JobFailedError(
                "The previous image is no longer on the machine (was it cleaned up?)."
            ) from exc
        ctx.result.update(
            {"ref": plan.ref, "previous_image_id": plan.image_id, "new_image_id": target}
        )
        if plan.is_compose:
            return build_recreate_script(plan, retag_to=target, previous_image_id=plan.image_id)
        payload, extra = build_create_payload(container, image)
        # The update being undone moved the container to another tag (the
        # update policy's tag bump): back to the tag it had.
        back_to = str(ctx.params.get("ref") or "")
        if (
            back_to
            and back_to != plan.ref
            and is_image_ref_valid(back_to)
            and not is_image_id_valid(back_to)
            and "@" not in back_to
        ):
            ctx.result["previous_ref"] = plan.ref
            ctx.result["ref"] = back_to
            payload["Image"] = back_to
            plan = dataclasses.replace(plan, ref=back_to)
        return build_recreate_script(
            plan,
            payload=payload,
            extra_networks=extra,
            retag_to=target,
            previous_image_id=plan.image_id,
        )

    status, output = await _run_phase(ctx, "recreate", build)
    await _finish_recreate(ctx, status, output)


# --- Stacks -----------------------------------------------------------------


async def _stack(ctx: _Context) -> DockerStack:
    if ctx.job.ref_id is None:
        raise _JobFailedError("Stack not found.")
    stack = await ctx.session.get(DockerStack, ctx.job.ref_id)
    if stack is None or stack.machine_id != ctx.machine.id:
        raise _JobFailedError("The stack was deleted.")
    return stack


def _keep_host_keys(stack: DockerStack, output: str) -> None:
    """The repository host's keys seen on a first SSH connection: kept, and
    required from then on."""
    if not stack.git_known_hosts:
        keys = parse_host_keys(output)
        if keys:
            stack.git_known_hosts = keys


async def _job_stack_deploy(ctx: _Context) -> None:
    """Deploy a managed stack. Without a vulnerability gate one phase
    ("run") does it all. With one: "prepare" writes the files and pulls,
    "scan" scans the images that would newly run, then "up" starts them —
    or, when the gate stops it, "restore" puts the previous files and tags
    back and the job ends blocked."""
    stack = await _stack(ctx)
    await docker_jobs.check_project(ctx.session, ctx.machine, stack.name)
    shared = await docker_variables.resolve(ctx.session, stack)
    pull = bool(ctx.params.get("pull", True))
    commit = str(ctx.params.get("commit") or "")
    # Decided when the job starts, so a resumed job keeps to it.
    gate = normalize_gate(str(ctx.result.setdefault("gate_policy", stack.vulnerability_gate)))
    phase = ctx.result.get("phase")
    if gate == "off" or phase == "run":

        async def build_run() -> str:
            return docker_stacks.deploy_script(stack, shared=shared, pull=pull, commit=commit)

        status, output = await _run_phase(ctx, "run", build_run)
        await _finish_stack_deploy(ctx, stack, status, output, parse_commit(output), shared)
        return

    if phase in (None, "prepare"):

        async def build_prepare() -> str:
            return docker_stacks.deploy_script(
                stack, shared=shared, pull=pull, commit=commit, up=False, report_images=True
            )

        status, output = await _run_phase(ctx, "prepare", build_prepare)
        _keep_host_keys(stack, output)
        if status != 0 or "@@DC_PREPARED" not in output:
            await _finish_stack_deploy(ctx, stack, status, output, None, shared)
            return
        old, new = parse_stack_images(output)
        running = set(old.values())
        ctx.result.update(
            {
                "commit": parse_commit(output),
                "images_old": old,
                # Only what would newly run is judged: an image already
                # running is not what this deploy changes.
                "gate_images": {r: i for r, i in new.items() if i and i not in running},
            }
        )
        await ctx.save()
        phase = "prepare"

    gate_images = {str(k): str(v) for k, v in dict(ctx.result.get("gate_images") or {}).items()}
    old_images = {str(k): str(v) for k, v in dict(ctx.result.get("images_old") or {}).items()}
    if phase in ("prepare", "scan") and gate_images:
        blocked = await _stack_gate(ctx, gate, gate_images, old_images)
        if blocked:
            phase = "restore"
    if phase == "restore":
        await _restore_blocked_stack(ctx, stack, gate, gate_images, old_images)
        return

    async def build_up() -> str:
        return build_stack_up_script(
            docker_stacks.stack_files(stack, shared=shared, commit=commit),
            health=stack.auto_rollback,
            previous=docker_stacks.previous_files(stack) if stack.auto_rollback else None,
        )

    status, output = await _run_phase(ctx, "up", build_up)
    await _finish_stack_deploy(ctx, stack, status, output, ctx.result.get("commit"), shared)


async def _stack_gate(
    ctx: _Context, gate: str, images: dict[str, str], old_images: dict[str, str]
) -> bool:
    """Scan the stack's new images and judge them; True when the gate stops
    the deploy. Each image is compared with what its tag ran before."""
    if "stack_gate" in ctx.result:
        return not all(v.get("allowed") for v in dict(ctx.result["stack_gate"]).values())

    async def build_scan() -> str:
        return build_scan_script(list(images))

    _status, output = await _run_phase(ctx, "scan", build_scan)
    counts = await docker_scans.store(
        ctx.session, ctx.machine.id, parse_scan_output(output), images
    )
    verdicts: dict[str, dict[str, Any]] = {}
    for ref, image_id in images.items():
        old_id = old_images.get(ref, "")
        old_counts = (
            counts.get(old_id)
            or docker_scans.counts_of(
                await docker_scans.get_scan(ctx.session, ctx.machine.id, old_id)
            )
            if old_id
            else None
        )
        verdicts[ref] = evaluate_gate(gate, counts.get(image_id), old_counts).as_dict()
    ctx.result["stack_gate"] = verdicts
    await ctx.save()
    return not all(v["allowed"] for v in verdicts.values())


async def _restore_blocked_stack(
    ctx: _Context,
    stack: DockerStack,
    gate: str,
    images: dict[str, str],
    old_images: dict[str, str],
) -> None:
    verdicts = dict(ctx.result.get("stack_gate") or {})
    stopped = [ref for ref, v in verdicts.items() if not dict(v).get("allowed")]
    retag = {ref: old_images[ref] for ref in images if old_images.get(ref)}

    async def build_restore() -> str:
        return build_stack_restore_script(
            stack.name, stack.directory or "", docker_stacks.previous_files(stack), retag
        )

    await _run_phase(ctx, "restore", build_restore)
    reasons = "; ".join(
        f"{ref}: {_GATE_MESSAGES.get(str(dict(verdicts[ref]).get('reason')), '')}"
        for ref in stopped
    )
    message = f"Stopped by the vulnerability gate ({gate}): {reasons}."[:1000]
    stack.last_checked_at = datetime.now(UTC)
    stack.last_status = "blocked"
    stack.last_error = message
    await ctx.session.commit()
    await _close(ctx, DockerJobStatus.BLOCKED, message)


async def _finish_stack_deploy(
    ctx: _Context,
    stack: DockerStack,
    status: int | None,
    output: str,
    commit: str | None,
    shared: dict[str, str],
) -> None:
    _keep_host_keys(stack, output)
    if commit:
        ctx.result["commit"] = commit
    stack.last_checked_at = datetime.now(UTC)
    if status == 0 and "@@DC_DONE" in output:
        await docker_stacks.record_deployed(
            ctx.session, stack, shared=shared, commit=commit, deployed_by=ctx.job.started_by
        )
        stack.deployed_at = datetime.now(UTC)
        stack.last_status = "ok"
        stack.last_error = None
        ctx.result["commit"] = commit
        await ctx.session.commit()
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    step = compose_failed_step(output) or "deploy"
    rolled_back = "@@DC_ROLLED_BACK" in output
    ctx.result["rolled_back"] = rolled_back
    if rolled_back:
        message = (
            f'The new version did not come up (step "{step}"); '
            "the previous version was put back — see the output."
        )
    elif "@@DC_ROLLBACK_FAILED" in output:
        message = (
            f'The new version did not come up (step "{step}"), and putting the '
            "previous version back failed too — see the output."
        )
    else:
        message = f"The deployment failed at step \"{step}\" — see the output."
    stack.last_status = "failed"
    stack.last_error = message
    await ctx.session.commit()
    await _close(ctx, DockerJobStatus.FAILED, message)


async def _job_stack_check(ctx: _Context) -> None:
    """The check before a deploy: changes nothing on the machine."""
    stack = await _stack(ctx)
    shared = await docker_variables.resolve(ctx.session, stack)

    async def build() -> str:
        return docker_stacks.check_script(stack, shared)

    status, output = await _run_phase(ctx, "run", build)
    _keep_host_keys(stack, output)
    ctx.result["commit"] = parse_commit(output)
    await ctx.session.commit()
    if status == 0 and "@@DC_CHECK_OK" in output:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    step = compose_failed_step(output) or "check"
    message = f'The check failed at step "{step}" — see the output.'
    await _close(ctx, DockerJobStatus.FAILED, message)


async def _job_stack_action(ctx: _Context) -> None:
    params = ctx.params
    action = str(params.get("action") or "")
    if action != "start":
        await docker_jobs.check_project(ctx.session, ctx.machine, ctx.job.target)

    async def build() -> str:
        if action == "remove":
            stack = (
                await ctx.session.get(DockerStack, ctx.job.ref_id)
                if ctx.job.ref_id is not None
                else None
            )
            return build_remove_script(
                ctx.job.target,
                volumes=bool(params.get("volumes")),
                directory=(stack.directory or "") if stack is not None else "",
            )
        return build_stack_action_script(
            ctx.job.target,
            action,
            working_dir=str(params.get("working_dir") or ""),
            files=[str(f) for f in params.get("files") or []],
        )

    status, _output = await _run_phase(ctx, "run", build)
    if status == 0:
        if action == "remove" and ctx.job.ref_id is not None:
            stack = await ctx.session.get(DockerStack, ctx.job.ref_id)
            if stack is not None:
                await ctx.session.delete(stack)
                await ctx.session.commit()
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    await _close(ctx, DockerJobStatus.FAILED, f"docker compose exited with status {status}.")


# --- Images: scans and cleanup ----------------------------------------------


async def _refresh_scan_summary(ctx: _Context) -> None:
    """Which images the machine has and its containers use, to drop scans
    of images that are gone and summarize the rest. Best effort."""
    try:
        inventory = await read_inventory(
            ctx.machine, ctx.secret, ctx.connect_timeout, sections=("images", "inspect")
        )
    except (DockerCommandError, DockerAccessError, SSHConnectionError) as exc:
        logger.warning("Docker inventory after a scan failed for %s: %s", ctx.machine.name, exc)
        await docker_scans.summarize(ctx.session, ctx.machine, None)
        return
    present = {str(i.get("id")) for i in inventory.images if i.get("id")}
    in_use = {str(c.get("image_id")) for c in inventory.containers if c.get("image_id")}
    await docker_scans.forget_missing(ctx.session, ctx.machine.id, present)
    await docker_scans.summarize(ctx.session, ctx.machine, in_use)


async def _images_to_scan(ctx: _Context, scope: str) -> dict[str, str]:
    """{name to scan as: image id} for a scan by scope: the images the
    containers use ("in_use"), only those without a scan yet
    ("unscanned"), or every image on the machine ("all")."""
    inventory = await read_inventory(
        ctx.machine, ctx.secret, ctx.connect_timeout, sections=("images", "inspect")
    )
    existing = await docker_scans.scans_by_image(ctx.session, ctx.machine.id)
    chosen: dict[str, str] = {}
    for image in inventory.images:
        image_id = str(image.get("id") or "")
        if not image_id or image_id in chosen.values():
            continue
        if scope != "all" and not image.get("in_use"):
            continue
        if scope == "unscanned" and image_id in existing:
            continue
        chosen[str(image.get("ref") or image_id)] = image_id
    return dict(list(chosen.items())[:MAX_SCAN_IMAGES])


async def _images_of_refs(ctx: _Context, refs: list[str]) -> dict[str, str]:
    """{reference: image id} for the images the given references name on
    the machine (the selected containers' images)."""
    inventory = await read_inventory(
        ctx.machine, ctx.secret, ctx.connect_timeout, sections=("images", "inspect")
    )
    wanted = set(refs)
    chosen: dict[str, str] = {}
    for image in inventory.images:
        image_id = str(image.get("id") or "")
        ref = str(image.get("ref") or "")
        if image_id and ref in wanted and image_id not in chosen.values():
            chosen[ref] = image_id
    # A container started from an image that was re-tagged since names
    # it by the container's own image id.
    for container in inventory.containers:
        ref = str(container.get("image") or "")
        image_id = str(container.get("image_id") or "")
        if ref in wanted and ref not in chosen and image_id and image_id not in chosen.values():
            chosen[ref] = image_id
    return dict(list(chosen.items())[:MAX_SCAN_IMAGES])


async def _job_image_scan(ctx: _Context) -> None:
    images: dict[str, str] = {
        str(k): str(v) for k, v in dict(ctx.params.get("images") or {}).items()
    }
    scope = str(ctx.params.get("scope") or "")
    refs = [str(r) for r in ctx.params.get("refs") or []]

    async def build() -> str:
        if scope or refs:
            if scope:
                images.update(await _images_to_scan(ctx, scope))
            if refs:
                images.update(await _images_of_refs(ctx, refs))
            if not images:
                raise _NothingToDoError
        ctx.result["images"] = dict(images)
        return build_scan_script(list(images))

    try:
        _status, output = await _run_phase(ctx, "run", build)
    except _NothingToDoError:
        ctx.result["note"] = "nothing_to_scan"
        await _close(ctx, DockerJobStatus.SKIPPED)
        return
    images = {str(k): str(v) for k, v in dict(ctx.result.get("images") or images).items()}
    found = parse_scan_output(output)
    counts = await docker_scans.store(ctx.session, ctx.machine.id, found, images)
    await _refresh_scan_summary(ctx)
    scanned = sum(1 for c in counts.values() if c is not None)
    ctx.result.update({"scanned": scanned, "failed": len(counts) - scanned})
    await ctx.session.commit()
    if scanned == 0:
        errors = "; ".join(
            f"{name}: {message}" for r in found for name, message in r.errors.items()
        )
        await _close(ctx, DockerJobStatus.FAILED, errors[:1000] or "No image could be scanned.")
        return
    await _close(ctx, DockerJobStatus.SUCCEEDED)


async def _job_image_pull(ctx: _Context) -> None:
    ref = ctx.job.target

    async def build() -> str:
        return docker_images.build_pull_script(ref)

    status, output = await _run_phase(ctx, "run", build)
    image_id = docker_images.parse_pulled_id(output)
    if status == 0 and image_id:
        ctx.result["image_id"] = image_id
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        tail = " ".join(output.strip().splitlines()[-3:])[-300:]
        await _close(ctx, DockerJobStatus.FAILED, f"docker pull failed: {tail}" if tail else None)


async def _job_prune(ctx: _Context) -> None:
    options = PruneOptions.from_dict(ctx.params)

    async def build() -> str:
        return build_prune_script(options)

    status, output = await _run_phase(ctx, "run", build)
    ctx.result.update(
        {"reclaimed_bytes": parse_reclaimed_bytes(output), "removed": parse_removed_counts(output)}
    )
    if status == 0:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        await _close(ctx, DockerJobStatus.FAILED, "Part of the cleanup failed — see the output.")


# --- Backups ----------------------------------------------------------------


async def _backup(ctx: _Context) -> DockerBackup:
    if ctx.job.ref_id is None:
        raise _JobFailedError("Backup not found.")
    backup = await ctx.session.get(DockerBackup, ctx.job.ref_id)
    if backup is None or backup.machine_id != ctx.machine.id:
        raise _JobFailedError("The backup was deleted.")
    return backup


def _restic_error(output: str, default: str) -> str:
    step = restic_failed_step(output)
    tail = " ".join(output.strip().splitlines()[-3:])[-300:]
    if step == "pre":
        return f"The command before the backup failed: {tail}"
    return f"restic failed at step \"{step}\": {tail}" if step else default


async def _job_backup_run(ctx: _Context) -> None:
    backup = await _backup(ctx)

    async def build() -> str:
        if backup.stop_containers:
            await docker_jobs.check_volumes(ctx.session, ctx.machine, list(backup.volumes or []))
        config = docker_backups.config_for(backup, ctx.machine)
        return build_backup_script(
            config,
            stop_containers=backup.stop_containers,
            keep=docker_backups.keep_of(backup),
            hooks=docker_backups.hooks_of(backup),
        )

    status, output = await _run_phase(ctx, "run", build)
    now = datetime.now(UTC)
    summary = parse_backup_summary(output)
    if "@@DC_HOOK_FAILED post" in output:
        ctx.result["post_hook_failed"] = True
    backup.last_backup_at = now
    if status == 0 and summary.snapshot_id:
        backup.last_backup_status = "ok"
        backup.last_success_at = now
        backup.last_snapshot_id = summary.snapshot_id
        backup.last_backup_bytes = summary.bytes_added
        backup.last_error = None
        ctx.machine.docker_backup_ok_at = now
        ctx.result.update(
            {
                "snapshot_id": summary.snapshot_id,
                "bytes_added": summary.bytes_added,
                "bytes_processed": summary.bytes_processed,
                "files": summary.files,
            }
        )
        await ctx.session.commit()
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    message = _restic_error(output, "The backup failed — see the output.")
    backup.last_backup_status = "failed"
    backup.last_error = message[:1024]
    await ctx.session.commit()
    await _close(ctx, DockerJobStatus.FAILED, message)


async def _job_backup_check(ctx: _Context) -> None:
    backup = await _backup(ctx)
    percent = int(ctx.params.get("read_data_percent") or 0)

    async def build() -> str:
        return build_check_script(
            docker_backups.config_for(backup, ctx.machine), read_data_percent=percent
        )

    status, output = await _run_phase(ctx, "run", build)
    backup.last_check_at = datetime.now(UTC)
    backup.last_check_status = "ok" if status == 0 else "failed"
    await ctx.session.commit()
    if status == 0:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        await _close(
            ctx, DockerJobStatus.FAILED, _restic_error(output, "The repository check failed.")
        )


async def _job_backup_forget(ctx: _Context) -> None:
    backup = await _backup(ctx)

    async def build() -> str:
        return build_forget_script(
            docker_backups.config_for(backup, ctx.machine), keep=docker_backups.keep_of(backup)
        )

    status, output = await _run_phase(ctx, "run", build)
    if status == 0:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        await _close(ctx, DockerJobStatus.FAILED, _restic_error(output, "Pruning failed."))


async def _job_backup_restore(ctx: _Context) -> None:
    backup = await _backup(ctx)
    params = ctx.params
    volumes = [str(v) for v in params.get("volumes") or []]
    paths = [str(p) for p in params.get("paths") or []]

    async def build() -> str:
        if params.get("mode") == "to":
            volume = str(params.get("volume") or "")
            await docker_jobs.check_volumes(ctx.session, ctx.machine, [volume] if volume else [])
            return build_restore_to_script(
                docker_backups.config_for(backup, ctx.machine, volumes=[], paths=[]),
                str(params.get("snapshot") or ""),
                source=str(params.get("source") or "/"),
                volume=volume,
                path=str(params.get("path") or ""),
                delete=bool(params.get("delete")),
            )
        await docker_jobs.check_volumes(ctx.session, ctx.machine, volumes)
        config = docker_backups.config_for(backup, ctx.machine, volumes=volumes, paths=paths)
        return build_restore_script(
            config, str(params.get("snapshot") or ""), delete=bool(params.get("delete"))
        )

    status, output = await _run_phase(ctx, "run", build)
    if status == 0 and "@@DC_DONE" in output:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        await _close(ctx, DockerJobStatus.FAILED, _restic_error(output, "The restore failed."))


async def _job_backup_verify(ctx: _Context) -> None:
    """Test restore into a temporary volume (`restic.build_verify_script`)."""
    backup = await _backup(ctx)
    snapshot = str(ctx.params.get("snapshot") or "latest")

    async def build() -> str:
        return build_verify_script(docker_backups.config_for(backup, ctx.machine), snapshot)

    status, output = await _run_phase(ctx, "run", build)
    summary = parse_verify_output(output)
    details = summary.as_dict()
    ok = status == 0 and "@@DC_DONE" in output and summary.complete
    message = None
    if not ok:
        if status == 0 and "@@DC_DONE" in output:
            message = (
                f"The test restore brought back {summary.restored_files} of "
                f"{summary.expected_files} files"
                + (f", with {summary.errors} errors." if summary.errors else ".")
            )
        else:
            message = _restic_error(output, "The test restore failed — see the output.")
        details["error"] = message[:500]
    backup.last_verify_at = datetime.now(UTC)
    backup.last_verify_status = "ok" if ok else "failed"
    backup.last_verify_details = details
    ctx.result["verify"] = details
    await ctx.session.commit()
    if ok:
        await _close(ctx, DockerJobStatus.SUCCEEDED)
    else:
        await _close(ctx, DockerJobStatus.FAILED, message)


# --- Moving or cloning a stack to this machine --------------------------------

TRANSFER_INTERRUPTED = (
    "Interrupted when debcontrol restarted. Nothing is copied again on its own: check the "
    "source stack (start it again if it stays stopped), remove what arrived here, and start "
    "the move again."
)


async def _log(ctx: _Context, text: str) -> None:
    ctx.job.output = docker_jobs.truncate_output(f"{ctx.job.output or ''}{text}\n")
    await ctx.session.commit()


def _size(value: int) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


async def _checked(endpoint: docker_transfer_ssh.Endpoint, ctx: _Context, script: str) -> str:
    output = await run_script(
        endpoint.machine, endpoint.secret, ctx.connect_timeout, script, run_timeout_seconds=300
    )
    if output.exit_status != 0:
        raise DockerCommandError(
            f"On {endpoint.machine.name}: {output.output.strip()[-500:] or 'the command failed.'}"
        )
    return output.output


async def _source_after_transfer(
    ctx: _Context, source: docker_transfer_ssh.Endpoint, name: str, action: str
) -> None:
    where = source.machine.name
    try:
        await _checked(source, ctx, build_stack_action_script(name, action))
    except (DockerCommandError, DockerAccessError, SSHConnectionError) as exc:
        await _log(ctx, f"Could not {'start' if action == 'start' else 'take down'} {name} "
                   f"on {where}: {exc}")
        return
    if action == "start":
        await _log(ctx, f"Started {name} on {where} again.")
    else:
        await _log(
            ctx,
            f"Took {name} down on {where} (its volumes and files stay; "
            "delete the stack there once it runs here).",
        )


async def _job_stack_transfer(ctx: _Context) -> None:
    """Copy a stack from another machine: its volumes and the files it
    bind-mounts from its directory, then deploy it here. The source is
    stopped while its data is copied; a clone (or a failed move) starts it
    again, a move takes its containers down - its stack, volumes and files
    are never removed."""
    if ctx.result.get("phase"):
        raise _JobFailedError(TRANSFER_INTERRUPTED)
    ctx.result["phase"] = "prepare"
    await ctx.save()
    params = ctx.params
    mode = str(params.get("mode") or "copy")
    copy_data = bool(params.get("data", True))
    stack = await _stack(ctx)
    try:
        source_id = uuid.UUID(str(params["source_machine_id"]))
        source_stack_id = uuid.UUID(str(params["source_stack_id"]))
    except (KeyError, ValueError) as exc:
        raise _JobFailedError("The source stack is not known.") from exc
    source_machine = await ctx.session.get(Machine, source_id)
    source_stack = await ctx.session.get(DockerStack, source_stack_id)
    if source_machine is None or source_stack is None or not source_machine.host_key_fingerprint:
        raise _JobFailedError("The source machine or stack is gone.")
    if await docker_jobs.protected_project(ctx.session, source_machine) == stack.name:
        raise docker_jobs.ProtectedError
    source = docker_transfer_ssh.Endpoint(
        source_machine, await resolve_machine_credential(source_machine, ctx.session)
    )
    target = docker_transfer_ssh.Endpoint(ctx.machine, ctx.secret)
    name = stack.name
    git = stack.source == StackSource.GIT

    await _log(ctx, f"Reading {name} on {source_machine.name} ...")
    inventory = docker_transfer_ssh.parse_inventory(
        await _checked(source, ctx, docker_transfer_ssh.build_inventory_script(name)), name
    )
    source_dir = (
        await _checked(
            source, ctx, docker_transfer_ssh.source_dir_script(name, source_stack.directory or "")
        )
    ).strip()
    paths, outside = docker_transfer_ssh.bind_paths(inventory, source_dir, git=git)
    volumes = inventory.volumes if copy_data else []
    paths = paths if copy_data else []
    state = docker_transfer_ssh.parse_target_state(
        await _checked(
            target,
            ctx,
            docker_transfer_ssh.target_prepare_script(
                name, stack.directory or "", [v["name"] for v in volumes]
            ),
        )
    )
    ctx.result.update(
        {
            "mode": mode,
            "source_machine": source_machine.name,
            "volumes": [v["name"] for v in volumes],
            "paths": paths,
            "not_copied": outside[:50],
            "skipped_volumes": inventory.skipped_volumes,
        }
    )
    await ctx.save()
    if state.existing_volumes:
        raise _JobFailedError(
            "These volumes already exist on this machine; remove them or pick another machine: "
            + ", ".join(state.existing_volumes)
        )
    if state.dir_not_empty:
        raise _JobFailedError("The stack's directory on this machine already holds other files.")
    if paths and not state.directory:
        raise _JobFailedError("The stack's directory could not be created on this machine.")
    for path in outside:
        await _log(ctx, f"Not copied (outside the stack's directory): {path}")
    for skipped in inventory.skipped_volumes:
        await _log(ctx, f"Not copied (volume with driver options): {skipped['name']}")

    stopped = False
    failed = True
    try:
        if inventory.running and (volumes or paths or mode == "move"):
            await _log(ctx, f"Stopping {name} on {source_machine.name} ...")
            await _checked(source, ctx, build_stack_action_script(name, "stop"))
            stopped = True
        ctx.result["phase"] = "copy"
        await ctx.save()
        total = 0
        jobs: list[tuple[str, str, str]] = []
        for volume in volumes:
            create = docker_transfer_ssh.build_volume_create(volume["name"], volume["labels"])
            await _checked(target, ctx, create)
            jobs.append(
                (
                    f"volume {volume['name']}",
                    docker_transfer_ssh.source_volume_command(volume["name"]),
                    docker_transfer_ssh.target_volume_command(volume["name"]),
                )
            )
        if paths:
            jobs.append(
                (
                    "files from the stack's directory",
                    docker_transfer_ssh.source_paths_command(source_dir, paths),
                    docker_transfer_ssh.target_paths_command(state.directory),
                )
            )
        for label, src_command, dst_command in jobs:
            await _log(ctx, f"Copying {label} ...")

            async def progress(copied: int, label: str = label) -> None:
                ctx.result["copying"] = {"what": label, "bytes": copied}
                await ctx.save()

            try:
                copied = await docker_transfer_ssh.stream(
                    source,
                    target,
                    ctx.connect_timeout,
                    src_command,
                    dst_command,
                    progress=progress,
                    stop_requested=lambda: _cancel_requested(ctx),
                )
            except docker_transfer_ssh.TransferStoppedError as exc:
                raise _JobCancelledError from exc
            total += copied
            await _log(ctx, f"  {_size(copied)}")
        ctx.result["bytes"] = total
        ctx.result.pop("copying", None)
        failed = False
    finally:
        if stopped:
            # A clone, or a move that failed, runs on the source again. A
            # move takes its containers down: `docker compose stop` alone
            # would let a `restart: always` one come back with the next
            # reboot. Its volumes and files stay either way.
            await _source_after_transfer(
                ctx, source, name, "start" if failed or mode == "copy" else "down"
            )
    deploy = await queue_stack_deploy(ctx.session, stack, started_by=ctx.job.started_by or "")
    ctx.result["deploy_job_id"] = str(deploy.id) if deploy else None
    await _log(ctx, "Deploying the stack here (its own job).")
    await _close(ctx, DockerJobStatus.SUCCEEDED)


# --- Docker → Settings: daemon.json and a daemon restart --------------------


def _remember_daemon_json(machine: Machine, content: dict[str, Any]) -> None:
    """Keep the stored host check's view of daemon.json current, so the
    pages don't show differences that were just written away."""
    check = dict(machine.docker_host_check or {})
    if not check:
        return
    check["facts"] = {
        **(check.get("facts") or {}),
        "daemon_config": docker_daemon.managed_view(content),
    }
    machine.docker_host_check = check


async def _job_daemon_config(ctx: _Context) -> None:
    """Write the fleet's daemon.json keys into the machine's file
    (`app.services.docker_daemon`); Docker reads it at its next restart."""
    app_settings = await get_or_create_app_settings(ctx.session)
    config = dict(app_settings.docker_daemon_config or {})
    if not config:
        raise _JobFailedError("Docker → Settings manage no daemon.json keys.")
    read = await run_script(
        ctx.machine, ctx.secret, ctx.connect_timeout, docker_daemon_ssh.READ_SCRIPT
    )
    current = docker_daemon_ssh.parse_read(read.output)
    if current.error == "invalid":
        raise _JobFailedError(
            f"{docker_daemon_ssh.DAEMON_JSON} is not valid JSON; fix it by hand first."
        )
    if current.error:
        raise _JobFailedError(f"Could not read {docker_daemon_ssh.DAEMON_JSON}.")
    wanted = docker_daemon.merge(current.content, config)
    state = dict(ctx.machine.docker_daemon_state or {})
    if current.present and wanted == current.content:
        await _log(ctx, "daemon.json already has these settings; nothing written.")
        ctx.result["changed"] = False
        state.update({"hash": docker_daemon.config_hash(config), "error": None})
        ctx.machine.docker_daemon_state = state
        _remember_daemon_json(ctx.machine, current.content)
        await _close(ctx, DockerJobStatus.SKIPPED)
        return
    changed = sorted(
        d.field
        for d in docker_daemon.differences(config, docker_daemon.managed_view(current.content))
    )
    await _log(ctx, "Writing " + docker_daemon_ssh.DAEMON_JSON + ": " + ", ".join(changed))
    written = await run_script(
        ctx.machine,
        ctx.secret,
        ctx.connect_timeout,
        docker_daemon_ssh.WRITE_SCRIPT,
        stdin=docker_daemon_ssh.render(wanted),
    )
    await _log(ctx, written.output.strip()[-2000:])
    if written.exit_status != 0 or "@@WRITTEN" not in written.output:
        reason = {
            21: "dockerd refused the new settings — nothing was changed",
            22: "writing /etc/docker needs root (or a sudo rule)",
            23: "writing /etc/docker needs root (or a sudo rule)",
            24: "writing /etc/docker needs root (or a sudo rule)",
        }.get(written.exit_status or 0, "writing daemon.json failed")
        state["error"] = reason
        ctx.machine.docker_daemon_state = state
        raise _JobFailedError(reason[0].upper() + reason[1:] + ".")
    state.update(
        {
            "applied_at": datetime.now(UTC).isoformat(),
            "hash": docker_daemon.config_hash(config),
            "restart_pending": True,
            "validated": docker_daemon_ssh.validated(written.output),
            "error": None,
        }
    )
    ctx.machine.docker_daemon_state = state
    _remember_daemon_json(ctx.machine, wanted)
    ctx.result.update({"changed": True, "fields": changed, "validated": state["validated"]})
    await _close(ctx, DockerJobStatus.SUCCEEDED)


async def _job_daemon_restart(ctx: _Context) -> None:
    """Restart Docker so it reads daemon.json; put the backup back when it
    doesn't come up again."""
    if ctx.machine.id in (await self_host.find(ctx.session)).hosts:
        raise _JobFailedError(
            "debcontrol runs on this machine: restart Docker here by hand "
            "(sudo systemctl restart docker)."
        )
    await _log(ctx, "Restarting the Docker daemon…")
    output = await run_script(
        ctx.machine,
        ctx.secret,
        ctx.connect_timeout,
        docker_daemon_ssh.RESTART_SCRIPT,
        run_timeout_seconds=2 * docker_daemon_ssh.RESTART_WAIT_SECONDS + 60,
    )
    await _log(ctx, output.output.strip()[-2000:])
    outcome = docker_daemon_ssh.restart_outcome(output.output)
    state = dict(ctx.machine.docker_daemon_state or {})
    ctx.result["outcome"] = outcome
    if outcome == "up":
        state.update(
            {
                "restart_pending": False,
                "restarted_at": datetime.now(UTC).isoformat(),
                "error": None,
            }
        )
        ctx.machine.docker_daemon_state = state
        await _close(ctx, DockerJobStatus.SUCCEEDED)
        return
    state["error"] = {
        "restored": "Docker did not start with the new daemon.json; the previous file was put back",
        "no_root": "Restarting Docker needs root (or a sudo rule); nothing was restarted",
    }.get(outcome, "Docker did not come back after the restart")
    ctx.machine.docker_daemon_state = state
    raise _JobFailedError(state["error"] + ".")


_HANDLERS: dict[str, Callable[[_Context], Awaitable[None]]] = {
    DockerJobKind.CONTAINER_UPDATE: _job_container_update,
    DockerJobKind.CONTAINER_ROLLBACK: _job_container_rollback,
    DockerJobKind.STACK_DEPLOY: _job_stack_deploy,
    DockerJobKind.STACK_CHECK: _job_stack_check,
    DockerJobKind.STACK_ACTION: _job_stack_action,
    DockerJobKind.IMAGE_SCAN: _job_image_scan,
    DockerJobKind.PRUNE: _job_prune,
    DockerJobKind.IMAGE_PULL: _job_image_pull,
    DockerJobKind.BACKUP_RUN: _job_backup_run,
    DockerJobKind.BACKUP_CHECK: _job_backup_check,
    DockerJobKind.BACKUP_FORGET: _job_backup_forget,
    DockerJobKind.BACKUP_RESTORE: _job_backup_restore,
    DockerJobKind.BACKUP_VERIFY: _job_backup_verify,
    DockerJobKind.STACK_TRANSFER: _job_stack_transfer,
    DockerJobKind.DAEMON_CONFIG: _job_daemon_config,
    DockerJobKind.DAEMON_RESTART: _job_daemon_restart,
}


async def _execute(session: AsyncSession, job: DockerJob) -> None:
    app_settings = await get_or_create_app_settings(session)
    machine = await session.get(Machine, job.machine_id)
    ctx = _Context(
        session=session,
        job=job,
        machine=machine,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]  # checked below
        secret=None,
        connect_timeout=app_settings.ssh_connect_timeout,
        result=dict(job.result or {}),
    )
    if machine is None:
        return
    handler = _HANDLERS.get(job.kind)
    if handler is None:
        await _close(ctx, DockerJobStatus.FAILED, f"Unknown job kind {job.kind!r}.")
        return
    if not machine.host_key_fingerprint:
        await _close(ctx, DockerJobStatus.FAILED, "No pinned host key fingerprint yet.")
        return
    ctx.secret = await resolve_machine_credential(machine, session)
    job_id, job_kind = job.id, job.kind
    async with _heartbeat(job.id):
        try:
            await handler(ctx)
        except _TryLaterError:
            raise
        except _JobCancelledError:
            who = await ctx.session.scalar(
                select(DockerJob.cancel_requested_by).where(DockerJob.id == job.id)
            )
            await _close(ctx, DockerJobStatus.CANCELLED, f"Cancelled by {who or 'someone'}.")
        except _NotUpdatableError as exc:
            # The note says why, translated on the job's page.
            ctx.result["note"] = exc.note
            await _close(ctx, DockerJobStatus.SKIPPED)
        except docker_jobs.ProtectedError:
            await _close(ctx, DockerJobStatus.FAILED, docker_jobs.PROTECTED_MESSAGE)
        except (_JobFailedError, DockerCommandError, DockerAccessError, ValueError) as exc:
            await _close(ctx, DockerJobStatus.FAILED, str(exc) or type(exc).__name__)
        except HostKeyError as exc:
            await _close(ctx, DockerJobStatus.FAILED, str(exc))
        except (SSHConnectionError, TimeoutError, OSError) as exc:
            await _close(ctx, DockerJobStatus.FAILED, str(exc) or type(exc).__name__)
        except Exception:
            logger.exception("Docker job %s (%s) failed unexpectedly", job_id, job_kind)
            # A failed write leaves the transaction unusable: without this,
            # closing the job would fail too and leave it running for ever.
            await session.rollback()
            await session.refresh(job)
            await session.refresh(machine)
            await _close(ctx, DockerJobStatus.FAILED, "Unexpected error — see the worker log.")


async def _run_docker_job(job_id: str) -> None:
    async with db_session.AsyncSessionLocal() as session:
        job = await session.get(DockerJob, uuid.UUID(job_id))
        if job is None or job.status != DockerJobStatus.PENDING:
            return
        if not await _claim(session, job):
            return
        await session.refresh(job)
        machine = await session.get(Machine, job.machine_id)
        if machine is None:
            return
        await _execute(session, job)


async def _resume_docker_job(job_id: str, claimed_at: str | None = None) -> None:
    async with db_session.AsyncSessionLocal() as session:
        job = await session.get(DockerJob, uuid.UUID(job_id))
        if job is None or job.status != DockerJobStatus.RUNNING:
            return
        beat = job.heartbeat_at
        if beat is not None and beat.tzinfo is None:
            beat = beat.replace(tzinfo=UTC)
        if claimed_at is not None and (beat is None or beat != datetime.fromisoformat(claimed_at)):
            return
        taken = await session.execute(
            update(DockerJob)
            .where(
                DockerJob.id == job.id,
                DockerJob.status == DockerJobStatus.RUNNING,
                DockerJob.heartbeat_at == job.heartbeat_at,
            )
            .values(heartbeat_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        if getattr(taken, "rowcount", 0) != 1:
            return
        await session.refresh(job)
        if RESUMED_NOTE not in (job.output or "")[-500:]:
            job.output = docker_jobs.truncate_output(f"{job.output or ''}\n{RESUMED_NOTE}\n")
            await session.commit()
        await _execute(session, job)


@celery_app.task(name="app.tasks.docker_jobs.run_docker_job", time_limit=_JOB_TASK_TIME_LIMIT)
def run_docker_job(job_id: str) -> None:
    with contextlib.suppress(_TryLaterError):
        asyncio.run(_run_docker_job(job_id))


@celery_app.task(name="app.tasks.docker_jobs.resume_docker_job", time_limit=_JOB_TASK_TIME_LIMIT)
def resume_docker_job(job_id: str, claimed_at: str | None = None) -> None:
    with contextlib.suppress(_TryLaterError):
        asyncio.run(_resume_docker_job(job_id, claimed_at))


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def _reconcile_docker_jobs() -> dict[str, int]:
    """Every minute: resume running jobs nobody follows, start pending ones
    nobody started, give up on ones pending for a day."""
    now = datetime.now(UTC)
    counts = {"resumed": 0, "kicked": 0, "abandoned": 0}
    async with db_session.AsyncSessionLocal() as session:
        stale = now - timedelta(seconds=_HEARTBEAT_STALE_SECONDS)
        result = await session.execute(
            select(DockerJob).where(
                DockerJob.status == DockerJobStatus.RUNNING,
                (DockerJob.heartbeat_at.is_(None)) | (DockerJob.heartbeat_at < stale),
            )
        )
        for job in result.scalars().all():
            claimed = await session.execute(
                update(DockerJob)
                .where(
                    DockerJob.id == job.id,
                    DockerJob.status == DockerJobStatus.RUNNING,
                    DockerJob.heartbeat_at == job.heartbeat_at,
                )
                .values(heartbeat_at=now)
                .execution_options(synchronize_session=False)
            )
            await session.commit()
            if getattr(claimed, "rowcount", 0) == 1:
                resume_docker_job.delay(str(job.id), now.isoformat())
                counts["resumed"] += 1

        pending = await session.execute(
            select(DockerJob)
            .where(DockerJob.status == DockerJobStatus.PENDING)
            .order_by(DockerJob.created_at, DockerJob.id)
        )
        running = await session.execute(
            select(DockerJob.machine_id).where(DockerJob.status == DockerJobStatus.RUNNING)
        )
        busy = {row[0] for row in running.all()}
        seen: set[uuid.UUID] = set()
        for job in pending.scalars().all():
            created = _aware(job.created_at)
            if now - created > _PENDING_GIVE_UP:
                job.status = DockerJobStatus.FAILED
                job.error = "The job never started (the machine stayed busy or unreachable)."
                job.finished_at = now
                counts["abandoned"] += 1
                continue
            if job.machine_id in busy or job.machine_id in seen:
                continue
            seen.add(job.machine_id)
            kicked = str((job.result or {}).get("kicked_at") or "")
            if kicked and (now - _aware(datetime.fromisoformat(kicked))).total_seconds() < (
                _KICK_AGAIN_SECONDS
            ):
                continue
            if (now - created).total_seconds() < 60:
                continue
            job.result = {**(job.result or {}), "kicked_at": now.isoformat()}
            run_docker_job.delay(str(job.id))
            counts["kicked"] += 1
        await session.commit()
    return counts


@celery_app.task(name="app.tasks.docker_jobs.reconcile_docker_jobs")
def reconcile_docker_jobs() -> dict[str, int]:
    return asyncio.run(_reconcile_docker_jobs())


async def _purge_old_docker_jobs() -> int:
    async with db_session.AsyncSessionLocal() as session:
        return await docker_jobs.purge_old(session)


@celery_app.task(name="app.tasks.docker_jobs.purge_old_docker_jobs")
def purge_old_docker_jobs() -> int:
    return asyncio.run(_purge_old_docker_jobs())


# --- Reads for the pages -----------------------------------------------------


async def _machine_and_secret(
    session: AsyncSession, machine_id: str
) -> tuple[Machine, str | None, int]:
    app_settings = await get_or_create_app_settings(session)
    machine = await session.get(Machine, uuid.UUID(machine_id))
    if machine is None:
        raise DockerCommandError("Machine not found.")
    if not machine.host_key_fingerprint:
        raise DockerCommandError("No pinned host key fingerprint yet.")
    secret = await resolve_machine_credential(machine, session)
    return machine, secret, app_settings.ssh_connect_timeout


def _error(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, DockerAccessError):
        return {"ok": False, "error": NO_ACCESS_MESSAGE, "no_access": True}
    return {"ok": False, "error": str(exc) or type(exc).__name__}


_READ_ERRORS = (DockerCommandError, DockerAccessError, SSHConnectionError, TimeoutError, OSError)


async def _docker_inventory(machine_id: str, sections: list[str]) -> dict[str, Any]:
    """The machine's containers, images, volumes, networks and Compose
    projects, read live (`app.ssh.docker_inventory`)."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            inventory = await read_inventory(machine, secret, timeout, sections=tuple(sections))
        except _READ_ERRORS as exc:
            return _error(exc)
        if "images" in sections and "inspect" in sections:
            present = {str(i.get("id")) for i in inventory.images if i.get("id")}
            in_use = {str(c.get("image_id")) for c in inventory.containers if c.get("image_id")}
            await docker_scans.forget_missing(session, machine.id, present)
            await docker_scans.summarize(session, machine, in_use)
        result = inventory.as_dict()
        inventory_snapshot.store(machine, result, tuple(sections))
        await session.commit()
        return {"ok": True, "inventory": result}


async def _refresh_docker_inventory(machine_id: str) -> dict[str, Any]:
    """Read the machine's images, volumes, networks and Compose projects for
    the fleet-wide Docker pages (`app.services.docker_inventory_snapshot`),
    then ring the fleet's live channel so open pages show them."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            inventory = await read_inventory(
                machine, secret, timeout, sections=inventory_snapshot.SECTIONS
            )
        except _READ_ERRORS as exc:
            return _error(exc)
        changed = inventory_snapshot.store(
            machine, inventory.as_dict(), inventory_snapshot.SECTIONS
        )
        await session.commit()
    if changed:
        await publish_fleet_event(KIND_DOCKER)
    return {"ok": True, "changed": changed}


@celery_app.task(
    name="app.tasks.docker_jobs.refresh_docker_inventory", time_limit=_SHORT_TASK_TIME_LIMIT
)
def refresh_docker_inventory(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_refresh_docker_inventory(machine_id))


@celery_app.task(name="app.tasks.docker_jobs.docker_inventory", time_limit=_SHORT_TASK_TIME_LIMIT)
def docker_inventory(machine_id: str, sections: list[str]) -> dict[str, Any]:
    return asyncio.run(_docker_inventory(machine_id, sections))


async def _docker_compose_file(machine_id: str, path: str) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        try:
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            output = await run_script(machine, secret, timeout, build_read_file_command(path))
        except _READ_ERRORS as exc:
            return _error(exc)
    if output.exit_status != 0:
        return {"ok": False, "error": output.output.strip()[-300:] or "Could not read the file."}
    return {"ok": True, "content": output.output}


@celery_app.task(
    name="app.tasks.docker_jobs.docker_compose_file", time_limit=_SHORT_TASK_TIME_LIMIT
)
def docker_compose_file(machine_id: str, path: str) -> dict[str, Any]:
    return asyncio.run(_docker_compose_file(machine_id, path))


async def _docker_write_compose_file(
    machine_id: str, project: str, path: str, content: str, working_dir: str, files: list[str]
) -> dict[str, Any]:
    """Replace one compose file of a project found on the machine
    (`build_write_file_script`); the old text comes back when `docker
    compose config` rejects the new one."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            script = build_write_file_script(project, path, working_dir=working_dir, files=files)
            output = await run_script(
                machine, secret, timeout, script, run_timeout_seconds=120, stdin=content
            )
        except _READ_ERRORS as exc:
            return _error(exc)
    if output.exit_status == 0 and "@@DC_DONE" in output.output:
        return {"ok": True}
    step = compose_failed_step(output.output) or "write"
    lines = [
        line for line in output.output.strip().splitlines() if not line.startswith("@@DC_")
    ]
    return {"ok": False, "step": step, "error": " ".join(lines[-5:])[-600:]}


@celery_app.task(
    name="app.tasks.docker_jobs.docker_write_compose_file", time_limit=_SHORT_TASK_TIME_LIMIT
)
def docker_write_compose_file(
    machine_id: str, project: str, path: str, content: str, working_dir: str, files: list[str]
) -> dict[str, Any]:
    return asyncio.run(
        _docker_write_compose_file(machine_id, project, path, content, working_dir, files)
    )


async def _docker_image_op(
    machine_id: str, op: str, image: str, target: str = ""
) -> dict[str, Any]:
    """One quick image operation (`app.ssh.docker_images`): `details`
    (layers and inspect), `remove` (never forced) or `tag`."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            if op == "details":
                command = docker_images.build_details_command(image)
            elif op == "remove":
                command = docker_images.build_remove_command(image)
            elif op == "tag":
                command = docker_images.build_tag_command(image, target)
            else:
                return {"ok": False, "error": f"Unknown operation {op!r}."}
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            output = await run_script(machine, secret, timeout, command)
        except _READ_ERRORS as exc:
            return _error(exc)
    if output.exit_status != 0:
        return {"ok": False, "error": output.output.strip()[-400:] or "The command failed."}
    if op == "details":
        details = docker_images.parse_details(output.output)
        if details is None:
            return {"ok": False, "error": "The image could not be read."}
        return {"ok": True, "details": details.as_dict()}
    if op == "remove":
        from app.tasks import monitoring_jobs

        monitoring_jobs.sample_machine_monitoring.delay(machine_id)
    return {"ok": True, "output": output.output.strip()[-1000:]}


@celery_app.task(name="app.tasks.docker_jobs.docker_image_op", time_limit=_SHORT_TASK_TIME_LIMIT)
def docker_image_op(machine_id: str, op: str, image: str, target: str = "") -> dict[str, Any]:
    return asyncio.run(_docker_image_op(machine_id, op, image, target))


async def _docker_container_resources(
    machine_id: str, container: str, change: dict[str, Any]
) -> dict[str, Any]:
    """`docker update` of one container's memory, CPU and restart policy
    (`app.ssh.docker_resources`), then a fresh monitoring sample."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            command = build_resources_command(container, ResourceChange.from_dict(change))
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            output = await run_script(machine, secret, timeout, command)
        except _READ_ERRORS as exc:
            return _error(exc)
    if output.exit_status != 0:
        return {"ok": False, "error": output.output.strip()[-400:] or "docker update failed."}
    from app.tasks import monitoring_jobs

    monitoring_jobs.sample_machine_monitoring.delay(machine_id)
    return {"ok": True}


@celery_app.task(
    name="app.tasks.docker_jobs.docker_container_resources", time_limit=_SHORT_TASK_TIME_LIMIT
)
def docker_container_resources(
    machine_id: str, container: str, change: dict[str, Any]
) -> dict[str, Any]:
    return asyncio.run(_docker_container_resources(machine_id, container, change))


async def _docker_backup_snapshots(backup_id: str) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        backup = await session.get(DockerBackup, uuid.UUID(backup_id))
        if backup is None:
            return {"ok": False, "error": "Backup not found."}
        try:
            machine, secret, timeout = await _machine_and_secret(session, str(backup.machine_id))
            script = build_snapshots_script(
                docker_backups.config_for(backup, machine), all_snapshots=backup.all_snapshots
            )
            output = await run_script(machine, secret, timeout, script, run_timeout_seconds=300)
        except _READ_ERRORS as exc:
            return _error(exc)
    if output.exit_status != 0:
        tail = output.output.strip().splitlines()[-3:]
        return {"ok": False, "error": " ".join(tail)[-400:] or "restic failed."}
    return {"ok": True, "snapshots": parse_snapshots(output.output)}


@celery_app.task(
    name="app.tasks.docker_jobs.docker_backup_snapshots", time_limit=_SHORT_TASK_TIME_LIMIT
)
def docker_backup_snapshots(backup_id: str) -> dict[str, Any]:
    return asyncio.run(_docker_backup_snapshots(backup_id))


# --- File browser -------------------------------------------------------------


async def _docker_files(
    machine_id: str,
    op: str,
    kind: str,
    name: str,
    path: str,
    data_b64: str = "",
    filename: str = "",
    expect_sha256: str = "",
) -> dict[str, Any]:
    """One file-browser operation on a container or a volume
    (`app.ssh.docker_files`): list, read (to edit), download, write,
    unpack (several files at once), archive (a folder), mkdir, delete.

    `expect_sha256` (write): the file must still be what the editor
    opened, or nothing is written (`"error": "changed"`)."""
    async with db_session.AsyncSessionLocal() as session:
        try:
            machine, secret, timeout = await _machine_and_secret(session, machine_id)
            target = docker_files.Target(kind, name)  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
            return await _files_op(
                machine, secret, timeout, target, op, path, data_b64, filename, expect_sha256
            )
        except _READ_ERRORS as exc:
            return _error(exc)


async def _files_op(
    machine: Machine,
    secret: str | None,
    timeout: int,  # noqa: ASYNC109 - the SSH connect timeout, not a deadline
    target: docker_files.Target,
    op: str,
    path: str,
    data_b64: str,
    filename: str,
    expect_sha256: str = "",
) -> dict[str, Any]:
    if op == "list":
        output = await run_script(
            machine, secret, timeout, docker_files.build_list_command(target, path)
        )
        entries = docker_files.parse_listing(output.output)
        if entries is None:
            return {"ok": False, "error": "No such directory.", "missing": True}
        if output.exit_status not in (0, None) and not entries:
            return {"ok": False, "error": output.output.strip()[-300:] or "Could not list."}
        return {"ok": True, "entries": entries, "path": docker_files.normalize_path(path)}
    if op in ("read", "download"):
        limit = docker_files.MAX_EDIT_BYTES if op == "read" else docker_files.MAX_DOWNLOAD_BYTES
        status, stdout, stderr = await run_binary(
            machine, secret, timeout, docker_files.build_read_command(target, path, limit + 4096),
            run_timeout_seconds=300,
        )
        found = docker_files.first_file(stdout)
        if found is None:
            if len(stdout) > limit:
                return {"ok": False, "error": "too_large"}
            return {"ok": False, "error": stderr.strip()[-300:] or "Not a readable file."}
        if len(found.content) > limit:
            return {"ok": False, "error": "too_large"}
        return {
            "ok": True,
            "name": found.name,
            "mode": found.mode,
            "uid": found.uid,
            "gid": found.gid,
            "size": len(found.content),
            "sha256": docker_files.content_sha256(found.content),
            "data_b64": base64.b64encode(found.content).decode(),
            "status": status,
        }
    if op == "archive":
        return await _files_archive(machine, secret, timeout, target, path)
    if op == "unpack":
        return await _files_unpack(machine, secret, timeout, target, path, data_b64)
    if op == "write":
        return await _files_write(
            machine, secret, timeout, target, path, data_b64, filename, expect_sha256
        )
    if op in ("delete", "mkdir"):
        command = (
            docker_files.build_delete_command(target, path)
            if op == "delete"
            else docker_files.build_mkdir_command(target, path)
        )
        output = await run_script(machine, secret, timeout, command)
        if "@@DC_DONE" not in output.output:
            return {"ok": False, "error": output.output.strip()[-300:] or "The change failed."}
        return {"ok": True}
    return {"ok": False, "error": f"Unknown operation {op!r}."}


async def _files_archive(
    machine: Machine,
    secret: str | None,
    timeout: int,  # noqa: ASYNC109 - the SSH connect timeout, not a deadline
    target: docker_files.Target,
    path: str,
) -> dict[str, Any]:
    """A folder as a .tar.gz, base64-encoded."""
    limit = docker_files.MAX_DOWNLOAD_BYTES
    _status, stdout, stderr = await run_binary(
        machine, secret, timeout, docker_files.build_read_command(target, path, limit),
        run_timeout_seconds=300,
    )
    if len(stdout) > limit:
        return {"ok": False, "error": "too_large"}
    if not docker_files.is_tar_stream(stdout):
        return {"ok": False, "error": stderr.strip()[-300:] or "Not a readable folder."}
    packed = gzip.compress(stdout, compresslevel=6, mtime=0)
    return {"ok": True, "size": len(packed), "data_b64": base64.b64encode(packed).decode()}


async def _files_unpack(
    machine: Machine,
    secret: str | None,
    timeout: int,  # noqa: ASYNC109 - the SSH connect timeout, not a deadline
    target: docker_files.Target,
    path: str,
    data_b64: str,
) -> dict[str, Any]:
    """Several files (`docker_files.build_upload_tar`) into folder `path`."""
    tar = base64.b64decode(data_b64.encode(), validate=True)
    if len(tar) > docker_files.MAX_UPLOAD_BYTES + docker_files.MAX_UPLOAD_FILES * 2048:
        return {"ok": False, "error": "too_large"}
    count = docker_files.check_upload_tar(tar)
    status, _stdout, stderr = await run_binary(
        machine, secret, timeout, docker_files.build_write_command(target, path),
        stdin=tar, run_timeout_seconds=300,
    )
    if status != 0:
        return {"ok": False, "error": stderr.strip()[-300:] or "Could not write the files."}
    return {"ok": True, "files": count}


async def _files_write(
    machine: Machine,
    secret: str | None,
    timeout: int,  # noqa: ASYNC109 - the SSH connect timeout, not a deadline
    target: docker_files.Target,
    path: str,
    data_b64: str,
    filename: str,
    expect_sha256: str,
) -> dict[str, Any]:
    """One file written; an existing one keeps its owner and mode."""
    content = base64.b64decode(data_b64.encode(), validate=True)
    if len(content) > docker_files.MAX_UPLOAD_BYTES:
        return {"ok": False, "error": "too_large"}
    normalized = docker_files.normalize_path(path)
    directory, base = normalized.rsplit("/", 1)
    base = filename or base
    mode, uid, gid = 0o644, 0, 0
    file_path = (directory or "") + "/" + base
    owner: tuple[int, int, int] | None
    if expect_sha256:
        # Saved from the editor: only over the version it opened.
        limit = docker_files.MAX_EDIT_BYTES
        _status, current, _stderr = await run_binary(
            machine, secret, timeout,
            docker_files.build_read_command(target, file_path, limit + 4096),
        )
        found = docker_files.first_file(current)
        if found is None or docker_files.content_sha256(found.content) != expect_sha256:
            return {"ok": False, "error": "changed"}
        owner = (found.mode, found.uid, found.gid)
    else:
        # A file being replaced keeps its owner and mode.
        _status, head, _stderr = await run_binary(
            machine,
            secret,
            timeout,
            docker_files.build_read_command(target, file_path, docker_files.HEADER_BYTES - 1),
        )
        owner = docker_files.first_member_owner(head)
    if owner is not None:
        mode, uid, gid = owner
    tar = docker_files.build_tar(base, content, mode=mode, uid=uid, gid=gid)
    status, _stdout, stderr = await run_binary(
        machine, secret, timeout, docker_files.build_write_command(target, directory or "/"),
        stdin=tar, run_timeout_seconds=300,
    )
    if status != 0:
        return {"ok": False, "error": stderr.strip()[-300:] or "Could not write the file."}
    return {"ok": True}


@celery_app.task(name="app.tasks.docker_jobs.docker_files", time_limit=_SHORT_TASK_TIME_LIMIT)
def docker_files_task(
    machine_id: str,
    op: str,
    kind: str,
    name: str,
    path: str,
    data_b64: str = "",
    filename: str = "",
    expect_sha256: str = "",
) -> dict[str, Any]:
    return asyncio.run(
        _docker_files(machine_id, op, kind, name, path, data_b64, filename, expect_sha256)
    )


# --- Git stacks: auto-sync -----------------------------------------------------


async def queue_stack_deploy(
    session: AsyncSession,
    stack: DockerStack,
    *,
    started_by: str,
    pull: bool = True,
) -> DockerJob | None:
    """Create and queue a deploy job for `stack` unless one is already
    waiting or running. Commits."""
    if await docker_jobs.active_job(
        session, stack.machine_id, DockerJobKind.STACK_DEPLOY, stack.name
    ):
        return None
    job = DockerJob(
        machine_id=stack.machine_id,
        kind=DockerJobKind.STACK_DEPLOY,
        target=stack.name,
        params={"pull": pull},
        started_by=started_by,
        ref_id=stack.id,
    )
    session.add(job)
    await session.commit()
    run_docker_job.delay(str(job.id))
    return job


async def _last_deploy_stopped_at(session: AsyncSession, stack: DockerStack, commit: str) -> bool:
    """Whether the stack's newest deploy job ended failed or blocked at
    `commit`."""
    job = (
        await session.execute(
            select(DockerJob)
            .where(
                DockerJob.machine_id == stack.machine_id,
                DockerJob.ref_id == stack.id,
                DockerJob.kind == DockerJobKind.STACK_DEPLOY,
            )
            .order_by(DockerJob.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return (
        job is not None
        and job.status in (DockerJobStatus.FAILED, DockerJobStatus.BLOCKED)
        and dict(job.result or {}).get("commit") == commit
    )


async def _sync_git_stack(stack_id: str, *, started_by: str) -> dict[str, Any]:
    """Deploy a Git stack when its branch has a commit that is not deployed
    (the auto-sync poll; a webhook deploys without asking)."""
    async with db_session.AsyncSessionLocal() as session:
        stack = await session.get(DockerStack, uuid.UUID(stack_id))
        if stack is None or stack.source != StackSource.GIT:
            return {"ok": False, "error": "Not a Git stack."}
        try:
            machine, secret, timeout = await _machine_and_secret(session, str(stack.machine_id))
            output = await run_script(
                machine,
                secret,
                timeout,
                build_remote_head_command(docker_stacks.git_source(stack)),
                run_timeout_seconds=120,
            )
        except _READ_ERRORS as exc:
            stack.last_checked_at = datetime.now(UTC)
            await session.commit()
            return _error(exc)
        head = parse_commit(output.output)
        _keep_host_keys(stack, output.output)
        stack.last_checked_at = datetime.now(UTC)
        await session.commit()
        if head is None:
            return {"ok": False, "error": output.output.strip()[-300:] or "No such branch."}
        shared = await docker_variables.resolve(session, stack)
        if head == stack.deployed_commit and not docker_stacks.is_changed(stack, shared):
            return {"ok": True, "deployed": False, "commit": head}
        if await _last_deploy_stopped_at(session, stack, head):
            # Failed, rolled back or stopped by the gate at this very commit:
            # not tried again every few minutes (a new commit, or a deploy
            # by hand, is).
            return {"ok": True, "deployed": False, "commit": head}
        try:
            await docker_jobs.check_project(session, machine, stack.name)
        except docker_jobs.ProtectedError:
            return {"ok": False, "error": docker_jobs.PROTECTED_MESSAGE}
        job = await queue_stack_deploy(session, stack, started_by=started_by)
        return {"ok": True, "deployed": job is not None, "commit": head}


@celery_app.task(name="app.tasks.docker_jobs.sync_git_stack", time_limit=_SHORT_TASK_TIME_LIMIT)
def sync_git_stack(stack_id: str, started_by: str = "Git auto-sync (automatic)") -> dict[str, Any]:
    return asyncio.run(_sync_git_stack(stack_id, started_by=started_by))


async def _poll_git_stacks() -> int:
    """Every few minutes: one `sync_git_stack` per Git stack with auto-sync
    on, never awaited inline."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(DockerStack.id)
            .join(Machine, Machine.id == DockerStack.machine_id)
            .where(
                DockerStack.source == StackSource.GIT,
                DockerStack.auto_sync.is_(True),
                Machine.is_active,
            )
        )
        ids = [row[0] for row in result.all()]
    for stack_id in ids:
        sync_git_stack.delay(str(stack_id))
    return len(ids)


@celery_app.task(name="app.tasks.docker_jobs.poll_git_stacks")
def poll_git_stacks() -> int:
    return asyncio.run(_poll_git_stacks())


# --- Accepted vulnerabilities ------------------------------------------------


async def _recompute_vulnerability_acceptances(vuln_ids: list[str]) -> int:
    """After a vulnerability was accepted or an acceptance revoked: the
    counts of every scan holding it, and those machines' summaries
    (`app.services.docker_acceptances.recompute`)."""
    async with db_session.AsyncSessionLocal() as session:
        changed = await docker_acceptances.recompute(session, {str(v) for v in vuln_ids})
        await session.commit()
    return changed


@celery_app.task(name="app.tasks.docker_jobs.recompute_vulnerability_acceptances")
def recompute_vulnerability_acceptances(vuln_ids: list[str]) -> int:
    return asyncio.run(_recompute_vulnerability_acceptances(vuln_ids))


async def _expire_vulnerability_acceptances() -> int:
    """Hourly: acceptances past their date are removed and their
    vulnerabilities counted again."""
    async with db_session.AsyncSessionLocal() as session:
        expired = await docker_acceptances.expire(session)
        await session.commit()
    return expired


@celery_app.task(name="app.tasks.docker_jobs.expire_vulnerability_acceptances")
def expire_vulnerability_acceptances() -> int:
    return asyncio.run(_expire_vulnerability_acceptances())


__all__ = [
    "STACKS_DIR",
    "docker_backup_snapshots",
    "docker_compose_file",
    "docker_files_task",
    "docker_inventory",
    "docker_write_compose_file",
    "expire_vulnerability_acceptances",
    "poll_git_stacks",
    "purge_old_docker_jobs",
    "queue_stack_deploy",
    "recompute_vulnerability_acceptances",
    "reconcile_docker_jobs",
    "resume_docker_job",
    "run_docker_job",
    "sync_git_stack",
]
