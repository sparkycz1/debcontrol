"""REST API for a machine's Docker tab — the same pages, permissions and
service calls as `machines_docker*.py` (see `machines_docker_common` for
who may do what): `machine.view` reads everything that isn't a secret,
`action.power` starts/stops containers and Compose projects,
`action.updates` updates, rolls back, scans, cleans up, deploys and runs
backups, `action.terminal` edits stacks, backups and files.

Long operations answer `202` with the queued job (`GET .../docker/jobs/
{id}` follows it), exactly like the web pages redirect to the job's page.
What the web UI guards with a typed name (removing named volumes,
restoring a backup, deleting a stack with its volumes) needs the same name
in `confirm` here.

Deliberately web-only: the container shell (an interactive WebSocket, like
the machine terminal — see `api_v1.py`'s module docstring). Secrets never
come back: a stack's Git token and a backup's password, repository and
environment are write-only; a stack's compose file and `.env` are returned
only to `action.terminal`, who may edit them anyway.

Importing backup settings is a web-page convenience only: the web page
reads an exported file into a pre-filled form, and over the API the same
is `POST .../backups` with that file's fields plus the password, which an
export never contains.
"""

from __future__ import annotations

import base64
import posixpath
import uuid
from typing import Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user, require_api_permission
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.docker import (
    DockerBackup,
    DockerImageScan,
    DockerJob,
    DockerJobKind,
    DockerStack,
    DockerStackVersion,
    StackSource,
)
from app.db.models.machine import Machine
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import (
    autoheal,
    docker_actions,
    docker_backups,
    docker_daemon,
    docker_drift,
    docker_jobs,
    docker_overview,
    docker_sbom,
    docker_scans,
    docker_stacks,
    docker_transfer,
    docker_variables,
)
from app.services.docker_gate import GATES
from app.ssh import docker_files
from app.ssh.docker_cli import (
    DockerCommandError,
    is_container_name_valid,
    is_image_id_valid,
    is_image_ref_valid,
    is_image_valid,
    is_network_name_valid,
    is_project_name_valid,
    is_volume_name_valid,
)
from app.ssh.docker_compose import MAX_FILE_BYTES, STACK_ACTIONS
from app.ssh.docker_prune import PruneOptions
from app.tasks import docker_jobs as docker_tasks
from app.web.routes.api_v1 import _get_machine_or_404
from app.web.routes.machines_docker import (
    bulk_on_machine,
    bulk_permission,
    change_container_resources,
)
from app.web.routes.machines_docker_common import wait_task

router = APIRouter(prefix="/api/v1/machines/{machine_id}/docker")
_view = Depends(require_api_permission(Permission.MACHINE_VIEW))
_updates = Depends(require_api_permission(Permission.ACTION_UPDATES))
_terminal = Depends(require_api_permission(Permission.ACTION_TERMINAL))
_power = Depends(require_api_permission(Permission.ACTION_POWER))

_PROJECT_PERMISSION = {
    "start": Permission.ACTION_POWER,
    "stop": Permission.ACTION_POWER,
    "restart": Permission.ACTION_POWER,
    "down": Permission.ACTION_POWER,
    "up": Permission.ACTION_UPDATES,
    "update": Permission.ACTION_UPDATES,
}


# --- Shapes -----------------------------------------------------------------


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _job(job: DockerJob, *, output: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": str(job.id),
        "kind": job.kind,
        "status": job.status,
        "target": job.target,
        "params": job.params or {},
        "result": job.result or {},
        "error": job.error,
        "started_by": job.started_by,
        "batch_id": str(job.batch_id) if job.batch_id else None,
        "cancel_requested_by": job.cancel_requested_by,
        "cancel_requested_at": _iso(job.cancel_requested_at),
        "cancellable": docker_jobs.can_cancel(job),
        "created_at": _iso(job.created_at),
        "started_at": _iso(job.started_at),
        "finished_at": _iso(job.finished_at),
    }
    if output:
        data["output"] = job.output or ""
    return data


def _scan(scan: DockerImageScan, *, findings: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "image_id": scan.image_id,
        "image_ref": scan.image_ref,
        "scanners": scan.scanners or {},
        "counts": scan.counts or {},
        "errors": scan.errors or {},
        "scanned_at": _iso(scan.scanned_at),
    }
    if findings:
        data["vulnerabilities"] = scan.vulnerabilities or []
    return data


def _stack(stack: DockerStack, *, secrets: bool, shared: dict[str, str]) -> dict[str, Any]:
    """A stack as the API shows it; `shared`: the shared variables it
    picked, resolved for its machine (`docker_variables.resolve`)."""
    data: dict[str, Any] = {
        "id": str(stack.id),
        "name": stack.name,
        "source": stack.source,
        # None = the default ~/.local/share/debcontrol/stacks/<name>.
        "directory": stack.directory,
        "git_url": stack.git_url,
        "git_branch": stack.git_branch,
        "git_compose_path": stack.git_compose_path,
        "git_compose_overrides": list(stack.git_compose_overrides or []),
        "has_git_token": stack.git_token_encrypted is not None,
        # The deploy key's public half (to add to the repository host).
        "git_ssh_public_key": stack.git_ssh_public_key,
        "git_known_hosts": stack.git_known_hosts,
        "keep_history": stack.keep_history,
        "auto_rollback": stack.auto_rollback,
        "vulnerability_gate": stack.vulnerability_gate,
        "auto_sync": stack.auto_sync,
        "has_webhook": stack.webhook_token_hash is not None,
        "webhook_last_at": _iso(stack.webhook_last_at),
        "deployed_commit": stack.deployed_commit,
        "deployed_at": _iso(stack.deployed_at),
        "changed_since_deploy": docker_stacks.is_changed(stack, shared),
        "shared_variables": list(stack.shared_variables or []),
        # Picked, but defined nowhere for this machine.
        "shared_variables_missing": docker_variables.missing(stack, shared),
        # A `docker run` container the first deploy takes over.
        "replace_container": stack.replace_container,
        "drift_check": stack.drift_check,
        "drift_status": stack.drift_status,
        "drift_details": stack.drift_details,
        "drift_summary": docker_drift.summary(stack.drift_details),
        "drift_checked_at": _iso(stack.drift_checked_at),
        "last_status": stack.last_status,
        "last_error": stack.last_error,
        "last_checked_at": _iso(stack.last_checked_at),
        "created_by": stack.created_by,
        "created_at": _iso(stack.created_at),
    }
    if secrets:
        data["compose"] = stack.compose_content or ""
        data["env"] = docker_stacks.env_text(stack)
    return data


def _backup(backup: DockerBackup, *, commands: bool) -> dict[str, Any]:
    """A backup as the API shows it. The hook commands (which may carry a
    database password) only for `action.terminal`, like the web page and
    the export; anyone else sees `hooks_set`."""
    return {
        "id": str(backup.id),
        "name": backup.name,
        "enabled": backup.enabled,
        "repository": backup.repository_display,
        "volumes": list(backup.volumes or []),
        "paths": list(backup.paths or []),
        "excludes": list(backup.excludes or []),
        "stop_containers": backup.stop_containers,
        "all_snapshots": backup.all_snapshots,
        "keep_last": backup.keep_last,
        "keep_daily": backup.keep_daily,
        "keep_weekly": backup.keep_weekly,
        "keep_monthly": backup.keep_monthly,
        "last_backup_at": _iso(backup.last_backup_at),
        "last_backup_status": backup.last_backup_status,
        "last_success_at": _iso(backup.last_success_at),
        "last_snapshot_id": backup.last_snapshot_id,
        "last_backup_bytes": backup.last_backup_bytes,
        "last_error": backup.last_error,
        "last_check_at": _iso(backup.last_check_at),
        "last_check_status": backup.last_check_status,
        "hook_container": backup.hook_container,
        "hooks_set": bool(backup.pre_command or backup.post_command),
        "pre_command": backup.pre_command if commands else None,
        "post_command": backup.post_command if commands else None,
        "last_verify_at": _iso(backup.last_verify_at),
        "last_verify_status": backup.last_verify_status,
        "last_verify_details": backup.last_verify_details,
        "created_by": backup.created_by,
        "created_at": _iso(backup.created_at),
    }


# --- Helpers ----------------------------------------------------------------


async def _audit(
    db: AsyncSession,
    request: Request,
    machine: Machine,
    action: str,
    summary: str,
    details: dict[str, Any] | None = None,
    *,
    ok: bool = True,
    denied: bool = False,
) -> None:
    await log_event(
        db,
        request=request,
        action=action,
        summary=summary,
        # A safeguard that blocked the request (typed confirmation, debcontrol's
        # own) is DENIED, like elsewhere in the app; a failed attempt is FAILURE.
        outcome=(
            AuditOutcome.DENIED
            if denied
            else AuditOutcome.SUCCESS
            if ok
            else AuditOutcome.FAILURE
        ),
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details=details,
    )


def _bad(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _conflict(detail: str = "The same job is already waiting or running.") -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


_PROTECTED = "debcontrol itself runs in this; update debcontrol from Settings -> Update instead."


def _protected() -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_PROTECTED)


def _ready(machine: Machine) -> None:
    if not machine.host_key_fingerprint:
        raise _bad("Confirm the machine's host key fingerprint first.")


async def _wait(
    request: Request, db: AsyncSession, async_result: Any, extra: int
) -> dict[str, Any]:
    app_settings = await get_or_create_app_settings(db)
    result, error = await wait_task(request, async_result, app_settings.ssh_connect_timeout + extra)
    if error is not None or result is None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error or "?"))
    return result


async def _inventory(
    request: Request, db: AsyncSession, machine: Machine, sections: list[str]
) -> dict[str, Any]:
    extra = 200 if "volume_sizes" in sections else 90
    result = await _wait(
        request, db, docker_tasks.docker_inventory.delay(str(machine.id), sections), extra
    )
    inventory: dict[str, Any] = result.get("inventory") or {}
    return inventory


def _queued(job: DockerJob | None) -> dict[str, Any]:
    if job is None:
        raise _conflict()
    return {"job": _job(job)}


# --- Containers ---------------------------------------------------------------


@router.get("", dependencies=[_view])
async def docker_overview_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """The containers of the latest monitoring sample, with their update,
    auto-update and scan state, state group (`row_state`, what the tiles
    on the web page count — totals in `state_counts`), web links and image
    links (`app.services.container_links`)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    settings = await docker_jobs.container_settings(db, machine.id)
    scans = await docker_scans.scans_by_image(db, machine.id)
    by_ref = {scan.image_ref: scan for scan in scans.values() if scan.image_ref}
    one_shot = docker_overview.one_shot_names(machine)
    containers = []
    for container in machine.docker_containers or []:
        if not isinstance(container, dict):
            continue
        setting = settings.get(str(container.get("name")))
        scan = by_ref.get(str(container.get("image")))
        containers.append(
            {
                **container,
                "image_update": (machine.docker_image_updates or {}).get(
                    str(container.get("image"))
                ),
                # Why `image_update` is "unknown" (`app.ssh.image_updates.
                # UNKNOWN_REASONS`), when it is.
                "image_check_reason": (
                    (machine.docker_image_check or {}).get("reasons") or {}
                ).get(str(container.get("image"))),
                "auto_update": bool(setting and setting.auto_update),
                "update_policy": setting.update_policy if setting else "any",
                "vulnerability_gate": setting.vulnerability_gate if setting else "off",
                "autoheal": bool(setting and setting.autoheal),
                "vulnerabilities": (scan.counts or {}) if scan else None,
                **docker_overview.describe(machine, container, one_shot),
            }
        )
    return {
        "status": machine.docker_status,
        "state_counts": docker_overview.state_counts(
            docker_overview.containers_of(machine), one_shot
        ),
        "protected_project": await docker_jobs.protected_project(db, machine),
        "images_checked_at": _iso(machine.docker_images_checked_at),
        # The last image update check, successful or not: {"at", "ok",
        # "error", "reasons", "rate_limited", "hub_requests"}.
        "image_check": machine.docker_image_check,
        "vulnerabilities": machine.docker_vulnerabilities,
        "last_backup_ok_at": _iso(machine.docker_backup_ok_at),
        "containers": containers,
    }


@router.get("/containers/{name}", dependencies=[_view])
async def docker_container_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """The container as `docker inspect` describes it now (environment
    variable names only), its settings, rollback target and recent jobs."""
    if not is_container_name_valid(name):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such container.")
    machine = await _get_machine_or_404(machine_id, db, user)
    inventory = await _inventory(request, db, machine, ["inspect"])
    container = next(
        (c for c in inventory.get("containers") or [] if c.get("name") == name), None
    )
    if container is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such container.")
    setting = (await docker_jobs.container_settings(db, machine.id)).get(name)
    jobs = await docker_jobs.list_jobs(db, machine.id, limit=20, target=name)
    scan = (
        await docker_scans.get_scan(db, machine.id, str(container["image_id"]))
        if container.get("image_id")
        else None
    )
    return {
        "container": container,
        "auto_update": bool(setting and setting.auto_update),
        "update_policy": setting.update_policy if setting else "any",
        "vulnerability_gate": setting.vulnerability_gate if setting else "off",
        "autoheal": _autoheal(setting),
        "rollback_image_id": docker_jobs.rollback_image(docker_jobs.last_update(jobs, name)),
        "scan": _scan(scan) if scan else None,
        "jobs": [_job(job) for job in jobs],
    }


def _autoheal(setting: Any) -> dict[str, Any]:
    return {
        "enabled": bool(setting and setting.autoheal),
        "max_per_hour": setting.autoheal_max_per_hour if setting else autoheal.DEFAULT_PER_HOUR,
        "restarts_last_hour": list((setting.autoheal_restarts or []) if setting else []),
        "gave_up_at": _iso(setting.autoheal_gave_up_at) if setting else None,
    }


class _Autoheal(BaseModel):
    enabled: bool
    max_per_hour: int = Field(
        default=autoheal.DEFAULT_PER_HOUR, ge=autoheal.MIN_PER_HOUR, le=autoheal.MAX_PER_HOUR
    )


@router.put("/containers/{name}/autoheal", dependencies=[_power])
async def docker_container_autoheal_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    body: _Autoheal,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Autoheal for one container: restart it when its health check
    reports unhealthy, at most `max_per_hour` times an hour. Needs
    `action.power`, like restarting it by hand."""
    if not is_container_name_valid(name):
        raise _bad("Invalid container name.")
    machine = await _get_machine_or_404(machine_id, db, user)
    try:
        await docker_jobs.check_container(db, machine, name)
    except docker_jobs.ProtectedError:
        raise _protected() from None
    setting = await autoheal.save(
        db,
        machine.id,
        name,
        enabled=body.enabled,
        max_per_hour=body.max_per_hour,
        actor=user.username,
    )
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.container.autoheal_settings",
        f'Autoheal of container "{name}" on "{machine.name}": '
        + (f"on (at most {setting.autoheal_max_per_hour} an hour)" if setting.autoheal else "off"),
        {
            "container": name,
            "autoheal": setting.autoheal,
            "max_per_hour": setting.autoheal_max_per_hour,
        },
    )
    return {"ok": True, "autoheal": _autoheal(setting)}


@router.get("/host", dependencies=[_view])
async def docker_host_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """The Docker host check (Docker → Host): {"at", "ok", "error",
    "facts", "findings"}, refreshed with every image update check
    (`POST /api/v1/machines/{id}/docker/check-images`); null before the
    first one. `daemon_settings`: how the machine's daemon.json compares
    with Docker → Settings (`in_scope`, `differences`, `restart_pending`,
    `applied_at`, `error`)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    return {
        "host_check": machine.docker_host_check,
        "daemon_settings": docker_daemon.machine_status(machine, app_settings),
    }


class _ContainerSettings(BaseModel):
    auto_update: bool = False
    vulnerability_gate: str = "off"
    # How far a scheduled update may go: "any", "minor" or "patch"
    # (`app.services.update_policy`). Left out = unchanged.
    update_policy: Literal["any", "minor", "patch"] | None = None


@router.put("/containers/{name}/settings", dependencies=[_updates])
async def docker_container_settings_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    body: _ContainerSettings,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    if not is_container_name_valid(name) or body.vulnerability_gate not in GATES:
        raise _bad("Invalid container name or vulnerability gate.")
    machine = await _get_machine_or_404(machine_id, db, user)
    await docker_jobs.save_container_setting(
        db,
        machine.id,
        name,
        auto_update=body.auto_update,
        gate=body.vulnerability_gate,
        actor=user.username,
        update_policy=body.update_policy,
    )
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.container.settings",
        f'Changed update settings of container "{name}" on "{machine.name}"',
        {
            "container": name,
            "auto_update": body.auto_update,
            "update_policy": body.update_policy,
            "gate": body.vulnerability_gate,
        },
    )
    return {"ok": True}


class _UpdateRequest(BaseModel):
    # Names, or scope "with_update" (what the image check found newer).
    containers: list[str] = Field(default_factory=list, max_length=500)
    scope: Literal["", "with_update"] = ""
    # Empty: each container's own setting.
    vulnerability_gate: str = ""


async def _update(
    request: Request, db: AsyncSession, machine: Machine, user: User, names: list[str], gate: str
) -> dict[str, Any]:
    if gate and gate not in GATES:
        raise _bad("Unknown vulnerability gate.")
    _ready(machine)
    queued = await docker_actions.update_containers(
        db, machine, names, started_by=user.username, gate=gate or None
    )
    for job in queued.jobs:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.container.update",
            f'Started updating container "{job.target}" on "{machine.name}"',
            {"container": job.target, "gate": (job.params or {}).get("gate")},
        )
    for name, reason in queued.skipped.items():
        if reason == "protected":
            await _audit(
                db,
                request,
                machine,
                "machine.docker.container.update",
                f'Refused to update container "{name}" on "{machine.name}": debcontrol runs in it',
                {"container": name, "reason": reason},
                denied=True,
            )
    return {"jobs": [_job(job) for job in queued.jobs], "skipped": queued.skipped}


@router.post(
    "/containers/{name}/update", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED
)
async def docker_container_update_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    body: _UpdateRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Pull the container's newest image and recreate it (put back if it
    doesn't stay up), optionally behind a vulnerability gate."""
    if not is_container_name_valid(name):
        raise _bad("Invalid container name.")
    machine = await _get_machine_or_404(machine_id, db, user)
    gate = body.vulnerability_gate if body else ""
    return await _update(request, db, machine, user, [name], gate)


@router.post("/update", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED)
async def docker_update_many_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _UpdateRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Update several containers, one after another."""
    machine = await _get_machine_or_404(machine_id, db, user)
    names = [n for n in body.containers if is_container_name_valid(n)]
    if body.scope == "with_update":
        updates = machine.docker_image_updates or {}
        names = [
            str(c.get("name"))
            for c in machine.docker_containers or []
            if isinstance(c, dict) and updates.get(str(c.get("image"))) == "update"
        ]
    if not names:
        raise _bad("No containers to update.")
    return await _update(request, db, machine, user, names, body.vulnerability_gate)


class _BulkRequest(BaseModel):
    action: Literal[
        "start", "stop", "restart", "pause", "unpause", "remove", "autoheal_on", "autoheal_off"
    ]
    containers: list[str] = Field(default_factory=list, max_length=100)


@router.post("/containers/bulk", dependencies=[_view])
async def docker_containers_bulk_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _BulkRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Start, stop, restart, pause, unpause, remove (stopped ones only) or
    switch autoheal on/off for several containers in one go — the web
    page's buttons for the selected rows. Remove needs `action.updates`,
    the rest `action.power`. Updating or scanning the selected containers
    is `POST .../update` or `POST .../images/scan` with `refs`."""
    permission = bulk_permission(body.action)
    if permission is None or not user.has_permission(permission):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed.")
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    names = [n for n in body.containers if is_container_name_valid(n)]
    if not names:
        raise _bad("No valid container names.")
    if body.action in ("autoheal_on", "autoheal_off"):
        outcome = await bulk_on_machine(request, db, machine, user, body.action, names)
        if not outcome.done and outcome.error:
            raise _protected()
        return {"ok": True, "done": outcome.done}
    app_settings = await get_or_create_app_settings(db)
    result = await docker_actions.run_bulk_action(
        db, machine, body.action, names, timeout=app_settings.ssh_connect_timeout + 120
    )
    for name in result.names:
        await _audit(
            db,
            request,
            machine,
            f"machine.container.{body.action}",
            f'Container "{name}" {body.action} on "{machine.name}"',
            {"container": name, **({"error": result.error} if result.error else {})},
            ok=result.error is None,
        )
    for name, reason in result.skipped.items():
        if reason == "protected":
            await _audit(
                db,
                request,
                machine,
                f"machine.container.{body.action}",
                f'Refused to {body.action} container "{name}" on "{machine.name}": '
                "debcontrol runs in it",
                {"container": name, "reason": reason},
                denied=True,
            )
    if result.error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=result.error)
    if not result.names:
        raise _protected()
    return {
        "ok": True,
        "containers": result.names,
        "skipped": result.skipped,
        "output": result.output,
    }


class _ResourcesRequest(BaseModel):
    # Each one optional; what's left out keeps its value. Memory as "512m"
    # / "2g" or bytes; cpus 0 lifts the CPU limit.
    memory: str | int | None = None
    cpus: float | str | None = None
    restart_policy: Literal["no", "on-failure", "always", "unless-stopped"] | None = None
    max_retries: int | None = Field(default=None, ge=0, le=1000)


@router.post("/containers/{name}/resources", dependencies=[_updates])
async def docker_container_resources_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    body: _ResourcesRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Change a container's memory limit, CPU limit and restart policy in
    place (`docker update`), like the Resources form on its page."""
    if not is_container_name_valid(name):
        raise _bad("Invalid container name.")
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    outcome = await change_container_resources(
        request,
        db,
        machine,
        user,
        name,
        memory="" if body.memory is None else str(body.memory),
        cpus="" if body.cpus is None else str(body.cpus),
        restart_policy=body.restart_policy or "",
        max_retries="" if body.max_retries is None else str(body.max_retries),
    )
    if outcome.error is not None:
        raise HTTPException(status_code=outcome.status_code, detail=str(outcome.error))
    return {"ok": True, "changed": outcome.change.as_dict() if outcome.change else {}}


@router.post(
    "/containers/{name}/rollback", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED
)
async def docker_container_rollback_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Recreate the container from the image it ran before its last update."""
    if not is_container_name_valid(name):
        raise _bad("Invalid container name.")
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    jobs = await docker_jobs.list_jobs(db, machine.id, limit=20, target=name)
    last = docker_jobs.last_update(jobs, name)
    image_id = docker_jobs.rollback_image(last)
    if image_id is None:
        raise _bad("There's no earlier image to go back to.")
    try:
        job = await docker_actions.rollback_container(
            db,
            machine,
            name,
            image_id,
            started_by=user.username,
            ref=docker_jobs.rollback_ref(last),
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.container.rollback",
            f'Refused to roll back container "{name}" on "{machine.name}": debcontrol runs in it',
            {"container": name},
            denied=True,
        )
        raise _protected() from exc
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.container.rollback",
        f'Started rolling back container "{name}" on "{machine.name}"',
        {"container": name, "image_id": image_id},
    )
    return answer


# --- Images, scans, clean-up ----------------------------------------------------


@router.get("/images", dependencies=[_view])
async def docker_images_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    inventory = await _inventory(request, db, machine, ["images", "inspect", "df"])
    scans = await docker_scans.scans_by_image(db, machine.id)
    images = []
    for image in inventory.get("images") or []:
        scan = scans.get(str(image.get("id")))
        images.append({**image, "vulnerabilities": (scan.counts or {}) if scan else None})
    return {"images": images, "disk_usage": inventory.get("df") or {}}


class _ScanRequest(BaseModel):
    # One image (ref + id), the images of some references (`refs`, e.g. the
    # selected containers' `image`), or a scope: in_use / unscanned / all.
    image: str = ""
    image_id: str = ""
    refs: list[str] = Field(default_factory=list, max_length=100)
    scope: str = ""


@router.post("/images/scan", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED)
async def docker_images_scan_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _ScanRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Scan with Trivy and Grype, both pulled fresh."""
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    try:
        if body.image or body.image_id:
            if not is_image_valid(body.image) or not is_image_id_valid(body.image_id):
                raise DockerCommandError("Invalid image.")
            job = await docker_actions.scan_images(
                db, machine, started_by=user.username, images={body.image: body.image_id}
            )
        elif body.refs:
            job = await docker_actions.scan_images(
                db, machine, started_by=user.username, refs=body.refs
            )
        else:
            job = await docker_actions.scan_images(
                db, machine, started_by=user.username, scope=body.scope or "in_use"
            )
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.images.scan",
        f'Started a vulnerability scan ({answer["job"]["target"]}) on "{machine.name}"',
        {"target": answer["job"]["target"]},
    )
    return answer


@router.get("/images/{image_id}/vulnerabilities", dependencies=[_view])
async def docker_image_vulnerabilities_api(
    machine_id: uuid.UUID,
    image_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    scan = (
        await docker_scans.get_scan(db, machine.id, image_id)
        if is_image_id_valid(image_id)
        else None
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No scan of this image.")
    return _scan(scan, findings=True)


class _PullRequest(BaseModel):
    ref: str = Field(min_length=1, max_length=255)


@router.post("/images/pull", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED)
async def docker_images_pull_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _PullRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Pull one image reference as a job; its result has the pulled `image_id`."""
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    try:
        job = await docker_actions.pull_image(db, machine, body.ref, started_by=user.username)
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.image.pull",
        f'Started pulling {answer["job"]["target"]} on "{machine.name}"',
        {"image": answer["job"]["target"]},
    )
    return answer


class _ImageRequest(BaseModel):
    # A tag (`nginx:1.27`) or an image id (`sha256:...`).
    image: str = Field(min_length=1, max_length=512)


@router.post("/images/remove", dependencies=[_updates])
async def docker_images_remove_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _ImageRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """`docker image rm`, never forced: a tag is untagged, an image a
    container uses is refused (502 with Docker's message)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    if not is_image_valid(body.image):
        raise _bad("Invalid image.")
    app_settings = await get_or_create_app_settings(db)
    result, error = await wait_task(
        request,
        docker_tasks.docker_image_op.delay(str(machine.id), "remove", body.image, ""),
        app_settings.ssh_connect_timeout + 90,
    )
    await _audit(
        db,
        request,
        machine,
        "machine.docker.image.remove",
        f'Removed image {body.image} on "{machine.name}"'
        if error is None
        else f'Could not remove image {body.image} on "{machine.name}"',
        {"image": body.image, **({"error": str(error)[:300]} if error else {})},
        ok=error is None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error))
    return {"ok": True, "output": (result or {}).get("output", "")}


class _TagRequest(BaseModel):
    image: str = Field(min_length=1, max_length=512)
    tag: str = Field(min_length=1, max_length=255)


@router.post("/images/tag", dependencies=[_updates])
async def docker_images_tag_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _TagRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """`docker tag` an image (tag or id) under a new name."""
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    if not is_image_valid(body.image):
        raise _bad("Invalid image.")
    if not is_image_ref_valid(body.tag) or is_image_id_valid(body.tag) or "@" in body.tag:
        raise _bad("Invalid new tag.")
    app_settings = await get_or_create_app_settings(db)
    _result, error = await wait_task(
        request,
        docker_tasks.docker_image_op.delay(str(machine.id), "tag", body.image, body.tag),
        app_settings.ssh_connect_timeout + 90,
    )
    await _audit(
        db,
        request,
        machine,
        "machine.docker.image.tag",
        f'Tagged {body.image} as {body.tag} on "{machine.name}"'
        if error is None
        else f'Could not tag {body.image} as {body.tag} on "{machine.name}"',
        {"image": body.image, "tag": body.tag},
        ok=error is None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error))
    return {"ok": True}


@router.get("/images/{image_id}", dependencies=[_view])
async def docker_image_api(
    request: Request,
    machine_id: uuid.UUID,
    image_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """One image as the machine reports it now: tags, digests, platform,
    configuration (environment variables left out), labels and layers,
    plus the stored scan's counts."""
    machine = await _get_machine_or_404(machine_id, db, user)
    if not is_image_id_valid(image_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such image.")
    result = await _wait(
        request, db, docker_tasks.docker_image_op.delay(str(machine.id), "details", image_id), 90
    )
    scan = await docker_scans.get_scan(db, machine.id, image_id)
    return {
        **(result.get("details") or {}),
        "vulnerabilities": (scan.counts or {}) if scan else None,
        "packages": await docker_sbom.type_counts(db, scan) if scan else None,
    }


@router.get("/images/{image_id}/sbom", dependencies=[_view])
async def docker_image_sbom_api(
    machine_id: uuid.UUID,
    image_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> JSONResponse:
    """The image's packages from its latest scan as CycloneDX 1.6 JSON
    (404 before the first scan)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    if not is_image_id_valid(image_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such image.")
    scan = await docker_scans.get_scan(db, machine.id, image_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No scan of this image.")
    document = docker_sbom.cyclonedx(machine, scan, await docker_sbom.packages_of(db, scan))
    return JSONResponse(document, media_type="application/vnd.cyclonedx+json")


class _PruneRequest(BaseModel):
    containers: bool = False
    images: bool = False
    all_images: bool = False
    networks: bool = False
    volumes: bool = False
    all_volumes: bool = False
    build_cache: bool = False
    # The machine's name, for `all_volumes` (named volumes hold data).
    confirm: str = ""


@router.post("/prune", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED)
async def docker_prune_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _PruneRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    options = PruneOptions(**body.model_dump(exclude={"confirm"}))
    if not options.anything:
        raise _bad("Nothing selected to clean up.")
    if options.all_volumes and (not options.volumes or body.confirm.strip() != machine.name):
        await _audit(
            db,
            request,
            machine,
            "machine.docker.prune",
            f'Refused to remove all unused volumes on "{machine.name}": name not confirmed',
            options.as_dict(),
            denied=True,
        )
        raise _bad('all_volumes needs volumes too and the machine\'s name in "confirm".')
    answer = _queued(await docker_actions.prune(db, machine, options, started_by=user.username))
    await _audit(
        db,
        request,
        machine,
        "machine.docker.prune",
        f'Started a Docker clean-up on "{machine.name}"',
        options.as_dict(),
    )
    return answer


@router.get("/volumes", dependencies=[_view])
async def docker_volumes_api(
    request: Request,
    machine_id: uuid.UUID,
    sizes: bool = False,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    sections = ["volumes", "inspect"] + (["volume_sizes"] if sizes else [])
    inventory = await _inventory(request, db, machine, sections)
    return {"volumes": inventory.get("volumes") or []}


@router.get("/networks", dependencies=[_view])
async def docker_networks_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    inventory = await _inventory(request, db, machine, ["networks", "inspect"])
    return {"networks": inventory.get("networks") or []}


@router.get("/networks/{name}", dependencies=[_view])
async def docker_network_api(
    request: Request,
    machine_id: uuid.UUID,
    name: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """One network as `docker network inspect` describes it: addressing,
    options, labels and the attached containers with their addresses."""
    machine = await _get_machine_or_404(machine_id, db, user)
    if not is_network_name_valid(name):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such network.")
    inventory = await _inventory(request, db, machine, ["network_inspect"])
    for network in inventory.get("network_details") or []:
        if network.get("name") == name:
            return {"network": network}
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such network.")


# --- Jobs -----------------------------------------------------------------------


@router.get("/jobs", dependencies=[_view])
async def docker_jobs_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    machine = await _get_machine_or_404(machine_id, db, user)
    return [_job(job) for job in await docker_jobs.list_jobs(db, machine.id)]


@router.get("/jobs/{job_id}", dependencies=[_view])
async def docker_job_api(
    machine_id: uuid.UUID,
    job_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    job = await docker_jobs.get_job(db, machine.id, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    return _job(job, output=not docker_jobs.output_hidden(job, user))


@router.post("/jobs/{job_id}/cancel", dependencies=[_view])
async def docker_job_cancel_api(
    request: Request,
    machine_id: uuid.UUID,
    job_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Cancel a waiting job (`"outcome": "cancelled"`), or ask a running one
    to stop where that is safe (`"requested"`; it then ends as
    `cancelled`). 409 when the job can't be cancelled (any more). Needs the
    permission that starts the job: `action.updates`, `action.power` for a
    stack start/stop, `action.terminal` for a stack deploy or check."""
    machine = await _get_machine_or_404(machine_id, db, user)
    job = await docker_jobs.get_job(db, machine.id, job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    if not user.has_permission(docker_jobs.cancel_permission(job.kind)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed.")
    outcome = await docker_actions.cancel_job(db, job, actor=user.username)
    if outcome is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="This job can't be cancelled now."
        )
    await _audit(
        db,
        request,
        machine,
        "machine.docker.job.cancel",
        f'Cancelled Docker job "{job.kind}" ({job.target}) on "{machine.name}"',
        {"job": str(job.id), "kind": job.kind, "target": job.target, "was": outcome},
    )
    return {"outcome": outcome, "job": _job(job)}


# --- Stacks and Compose projects --------------------------------------------------


async def _stack_or_404(db: AsyncSession, machine: Machine, stack_id: uuid.UUID) -> DockerStack:
    stack = await docker_stacks.get_stack(db, machine.id, stack_id)
    if stack is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Stack not found.")
    return stack


@router.get("/stacks", dependencies=[_view])
async def docker_stacks_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    machine = await _get_machine_or_404(machine_id, db, user)
    secrets = user.has_permission(Permission.ACTION_TERMINAL)
    stacks = await docker_stacks.list_stacks(db, machine.id)
    shared = await docker_variables.resolve_many(db, stacks)
    return [_stack(stack, secrets=secrets, shared=shared[stack.id]) for stack in stacks]


class _StackSave(BaseModel):
    name: str = Field(default="", max_length=64)
    source: Literal["editor", "git"] = "editor"
    compose: str = ""
    # None keeps the stored .env.
    env: str | None = None
    git_url: str = ""
    git_branch: str = docker_stacks.DEFAULT_BRANCH
    git_compose_path: str = docker_stacks.DEFAULT_COMPOSE_PATH
    # None keeps the stored token, "" removes it.
    git_token: str | None = None
    auto_sync: bool = False
    # Where the files go on the machine (absolute or ~/...), chosen on
    # create only; None/"" = the default directory.
    directory: str | None = Field(default=None, max_length=1024)
    # More compose files from the repository (overrides); None keeps them.
    git_compose_overrides: list[str] | None = Field(default=None, max_length=5)
    # The SSH deploy key: None keeps it, "" removes it, "generate" makes a
    # new one (its public half is in the answer), else a private key.
    git_ssh_key: str | None = Field(default=None, max_length=16384)
    # known_hosts lines of the repository host: None keeps them, "" forgets
    # them (the next connection records them).
    git_known_hosts: str | None = Field(default=None, max_length=8192)
    # Opt-in deploy safety; None keeps what is set (off for a new stack).
    keep_history: bool | None = None
    auto_rollback: bool | None = None
    vulnerability_gate: Literal["off", "critical", "high", "worse"] | None = None
    # Shared variables taken into the .env, by name; None keeps them.
    shared_variables: list[str] | None = Field(default=None, max_length=100)
    # Check for drift every hour; None keeps what is set (off for a new stack).
    drift_check: bool | None = None
    # Create only: a `docker run` container (by name) the first deploy
    # takes over (stops, sets aside, removes once the stack runs).
    replace_container: str | None = Field(default=None, max_length=255)
    deploy: bool = False


def _stack_form(
    body: _StackSave, stack: DockerStack | None = None, default_gate: str = "off"
) -> docker_stacks.StackForm:
    def keep[T](value: T | None, stored: T) -> T:
        return stored if value is None else value

    return docker_stacks.StackForm(
        name=body.name,
        source=body.source,
        compose=body.compose.replace("\r\n", "\n"),
        env=body.env.replace("\r\n", "\n") if body.env is not None else None,
        git_url=body.git_url,
        git_branch=body.git_branch,
        git_compose_path=body.git_compose_path,
        git_token=body.git_token,
        auto_sync=body.auto_sync,
        directory=body.directory,
        git_compose_overrides=keep(
            body.git_compose_overrides,
            list(stack.git_compose_overrides or []) if stack is not None else [],
        ),
        git_ssh_key=body.git_ssh_key,
        git_known_hosts=body.git_known_hosts,
        keep_history=keep(body.keep_history, stack.keep_history if stack else False),
        auto_rollback=keep(body.auto_rollback, stack.auto_rollback if stack else False),
        vulnerability_gate=keep(
            body.vulnerability_gate,
            stack.vulnerability_gate if stack else default_gate,
        ),
        shared_variables=body.shared_variables,
        drift_check=body.drift_check,
    )


def _settings_details(stack: DockerStack) -> dict[str, Any]:
    return {
        "stack": stack.name,
        "source": stack.source,
        "git_url": stack.git_url,
        "keep_history": stack.keep_history,
        "auto_rollback": stack.auto_rollback,
        "vulnerability_gate": stack.vulnerability_gate,
        "has_deploy_key": stack.git_ssh_key_encrypted is not None,
        "shared_variables": list(stack.shared_variables or []),
        "drift_check": stack.drift_check,
    }


async def _deploy(
    request: Request,
    db: AsyncSession,
    machine: Machine,
    user: User,
    stack: DockerStack,
    pull: bool,
    commit: str = "",
) -> dict[str, Any]:
    _ready(machine)
    try:
        job = await docker_actions.deploy_stack(
            db, machine, stack, started_by=user.username, pull=pull, commit=commit
        )
    except docker_jobs.ProtectedError as exc:
        raise _protected() from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.deploy",
        f'Started deploying Docker stack "{stack.name}" on "{machine.name}"',
        {"stack": stack.name, "pull": pull},
    )
    return answer


def _check_deploy(body: _StackSave, user: User, machine: Machine) -> None:
    """`deploy: true` is checked before anything is saved, so a refused
    deploy leaves no half-done change behind."""
    if body.deploy:
        if not user.has_permission(Permission.ACTION_UPDATES):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed.")
        _ready(machine)


@router.post("/stacks", dependencies=[_terminal], status_code=status.HTTP_201_CREATED)
async def docker_stack_create_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _StackSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Create a stack; `deploy: true` also deploys it (needs `action.updates`)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    _check_deploy(body, user, machine)
    app_settings = await get_or_create_app_settings(db)
    form = _stack_form(body, default_gate=app_settings.docker_default_vulnerability_gate or "off")
    form.directory = form.directory or ""
    replace = (body.replace_container or "").strip()
    errors = form.validate()
    if replace and not is_container_name_valid(replace):
        errors.append("docker.convert.error.container")
    if not errors and await docker_stacks.name_taken(db, machine.id, form.name):
        errors.append("docker.stack.error.name_taken")
    if not errors and await docker_stacks.directory_taken(db, machine.id, form.directory or ""):
        errors.append("docker.stack.error.directory_taken")
    if not errors:
        try:
            await docker_jobs.check_project(db, machine, form.name)
            if replace:
                await docker_jobs.check_container(db, machine, replace)
        except docker_jobs.ProtectedError:
            errors.append("docker.stack.error.protected")
    if errors:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=errors)
    stack = DockerStack(machine_id=machine.id, created_by=user.username)
    form.apply(stack)
    stack.replace_container = replace or None
    db.add(stack)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.create",
        f'Created Docker stack "{stack.name}" on "{machine.name}"'
        + (f' to take over the container "{replace}"' if replace else ""),
        {
            **_settings_details(stack),
            "directory": stack.directory,
            "replace_container": replace or None,
        },
    )
    shared = await docker_variables.resolve(db, stack)
    answer: dict[str, Any] = {"stack": _stack(stack, secrets=True, shared=shared)}
    if body.deploy:
        answer.update(await _deploy(request, db, machine, user, stack, True))
    return answer


@router.get("/stacks/{stack_id}", dependencies=[_view])
async def docker_stack_api(
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    jobs = await docker_jobs.list_jobs(db, machine.id, limit=20, ref_id=stack.id)
    shared = await docker_variables.resolve(db, stack)
    return {
        **_stack(
            stack, secrets=user.has_permission(Permission.ACTION_TERMINAL), shared=shared
        ),
        "jobs": [_job(job) for job in jobs],
    }


@router.put("/stacks/{stack_id}", dependencies=[_terminal])
async def docker_stack_save_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    body: _StackSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Change a stack (its name stays: it is the Compose project's name).
    Saving does not deploy unless `deploy: true`."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    _check_deploy(body, user, machine)
    form = _stack_form(body, stack)
    form.name = stack.name
    # The directory is chosen once, when the stack is made.
    if (body.directory or None) not in (None, stack.directory):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=["docker.stack.error.directory_fixed"],
        )
    form.directory = None
    errors = form.validate(stack)
    if errors:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=errors)
    form.apply(stack)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.edit",
        f'Edited Docker stack "{stack.name}" on "{machine.name}"',
        _settings_details(stack),
    )
    shared = await docker_variables.resolve(db, stack)
    answer: dict[str, Any] = {"stack": _stack(stack, secrets=True, shared=shared)}
    if body.deploy:
        answer.update(await _deploy(request, db, machine, user, stack, True))
    return answer


class _DeployRequest(BaseModel):
    pull: bool = True


@router.post(
    "/stacks/{stack_id}/deploy", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED
)
async def docker_stack_deploy_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    body: _DeployRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    return await _deploy(request, db, machine, user, stack, body.pull if body else True)


@router.post(
    "/stacks/{stack_id}/check", dependencies=[_terminal], status_code=status.HTTP_202_ACCEPTED
)
async def docker_stack_check_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Queue the check before a deploy: what would change (for a stack
    written in debcontrol, the `.env` by variable name only) and
    `docker compose config` on the new files. Changes nothing; the job's
    output has the result."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    _ready(machine)
    job = await docker_actions.check_stack(db, machine, stack, started_by=user.username)
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.check",
        f'Started checking Docker stack "{stack.name}" on "{machine.name}" before a deploy',
        {"stack": stack.name},
    )
    return answer


class _TransferRequest(BaseModel):
    target_machine_id: uuid.UUID
    mode: str = Field(default="copy", pattern="^(copy|move)$")
    data: bool = True


@router.post(
    "/stacks/{stack_id}/transfer",
    dependencies=[_terminal, _updates],
    status_code=status.HTTP_202_ACCEPTED,
)
async def docker_stack_transfer_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    body: _TransferRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Move or clone the stack to another machine, with its data
    (`app.services.docker_transfer`). Answers the copy job (on the target
    machine) and the new stack; 404 for a target the token can't use, 409
    when the target already has a stack of that name or the stack is busy."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    _ready(machine)
    details: dict[str, Any] = {
        "stack": stack.name,
        "target_machine_id": str(body.target_machine_id),
        "mode": body.mode,
        "data": body.data,
    }
    try:
        job, copy = await docker_transfer.start(
            db,
            user=user,
            source=machine,
            stack=stack,
            target_id=body.target_machine_id,
            mode=body.mode,
            data=body.data,
            actor=user.username,
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.transfer",
            f'Refused to move Docker stack "{stack.name}" from "{machine.name}": '
            "debcontrol's own",
            details,
            denied=True,
        )
        raise _protected() from exc
    except docker_transfer.TransferError as exc:
        code = {
            "docker.transfer.error.target": status.HTTP_404_NOT_FOUND,
            "docker.transfer.error.exists": status.HTTP_409_CONFLICT,
            "docker.transfer.error.busy": status.HTTP_409_CONFLICT,
        }.get(exc.key, status.HTTP_400_BAD_REQUEST)
        raise HTTPException(status_code=code, detail=exc.key) from exc
    target = await db.get(Machine, job.machine_id)
    details["target"] = target.name if target else ""
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.transfer",
        f'Started to {"move" if body.mode == "move" else "clone"} Docker stack "{stack.name}" '
        f'from "{machine.name}" to "{details["target"]}"',
        details,
    )
    return {"job": _job(job), "stack_id": str(copy.id), "machine_id": str(job.machine_id)}


def _version(
    version: DockerStackVersion, stack: DockerStack, *, secrets: bool
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": str(version.id),
        "created_at": _iso(version.created_at),
        "deployed_by": version.deployed_by,
        "source": version.source,
        "git_url": version.git_url,
        "git_branch": version.git_branch,
        "git_compose_path": version.git_compose_path,
        "git_compose_overrides": list(version.git_compose_overrides or []),
        "commit": version.commit,
        "content_hash": version.content_hash,
        "current": version.content_hash == stack.deployed_hash
        and (version.commit or "") == (stack.deployed_commit or ""),
    }
    if secrets and version.source == StackSource.EDITOR:
        data["compose"] = version.compose_content or ""
        data["diff"] = docker_stacks.version_diff(stack, version)
    return data


@router.get("/stacks/{stack_id}/versions", dependencies=[_view])
async def docker_stack_versions_api(
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    """The kept versions, newest first (empty unless `keep_history`)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    return [
        _version(version, stack, secrets=False)
        for version in await docker_stacks.list_versions(db, stack.id)
    ]


@router.get("/stacks/{stack_id}/versions/{version_id}", dependencies=[_terminal])
async def docker_stack_version_api(
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    version_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """One version with its compose file and the differences against the
    stack as saved now (`.env` by variable name only)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    version = await docker_stacks.get_version(db, stack, version_id)
    if version is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such version.")
    return _version(version, stack, secrets=True)


@router.post(
    "/stacks/{stack_id}/versions/{version_id}/rollback",
    dependencies=[_terminal, _updates],
    status_code=status.HTTP_202_ACCEPTED,
)
async def docker_stack_rollback_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    version_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Make a kept version the stack's settings again and deploy it (a Git
    stack at that version's commit; auto-sync is turned off)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    version = await docker_stacks.get_version(db, stack, version_id)
    if version is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such version.")
    _ready(machine)
    try:
        await docker_jobs.check_project(db, machine, stack.name)
    except docker_jobs.ProtectedError as exc:
        raise _protected() from exc
    if await docker_jobs.active_job(db, machine.id, DockerJobKind.STACK_DEPLOY, stack.name):
        raise _conflict()
    was_syncing = stack.auto_sync
    commit = docker_stacks.restore_version(stack, version)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.rollback",
        f'Rolled Docker stack "{stack.name}" on "{machine.name}" back to the version of '
        f"{version.created_at:%Y-%m-%d %H:%M}",
        {
            "stack": stack.name,
            "version": str(version.id),
            "commit": commit or None,
            "auto_sync_turned_off": was_syncing and not stack.auto_sync,
        },
    )
    return await _deploy(request, db, machine, user, stack, True, commit)


@router.post("/stacks/{stack_id}/sync", dependencies=[_updates])
async def docker_stack_sync_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Check the Git branch now and deploy a new commit."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    if stack.source != StackSource.GIT:
        raise _bad("Not a Git stack.")
    _ready(machine)
    try:
        await docker_jobs.check_project(db, machine, stack.name)
    except docker_jobs.ProtectedError as exc:
        raise _protected() from exc
    app_settings = await get_or_create_app_settings(db)
    result, error = await wait_task(
        request,
        docker_tasks.sync_git_stack.delay(str(stack.id), user.username),
        app_settings.ssh_connect_timeout + 150,
    )
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.sync",
        f'Checked Git for Docker stack "{stack.name}" on "{machine.name}"',
        {"stack": stack.name, "error": error} if error else {"stack": stack.name},
        ok=error is None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error))
    return {"deployed": bool(result and result.get("deployed")), **(result or {})}


class _WebhookRequest(BaseModel):
    remove: bool = False


@router.post("/stacks/{stack_id}/webhook", dependencies=[_terminal])
async def docker_stack_webhook_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    body: _WebhookRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """A new webhook URL (returned only in this answer) or none."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    if stack.source != StackSource.GIT:
        raise _bad("Not a Git stack.")
    url: str | None = None
    if body is not None and body.remove:
        stack.webhook_token_hash = None
    else:
        token, digest = docker_stacks.new_webhook_token()
        stack.webhook_token_hash = digest
        url = str(request.base_url).rstrip("/") + docker_stacks.WEBHOOK_PREFIX + token
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.webhook",
        f'{"Removed" if url is None else "Created a new"} webhook of Docker stack '
        f'"{stack.name}" on "{machine.name}"',
        {"stack": stack.name, "removed": url is None},
    )
    return {"webhook_url": url}


@router.delete("/stacks/{stack_id}", dependencies=[_terminal])
async def docker_stack_delete_api(
    request: Request,
    machine_id: uuid.UUID,
    stack_id: uuid.UUID,
    remove_volumes: bool = False,
    confirm: str = "",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Take the stack down, delete its files and forget it; its named
    volumes too with `remove_volumes=true&confirm=<stack name>`."""
    machine = await _get_machine_or_404(machine_id, db, user)
    stack = await _stack_or_404(db, machine, stack_id)
    if remove_volumes and confirm.strip() != stack.name:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.delete",
            f'Refused to delete Docker stack "{stack.name}" with its volumes: name not confirmed',
            {"stack": stack.name},
            denied=True,
        )
        raise _bad('Removing volumes needs the stack\'s name in "confirm".')
    if stack.deployed_at is None and stack.last_status is None:
        name = stack.name
        await db.delete(stack)
        await db.commit()
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.delete",
            f'Deleted Docker stack "{name}" (never deployed) on "{machine.name}"',
            {"stack": name},
        )
        return {"deleted": True, "job": None}
    _ready(machine)
    try:
        job = await docker_actions.stack_action(
            db,
            machine,
            stack.name,
            "remove",
            started_by=user.username,
            stack=stack,
            remove_volumes=remove_volumes,
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.delete",
            f'Refused to delete Docker stack "{stack.name}": debcontrol runs in it',
            {"stack": stack.name},
            denied=True,
        )
        raise _protected() from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.delete",
        f'Started deleting Docker stack "{stack.name}" on "{machine.name}"'
        + (" with its volumes" if remove_volumes else ""),
        {"stack": stack.name, "volumes": remove_volumes},
    )
    return {"deleted": False, **answer}


async def _projects(request: Request, db: AsyncSession, machine: Machine) -> list[dict[str, Any]]:
    inventory = await _inventory(request, db, machine, ["compose", "inspect"])
    projects: dict[str, dict[str, Any]] = {}
    for row in inventory.get("compose") or []:
        projects[row["name"]] = {
            "name": row["name"],
            "status": row.get("status") or "",
            "config_files": list(row.get("config_files") or []),
            "working_dir": "",
            "containers": [],
        }
    for container in inventory.get("containers") or []:
        name = container.get("compose_project")
        if not name:
            continue
        project = projects.setdefault(
            name,
            {"name": name, "status": "", "config_files": [], "working_dir": "", "containers": []},
        )
        project["containers"].append(container.get("name"))
        project.setdefault("_states", []).append(docker_overview.row_state(container))
        project.setdefault("_services", []).append(
            str(container.get("compose_service") or container.get("name") or "")
        )
        if not project["working_dir"]:
            project["working_dir"] = container.get("compose_working_dir") or ""
        if not project["config_files"]:
            project["config_files"] = list(container.get("compose_config_files") or [])
    for project in projects.values():
        # running / services / completed (one-shot jobs that finished) and
        # one word for the stack, as the web page shows it.
        project["summary"] = docker_overview.stack_summary(
            project.pop("_states", []), project.pop("_services", [])
        )
    return sorted(projects.values(), key=lambda p: str(p["name"]))


@router.get("/projects", dependencies=[_view])
async def docker_projects_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    """Every Compose project on the machine now, deployed by debcontrol or not."""
    machine = await _get_machine_or_404(machine_id, db, user)
    managed = {s.name: s for s in await docker_stacks.list_stacks(db, machine.id)}
    return [
        {**p, "stack_id": str(managed[p["name"]].id) if p["name"] in managed else None}
        for p in await _projects(request, db, machine)
    ]


@router.post("/projects/{project}/{action}", status_code=status.HTTP_202_ACCEPTED)
async def docker_project_action_api(
    request: Request,
    machine_id: uuid.UUID,
    project: str,
    action: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """start / stop / restart / down (`action.power`), up / update
    (`action.updates`) of a Compose project."""
    if action not in STACK_ACTIONS or not is_project_name_valid(project):
        raise _bad("Invalid request.")
    if not user.has_permission(_PROJECT_PERMISSION[action]):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed.")
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    managed = next(
        (s for s in await docker_stacks.list_stacks(db, machine.id) if s.name == project), None
    )
    working_dir = ""
    files: list[str] = []
    if action in ("up", "update") and managed is None:
        projects = await _projects(request, db, machine)
        found = next((p for p in projects if p["name"] == project), None)
        if found is None or not found["config_files"]:
            raise _bad("This project's compose files aren't known.")
        working_dir = str(found["working_dir"] or "")
        files = [str(f) for f in found["config_files"]]
    try:
        job = await docker_actions.stack_action(
            db,
            machine,
            project,
            action,
            started_by=user.username,
            working_dir=working_dir,
            files=files,
            stack=managed,
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.action",
            f'Refused "{action}" of Compose project "{project}" on "{machine.name}": '
            "debcontrol runs in it",
            {"project": project, "action": action},
            denied=True,
        )
        raise _protected() from exc
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.stack.action",
        f'Started "{action}" of Compose project "{project}" on "{machine.name}"',
        {"project": project, "action": action},
    )
    return answer


@router.get("/projects/{project}/compose", dependencies=[_terminal])
async def docker_project_compose_api(
    request: Request,
    machine_id: uuid.UUID,
    project: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """The compose file(s) a project on the machine was started from."""
    if not is_project_name_valid(project):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such project.")
    machine = await _get_machine_or_404(machine_id, db, user)
    found = next((p for p in await _projects(request, db, machine) if p["name"] == project), None)
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such project.")
    app_settings = await get_or_create_app_settings(db)
    files = []
    for path in found["config_files"][:10]:
        result, error = await wait_task(
            request,
            docker_tasks.docker_compose_file.delay(str(machine.id), str(path)),
            app_settings.ssh_connect_timeout + 90,
        )
        files.append(
            {
                "path": path,
                "content": (result or {}).get("content") if error is None else None,
                "error": str(error) if error is not None else None,
            }
        )
    return {"project": project, "working_dir": found["working_dir"], "files": files}


class _ComposeFileSave(BaseModel):
    # One of the project's compose files, as GET .../compose lists them.
    path: str = Field(max_length=1024)
    content: str
    # Also run `docker compose up -d` afterwards (needs `action.updates`).
    up: bool = False


@router.put("/projects/{project}/compose", dependencies=[_terminal])
async def docker_project_compose_save_api(
    request: Request,
    machine_id: uuid.UUID,
    project: str,
    body: _ComposeFileSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Replace one compose file of a project found on the machine. The
    whole project is checked with `docker compose config` and the old
    text put back when it fails (422). Not for stacks debcontrol deploys:
    change those with PUT /stacks/{id}."""
    if not is_project_name_valid(project):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such project.")
    if body.up and not user.has_permission(Permission.ACTION_UPDATES):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed.")
    machine = await _get_machine_or_404(machine_id, db, user)
    _ready(machine)
    content = body.content.replace("\r\n", "\n")
    if len(content.encode()) > MAX_FILE_BYTES or "\0" in content:
        raise _bad("The compose file is too large (at most 512 KiB) or contains a NUL byte.")
    if any(s.name == project for s in await docker_stacks.list_stacks(db, machine.id)):
        raise _bad("This is a stack debcontrol deploys; change it with PUT /stacks/{id}.")
    try:
        await docker_jobs.check_project(db, machine, project)
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.project.compose_edit",
            f'Refused editing a compose file of "{project}" on "{machine.name}": '
            "debcontrol runs in it",
            {"project": project, "path": body.path},
            denied=True,
        )
        raise _protected() from exc
    found = next((p for p in await _projects(request, db, machine) if p["name"] == project), None)
    files = [str(f) for f in (found or {}).get("config_files") or []]
    if found is None or body.path not in files:
        raise _bad("That file is not one of this project's compose files.")
    working_dir = str(found["working_dir"] or "")
    app_settings = await get_or_create_app_settings(db)
    result, error = await wait_task(
        request,
        docker_tasks.docker_write_compose_file.delay(
            str(machine.id), project, body.path, content, working_dir, files
        ),
        app_settings.ssh_connect_timeout + 150,
    )
    if error is not None or result is None:
        step = str((result or {}).get("step") or "")
        await _audit(
            db,
            request,
            machine,
            "machine.docker.project.compose_edit",
            f'Editing compose file "{body.path}" of "{project}" on "{machine.name}" failed'
            + (f" ({step})" if step else ""),
            {"project": project, "path": body.path, "step": step or None},
            ok=False,
        )
        code = (
            status.HTTP_422_UNPROCESSABLE_CONTENT
            if step == "config"
            else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(status_code=code, detail=str(error or "?"))
    await _audit(
        db,
        request,
        machine,
        "machine.docker.project.compose_edit",
        f'Edited compose file "{body.path}" of "{project}" on "{machine.name}"',
        {"project": project, "path": body.path, "up": body.up},
    )
    answer: dict[str, Any] = {"saved": True, "path": body.path}
    if body.up:
        try:
            job = await docker_actions.stack_action(
                db,
                machine,
                project,
                "up",
                started_by=user.username,
                working_dir=working_dir,
                files=files,
            )
        except DockerCommandError as exc:
            raise _bad(str(exc)) from exc
        answer.update(_queued(job))
        await _audit(
            db,
            request,
            machine,
            "machine.docker.stack.action",
            f'Started "up" of Compose project "{project}" on "{machine.name}"',
            {"project": project, "action": "up"},
        )
    return answer


# --- Backups ----------------------------------------------------------------------


async def _backup_or_404(
    db: AsyncSession, machine: Machine, backup_id: uuid.UUID
) -> DockerBackup:
    backup = await docker_backups.get_backup(db, machine.id, backup_id)
    if backup is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup not found.")
    return backup


class _BackupSave(BaseModel):
    name: str = Field(max_length=64)
    # Empty on PUT: keep the stored one.
    repository: str = ""
    password: str = ""
    env: str = ""
    # On edit: true removes the stored variables (an empty `env` keeps them).
    clear_env: bool = False
    volumes: list[str] = Field(default_factory=list, max_length=100)
    paths: list[str] = Field(default_factory=list, max_length=100)
    excludes: list[str] = Field(default_factory=list, max_length=200)
    stop_containers: bool = False
    # List every snapshot in the repository (other machines' too).
    all_snapshots: bool = False
    enabled: bool = True
    keep_last: int | None = None
    keep_daily: int | None = None
    keep_weekly: int | None = None
    keep_monthly: int | None = None
    # Commands run with `docker exec` in `hook_container` before and after
    # the backup; left out (null) = keep the stored ones, "" = none.
    hook_container: str | None = Field(default=None, max_length=255)
    pre_command: str | None = Field(default=None, max_length=4000)
    post_command: str | None = Field(default=None, max_length=4000)


def _backup_form(body: _BackupSave) -> docker_backups.BackupForm:
    def keep(value: int | None) -> str:
        return "" if value is None else str(value)

    return docker_backups.BackupForm(
        name=body.name,
        repository=body.repository,
        password=body.password,
        env=body.env.replace("\r\n", "\n"),
        clear_env=body.clear_env,
        volumes="\n".join(body.volumes),
        paths="\n".join(body.paths),
        excludes="\n".join(body.excludes),
        stop_containers=body.stop_containers,
        all_snapshots=body.all_snapshots,
        enabled=body.enabled,
        keep_last=keep(body.keep_last),
        keep_daily=keep(body.keep_daily),
        keep_weekly=keep(body.keep_weekly),
        keep_monthly=keep(body.keep_monthly),
        hook_container=body.hook_container,
        pre_command=body.pre_command,
        post_command=body.post_command,
    )


def _backup_details(backup: DockerBackup) -> dict[str, Any]:
    return {
        "backup": backup.name,
        "repository": backup.repository_display,
        "volumes": backup.volumes,
        "paths": backup.paths,
        "hook_container": backup.hook_container,
        "commands": bool(backup.pre_command or backup.post_command),
    }


@router.get("/backups", dependencies=[_view])
async def docker_backups_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    machine = await _get_machine_or_404(machine_id, db, user)
    commands = user.has_permission(Permission.ACTION_TERMINAL)
    return [
        _backup(b, commands=commands) for b in await docker_backups.list_backups(db, machine.id)
    ]


@router.post("/backups", dependencies=[_terminal], status_code=status.HTTP_201_CREATED)
async def docker_backup_create_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _BackupSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    form = _backup_form(body)
    errors = form.validate(existing=None)
    if not errors and await docker_backups.name_taken(db, machine.id, form.name):
        errors.append("docker.backup.error.name_taken")
    if errors:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=errors)
    backup = DockerBackup(machine_id=machine.id, created_by=user.username)
    form.apply(backup)
    db.add(backup)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.backup.create",
        f'Created Docker backup "{backup.name}" on "{machine.name}"',
        _backup_details(backup),
    )
    return _backup(backup, commands=True)  # _terminal


@router.get("/backups/export", dependencies=[_terminal])
async def docker_backups_export_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Every backup's settings without secrets, as the web page's Export
    file. To import one, POST /backups with its fields plus `password`
    (and the repository when it came back as null: it had credentials)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    backups = await docker_backups.list_backups(db, machine.id)
    return docker_backups.export_definitions(backups, machine)


@router.get("/backups/{backup_id}", dependencies=[_view])
async def docker_backup_api(
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    jobs = await docker_jobs.list_jobs(db, machine.id, limit=20, ref_id=backup.id)
    commands = user.has_permission(Permission.ACTION_TERMINAL)
    return {**_backup(backup, commands=commands), "jobs": [_job(job) for job in jobs]}


@router.put("/backups/{backup_id}", dependencies=[_terminal])
async def docker_backup_save_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    body: _BackupSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Change a backup; an empty repository, password or env keeps the stored one."""
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    form = _backup_form(body)
    errors = form.validate(existing=backup)
    if not errors and await docker_backups.name_taken(
        db, machine.id, form.name, exclude=backup.id
    ):
        errors.append("docker.backup.error.name_taken")
    if errors:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=errors)
    form.apply(backup)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.backup.edit",
        f'Edited Docker backup "{backup.name}" on "{machine.name}"',
        _backup_details(backup),
    )
    return _backup(backup, commands=True)  # _terminal


@router.delete("/backups/{backup_id}", dependencies=[_terminal])
async def docker_backup_delete_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Forget the backup here; the repository and its snapshots stay."""
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    name = backup.name
    await db.delete(backup)
    await db.commit()
    await _audit(
        db,
        request,
        machine,
        "machine.docker.backup.delete",
        f'Deleted Docker backup "{name}" on "{machine.name}"',
        {"backup": name},
    )
    return {"ok": True}


@router.get("/backups/{backup_id}/snapshots", dependencies=[_view])
async def docker_backup_snapshots_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    task = docker_tasks.docker_backup_snapshots.delay(str(backup.id))
    result = await _wait(request, db, task, 330)
    snapshots: list[dict[str, Any]] = result.get("snapshots") or []
    return snapshots


class _RestoreRequest(BaseModel):
    snapshot: str = Field(max_length=64)
    # Empty: every volume / path of the backup.
    volumes: list[str] | None = None
    paths: list[str] | None = None
    delete: bool = False
    # The machine's name: a restore overwrites live data.
    confirm: str = ""


@router.post(
    "/backups/{backup_id}/restore", dependencies=[_terminal], status_code=status.HTTP_202_ACCEPTED
)
async def docker_backup_restore_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    body: _RestoreRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    if body.confirm.strip() != machine.name:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.backup.restore",
            f'Refused to restore Docker backup "{backup.name}": machine name not confirmed',
            {"backup": backup.name, "snapshot": body.snapshot},
            denied=True,
        )
        raise _bad('A restore needs the machine\'s name in "confirm".')
    _ready(machine)
    volumes = list(backup.volumes or []) if body.volumes is None else body.volumes
    paths = list(backup.paths or []) if body.paths is None else body.paths
    try:
        job = await docker_actions.restore_backup(
            db,
            machine,
            backup,
            body.snapshot,
            started_by=user.username,
            volumes=volumes,
            paths=paths,
            delete=body.delete,
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.backup.restore",
            f'Refused to restore Docker backup "{backup.name}": debcontrol uses those volumes',
            {"backup": backup.name, "snapshot": body.snapshot},
            denied=True,
        )
        raise _protected() from exc
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.backup.restore",
        f'Started restoring snapshot {body.snapshot[:12]} of Docker backup "{backup.name}" '
        f'on "{machine.name}"',
        {
            "backup": backup.name,
            "snapshot": body.snapshot,
            "volumes": volumes,
            "paths": paths,
            "delete": body.delete,
        },
    )
    return answer


@router.get("/backups/{backup_id}/export", dependencies=[_terminal])
async def docker_backup_export_api(
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    return docker_backups.export_definitions([backup], machine)


class _RestoreToRequest(BaseModel):
    snapshot: str = Field(max_length=64)
    # A directory inside the snapshot; "/" = all of it.
    source: str = Field(default="/", max_length=1024)
    # Exactly one of the two.
    volume: str = Field(default="", max_length=255)
    path: str = Field(default="", max_length=1024)
    delete: bool = False
    # The machine's name: a restore overwrites what is there.
    confirm: str = ""


@router.post(
    "/backups/{backup_id}/restore-to",
    dependencies=[_terminal],
    status_code=status.HTTP_202_ACCEPTED,
)
async def docker_backup_restore_to_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    body: _RestoreToRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Restore `source` of any snapshot in the repository (another
    machine's too) into one volume or host directory."""
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    details = {
        "backup": backup.name,
        "snapshot": body.snapshot,
        "source": body.source,
        "volume": body.volume or None,
        "path": body.path or None,
        "delete": body.delete,
    }
    if body.confirm.strip() != machine.name:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.backup.restore",
            f'Refused to restore from Docker backup "{backup.name}": machine name not confirmed',
            details,
            denied=True,
        )
        raise _bad('A restore needs the machine\'s name in "confirm".')
    _ready(machine)
    try:
        job = await docker_actions.restore_backup_to(
            db,
            machine,
            backup,
            body.snapshot,
            started_by=user.username,
            source=body.source,
            volume=body.volume,
            path=body.path,
            delete=body.delete,
        )
    except docker_jobs.ProtectedError as exc:
        await _audit(
            db,
            request,
            machine,
            "machine.docker.backup.restore",
            f'Refused to restore from Docker backup "{backup.name}": debcontrol uses that volume',
            details,
            denied=True,
        )
        raise _protected() from exc
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    target = f"volume {body.volume}" if body.volume else body.path
    await _audit(
        db,
        request,
        machine,
        "machine.docker.backup.restore",
        f'Started restoring {body.source} of snapshot {body.snapshot[:12]} '
        f'(Docker backup "{backup.name}") into {target} on "{machine.name}"',
        details,
    )
    return answer


class _BackupJobRequest(BaseModel):
    # check only: also read this share of the data (0-100).
    read_data_percent: int = Field(default=0, ge=0, le=100)


@router.post(
    "/backups/{backup_id}/{what}", dependencies=[_updates], status_code=status.HTTP_202_ACCEPTED
)
async def docker_backup_job_api(
    request: Request,
    machine_id: uuid.UUID,
    backup_id: uuid.UUID,
    what: Literal["run", "check", "forget", "verify"],
    body: _BackupJobRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Back up now, check the repository, prune it to the retention, or
    test-restore the newest snapshot into a temporary volume (`verify`)."""
    machine = await _get_machine_or_404(machine_id, db, user)
    backup = await _backup_or_404(db, machine, backup_id)
    _ready(machine)
    try:
        job = await docker_actions.backup_job(
            db,
            machine,
            backup,
            what,
            started_by=user.username,
            read_data_percent=body.read_data_percent if body else 0,
        )
    except docker_jobs.ProtectedError as exc:
        raise _protected() from exc
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    answer = _queued(job)
    await _audit(
        db,
        request,
        machine,
        f"machine.docker.backup.{what}",
        f'Started Docker backup job "{what}" of "{backup.name}" on "{machine.name}"',
        {"backup": backup.name},
    )
    return answer


# --- Files --------------------------------------------------------------------------

_KINDS = {"containers": "container", "volumes": "volume"}


def _target(kind: str, name: str) -> docker_files.Target:
    target_kind = _KINDS.get(kind)
    valid = (
        is_container_name_valid(name) if target_kind == "container" else is_volume_name_valid(name)
    )
    if target_kind is None or not valid:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
    return docker_files.Target(target_kind, name)  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]


def _path(path: str) -> str:
    try:
        return docker_files.normalize_path(path or "/")
    except DockerCommandError as exc:
        raise _bad("Invalid path.") from exc


async def _files(
    request: Request,
    db: AsyncSession,
    machine: Machine,
    op: str,
    target: docker_files.Target,
    path: str,
    **extra: str,
) -> tuple[dict[str, Any] | None, str | None]:
    _ready(machine)
    app_settings = await get_or_create_app_settings(db)
    result, error = await wait_task(
        request,
        docker_tasks.docker_files_task.delay(
            str(machine.id), op, target.kind, target.name, path, **extra
        ),
        app_settings.ssh_connect_timeout + 330,
    )
    return result, str(error) if error is not None else None


def _file_error(error: str) -> HTTPException:
    if error in ("too_large", "The file is too large for this."):
        return HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=error)
    return HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)


@router.get("/{kind}/{name}/files", dependencies=[_terminal])
async def docker_files_list_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    path: str = "/",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """A folder in a container or volume (`kind`: containers / volumes)."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(path)
    result, error = await _files(request, db, machine, "list", target, path)
    if error is not None:
        raise _file_error(error)
    return {"path": path, "entries": (result or {}).get("entries") or []}


@router.get("/{kind}/{name}/files/content", dependencies=[_terminal])
async def docker_file_read_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    path: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """One file, base64-encoded, with its mode and owner. Audited like a
    download."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(path)
    result, error = await _files(request, db, machine, "download", target, path)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.download",
        f'Downloaded {path} from {target.kind} "{name}" on "{machine.name}"',
        {"kind": target.kind, "name": name, "path": path, **({"error": error} if error else {})},
        ok=error is None,
    )
    if error is not None or result is None:
        raise _file_error(error or "?")
    return {
        "path": path,
        "size": result.get("size"),
        "mode": result.get("mode"),
        "uid": result.get("uid"),
        "gid": result.get("gid"),
        "sha256": result.get("sha256"),
        "content_b64": result.get("data_b64") or "",
    }


class _FileWrite(BaseModel):
    path: str = Field(max_length=4096)
    content_b64: str
    # The file's sha256 as read (GET .../files/content): nothing is written,
    # and 409 is answered, when it changed on the machine since. Files up
    # to the editor's size only (docker_files.MAX_EDIT_BYTES).
    expect_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")


@router.put("/{kind}/{name}/files/content", dependencies=[_terminal])
async def docker_file_write_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    body: _FileWrite,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Write (create or replace) one file; an existing file keeps its owner
    and mode."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(body.path)
    if path == "/" or path.endswith("/"):
        raise _bad("Give a file path.")
    if len(body.content_b64) > (docker_files.MAX_UPLOAD_BYTES * 4) // 3 + 8:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too_large")
    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except ValueError as exc:
        raise _bad("content_b64 isn't valid base64.") from exc
    if len(data) > docker_files.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too_large")
    expect = (body.expect_sha256 or "").lower()
    if expect and len(data) > docker_files.MAX_EDIT_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too_large")
    _result, error = await _files(
        request,
        db,
        machine,
        "write",
        target,
        path,
        data_b64=base64.b64encode(data).decode(),
        **({"expect_sha256": expect} if expect else {}),
    )
    conflict = error == "changed"
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.write",
        f'Saved {path} in {target.kind} "{name}" on "{machine.name}"'
        if not conflict
        else f'Did not save {path} in {target.kind} "{name}" on "{machine.name}": '
        "it changed on the machine since it was read",
        {
            "kind": target.kind,
            "name": name,
            "path": path,
            "bytes": len(data),
            **({"conflict": True} if conflict else {}),
        },
        ok=error is None,
    )
    if conflict:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The file changed on the machine since it was read; nothing was written.",
        )
    if error is not None:
        raise _file_error(error)
    return {"ok": True, "path": path, "bytes": len(data)}


class _UploadFile(BaseModel):
    # Relative to the folder uploaded to; may hold subfolders ("a/b.txt").
    path: str = Field(max_length=4096)
    content_b64: str


class _Upload(BaseModel):
    path: str = Field(max_length=4096)
    files: list[_UploadFile] = Field(min_length=1, max_length=docker_files.MAX_UPLOAD_FILES)


@router.post("/{kind}/{name}/files/upload", dependencies=[_terminal])
async def docker_files_upload_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    body: _Upload,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Several files (and the subfolders they name) into folder `path` in
    one go, as the web page's folder upload does: up to
    `MAX_UPLOAD_FILES` files and `MAX_UPLOAD_BYTES` in all, new files
    owned by root (644, folders 755), existing ones replaced."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    directory = _path(body.path)
    files: list[tuple[str, bytes]] = []
    total = 0
    for item in body.files:
        if len(item.content_b64) > (docker_files.MAX_UPLOAD_BYTES * 4) // 3 + 8:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too_large")
        try:
            relative = docker_files.relative_upload_path(item.path)
            data = base64.b64decode(item.content_b64, validate=True)
        except DockerCommandError as exc:
            raise _bad(f"Invalid file path: {item.path[:200]!r}") from exc
        except ValueError as exc:
            raise _bad("content_b64 isn't valid base64.") from exc
        total += len(data)
        if total > docker_files.MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too_large")
        files.append((relative, data))
    try:
        tar = docker_files.build_upload_tar(files)
    except DockerCommandError as exc:
        raise _bad(str(exc)) from exc
    _result, error = await _files(
        request, db, machine, "unpack", target, directory, data_b64=base64.b64encode(tar).decode()
    )
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.write",
        f'Uploaded {len(files)} files to {directory} in {target.kind} "{name}" '
        f'on "{machine.name}"',
        {
            "kind": target.kind,
            "name": name,
            "path": directory,
            "files": len(files),
            "names": [relative for relative, _data in files[:50]],
            "bytes": total,
        },
        ok=error is None,
    )
    if error is not None:
        raise _file_error(error)
    return {"ok": True, "path": directory, "files": len(files), "bytes": total}


@router.get(
    "/{kind}/{name}/files/archive",
    dependencies=[_terminal],
    response_class=Response,
    responses={200: {"content": {"application/gzip": {}}}},
)
async def docker_folder_archive_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    path: str = "/",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    """A folder with everything in it as a .tar.gz (owners and modes kept),
    up to `MAX_DOWNLOAD_BYTES` before compression (413 beyond). Audited
    like a download."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(path)
    result, error = await _files(request, db, machine, "archive", target, path)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.download",
        f'Downloaded folder {path} from {target.kind} "{name}" on "{machine.name}"',
        {
            "kind": target.kind,
            "name": name,
            "path": path,
            "archive": True,
            **({"error": error} if error else {}),
        },
        ok=error is None,
    )
    if error is not None or result is None:
        raise _file_error(error or "?")
    filename = docker_files.archive_filename(target, path)
    return Response(
        content=base64.b64decode(str(result.get("data_b64") or "")),
        media_type="application/gzip",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename, safe='')}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


class _Mkdir(BaseModel):
    path: str = Field(max_length=4096)


@router.post("/{kind}/{name}/files/mkdir", dependencies=[_terminal])
async def docker_file_mkdir_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    body: _Mkdir,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(body.path)
    folder = posixpath.basename(path)
    if path == "/" or folder in ("", ".", ".."):
        raise _bad("Give the new folder's path.")
    _result, error = await _files(request, db, machine, "mkdir", target, path)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.mkdir",
        f'Created folder {path} in {target.kind} "{name}" on "{machine.name}"',
        {"kind": target.kind, "name": name, "path": path},
        ok=error is None,
    )
    if error is not None:
        raise _file_error(error)
    return {"ok": True, "path": path}


@router.delete("/{kind}/{name}/files", dependencies=[_terminal])
async def docker_file_delete_api(
    request: Request,
    machine_id: uuid.UUID,
    kind: str,
    name: str,
    path: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Delete a file or a folder with everything in it."""
    target = _target(kind, name)
    machine = await _get_machine_or_404(machine_id, db, user)
    path = _path(path)
    if path == "/":
        raise _bad("Refusing to delete the root.")
    _result, error = await _files(request, db, machine, "delete", target, path)
    await _audit(
        db,
        request,
        machine,
        "machine.docker.file.delete",
        f'Deleted {path} in {target.kind} "{name}" on "{machine.name}"',
        {"kind": target.kind, "name": name, "path": path},
        ok=error is None,
    )
    if error is not None:
        raise _file_error(error)
    return {"ok": True}


# Keep `DockerJobKind` importable from here for scripts reading job kinds.
JOB_KINDS = tuple(kind.value for kind in DockerJobKind)
