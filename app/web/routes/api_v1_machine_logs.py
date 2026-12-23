"""REST API for a machine's logs: the journal, log files and container logs.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

# NOT the builtin `TimeoutError` — `celery.exceptions.TimeoutError` does not
# subclass it, so catching the builtin around `AsyncResult.get(timeout=...)`
# would silently never match.
from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.core.config import get_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.user import User
from app.db.session import get_db
from app.ssh import logs as ssh_logs
from app.tasks import log_jobs
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import action_terminal, get_machine_or_404

router = APIRouter(prefix="/api/v1")


@router.get("/machines/{machine_id}/logs", dependencies=[action_terminal])
async def machine_logs_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    path: str = "",
    lines: int = ssh_logs.DEFAULT_LINE_LIMIT,
    search: str = "",
    since: str = "",
    until: str = "",
    container: str = "",
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
    level: str = "",
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The API equivalent of `GET /machines/{id}/logs` — journal by default
    (`priority` = a journalctl level such as `err` shows that level and
    worse, `unit` = one systemd unit, `boot` = 0 for this boot or -1, -2, …
    for earlier ones, `hide_own=true` drops debcontrol's own SSH logins),
    one allow-listed file when `path` is given, or one Docker container's
    logs when `container` is given (`@<project>` merges a Compose project's
    containers, sorted by time). `level` (`error`, or `warn` for warnings
    and errors) filters a file's or a container's lines. `lines` goes up to
    20000 (the web page's download). A journal read also returns `entries`
    (`{"text", "priority"}` per line, journald priority 0-7) and `hidden`. Gated behind
    `ACTION_TERMINAL`, same as the web route, not `MACHINE_VIEW` — see
    `app.ssh.logs`'s module docstring for why. Never stored anywhere."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before viewing logs.",
        )

    clamped_lines = max(1, min(lines, ssh_logs.MAX_DOWNLOAD_LINES))
    level_option = (
        {"level": ssh_logs.normalize_level(level)} if ssh_logs.normalize_level(level) else {}
    )
    output: str | None = None
    error: str | None = None
    extra: dict[str, object] = {}
    try:
        if container.strip():
            async_result = log_jobs.view_machine_docker_logs.delay(
                str(machine.id),
                container=container.strip(),
                lines=clamped_lines,
                search=search,
                since=since,
                until=until,
                **level_option,
            )
        elif path.strip():
            async_result = log_jobs.view_machine_log_file.delay(
                str(machine.id),
                path=path.strip(),
                lines=clamped_lines,
                search=search,
                **level_option,
            )
        else:
            journal_options: dict[str, object] = {}
            if ssh_logs.normalize_priority(priority):
                journal_options["priority"] = ssh_logs.normalize_priority(priority)
            if ssh_logs.normalize_unit(unit):
                journal_options["unit"] = ssh_logs.normalize_unit(unit)
            if ssh_logs.normalize_boot(boot):
                journal_options["boot"] = ssh_logs.normalize_boot(boot)
            if hide_own:
                journal_options["hide_own"] = True
            async_result = log_jobs.view_machine_journal.delay(
                str(machine.id),
                lines=clamped_lines,
                search=search,
                since=since,
                until=until,
                **journal_options,
            )
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict):
            if result.get("ok"):
                output = str(result.get("output") or "")
                if "entries" in result:
                    extra = {"entries": result["entries"], "hidden": result.get("hidden", 0)}
            else:
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The command did not finish in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.logs.view",
        summary=(
            f'Viewed Docker logs of "{container.strip()}" on "{machine.name}"'
            if container.strip()
            else f'Viewed log file "{path.strip()}" on "{machine.name}"'
            if path.strip()
            else f'Viewed journal on "{machine.name}"'
        ),
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"search": search} if search.strip() else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"output": output or "", **extra}


@router.get("/machines/{machine_id}/logs/browse", dependencies=[action_terminal])
async def machine_logs_browse_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    path: str = "",
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The API equivalent of `GET /machines/{id}/logs/browse` — lists what's
    directly inside an allowed directory (defaulting to the first configured
    `LOG_FILE_ALLOWED_PATHS` entry) so a script doesn't need a file's exact
    path already known either. Gated behind `ACTION_TERMINAL`, same as the
    rest of the Logs API. Never stored anywhere."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    allowed_paths = get_settings().log_file_allowed_path_list
    current_path = path.strip() or (allowed_paths[0] if allowed_paths else "")

    if not machine.host_key_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before browsing logs.",
        )
    if not current_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No allowed log paths are configured.",
        )

    entries: list[dict[str, object]] = []
    error: str | None = None
    try:
        async_result = log_jobs.browse_machine_log_directory.delay(
            str(machine.id), path=current_path
        )
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict):
            if result.get("ok"):
                entries = list(result.get("entries") or [])
            else:
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The command did not finish in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.logs.browse",
        summary=f'Browsed "{current_path}" on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"path": current_path, "entries": entries}
