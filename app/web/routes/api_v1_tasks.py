"""REST API for the Tasks page (`app/web/routes/tasks.py`), same permission
and same scope.

- `GET /api/v1/tasks?view=active|failed|all&kind=&limit=` — what is running
  and waiting (the default; running first), what failed, or everything of
  the last seven days, newest first. Each has `kind` (`update`, `docker`,
  `tune_up`, `config_backup`, `audit`, `runbook`, `schedule`), `state`
  (`waiting`, `running`, `done`, `failed`, `cancelled`), `detail` (a Docker
  job's kind, an update's strategy), `target`, the machine, who started it,
  `error`, its times and `url`, the page with its output. Runbooks need
  `runbook.run` or `action.terminal`, scheduled tasks `scheduling.view`;
  without it they are left out.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import task_center

router = APIRouter(prefix="/api/v1")


@router.get("/tasks", dependencies=[Depends(require_api_permission(Permission.MACHINE_VIEW))])
async def tasks_api(
    view: Literal["active", "failed", "all"] = "active",
    kind: Literal[
        "update", "docker", "tune_up", "config_backup", "audit", "runbook", "schedule"
    ]
    | None = None,
    limit: int = Query(default=task_center.LIMIT, ge=1, le=task_center.LIMIT),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    """What debcontrol is doing, did, or failed to do, across every machine
    the token's account can see."""
    return [
        task.as_dict() for task in await task_center.listing(db, user, view, kind=kind, limit=limit)
    ]
