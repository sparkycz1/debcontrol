"""REST API for a search through the journals of several machines
(`app.services.log_search`), the same as the Logs page: `action.terminal`,
limited to the machines the token's account can see, audited as
`logs.search`.

- `GET /api/v1/logs/search?q=&unit=&priority=&since=&until=&range=&group_id=
  &machine_id=&machines=` — the newest matching lines, oldest first.
  `since`/`until` are ISO 8601 times and go together; without them `range`
  (15m, 1h, 6h, 24h, 7d or 30d) counts back from now. At least one of `q`,
  `unit` and `priority` is needed. `problems` names the machines that
  could not be read and why; `cut` the ones with more matches than one
  machine may add."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import log_search
from app.web.routes.log_search import run_search

router = APIRouter(prefix="/api/v1")


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


@router.get(
    "/logs/search",
    dependencies=[Depends(require_api_permission(Permission.ACTION_TERMINAL))],
)
async def search_logs_api(
    request: Request,
    q: str = Query("", max_length=log_search.MAX_TEXT_LENGTH),
    unit: str = Query("", max_length=200),
    priority: str = Query("", pattern="^(|emerg|alert|crit|err|warning|notice|info|debug)$"),
    since: datetime | None = None,
    until: datetime | None = None,
    range_key: str = Query(
        log_search.DEFAULT_RANGE, alias="range", pattern="^(15m|1h|6h|24h|7d|30d)$"
    ),
    group_id: uuid.UUID | None = None,
    machine_id: list[uuid.UUID] = Query([], max_length=log_search.MAX_MACHINES),
    machines: str = Query("", max_length=500),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    since, until = _aware(since), _aware(until)
    if (since is None) != (until is None) or (since and until and since >= until):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="since and until go together, and since comes first.",
        )
    query = log_search.make_query(q, unit, priority, since, until, range_key)
    if unit.strip() and not query.unit:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, detail="unit: not a systemd unit name"
        )
    if query.is_empty:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Give q, unit or priority."
        )
    chosen, too_many = await log_search.choose_machines(
        db, user, group_id=group_id, names=machines, machine_ids=machine_id
    )
    names = {str(m.id): m.name for m in chosen}
    answer: dict[str, Any] = {"lines": [], "problems": {}, "cut": [], "more": False}
    if chosen:
        try:
            answer = await run_search(request, db, chosen, query, via=" via the API")
        except CeleryTimeoutError:
            raise HTTPException(
                status.HTTP_504_GATEWAY_TIMEOUT, detail="The search did not finish in time."
            ) from None
    return {
        "since": query.since.isoformat(),
        "until": query.until.isoformat(),
        "machines_searched": len(chosen),
        # More machines matched than one search reads.
        "machines_left_out": too_many,
        "lines": [
            {
                "at": datetime.fromtimestamp(line["at_us"] / 1_000_000, UTC).isoformat(),
                "machine_id": line["machine_id"],
                "machine_name": names.get(line["machine_id"]),
                "source": line["source"],
                "priority": line["priority"],
                "message": line["message"],
            }
            for line in answer["lines"]
        ],
        "older_lines_left_out": answer["more"],
        "cut": [{"machine_id": m, "machine_name": names.get(m)} for m in answer["cut"]],
        "problems": [
            {"machine_id": m, "machine_name": names.get(m), "problem": code}
            for m, code in answer["problems"].items()
        ],
    }
