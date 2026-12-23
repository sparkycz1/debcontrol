"""Logs — one search through the journals of all the machines the account
can see (`app.services.log_search`).

- `GET /logs` — the form; once something is asked for, the page loads the
  answer from
- `GET /logs/results` — the matching lines, a fragment. Waiting for the
  machines takes seconds, so the page itself doesn't.

Both need `action.terminal`, like the Logs tab of one machine."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user, require_permission
from app.db.models.machine import Machine
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import log_search
from app.services.access_scope import groups_visible_to
from app.tasks import log_search as tasks
from app.tasks.wait import task_answer
from app.web.templating import parse_local_input, templates

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/logs", dependencies=[Depends(require_permission(Permission.ACTION_TERMINAL))]
)

_LEVELS = {0: "error", 1: "error", 2: "error", 3: "error", 4: "warn", 5: "notice", 7: "debug"}


def _group(text: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(text) if text else None
    except ValueError:
        return None


def _time(text: str) -> datetime | None:
    try:
        return parse_local_input(text) if text.strip() else None
    except ValueError:
        return None


async def run_search(
    request: Request,
    db: AsyncSession,
    machines: list[Machine],
    query: log_search.Query,
    *,
    via: str = "",
) -> dict[str, Any]:
    """Audit the search and wait for its answer
    (`app.tasks.log_search._search_logs`). Raises Celery's TimeoutError."""
    names = [m.name for m in machines]
    await log_event(
        db,
        request=request,
        action="logs.search",
        summary=(
            f"Searched the journals of {len(machines)} machines{via}"
            if len(machines) != 1
            else f'Searched the journal of "{names[0]}"{via}'
        ),
        details={**query.as_audit_details(), "machines": names[:50]},
    )
    pending = tasks.search_logs.delay([str(m.id) for m in machines], **query.as_task_arguments())
    answer: dict[str, Any] = await task_answer(pending, timeout=tasks.SEARCH_SECONDS + 15)
    return answer


def _filters(
    q: str = Query("", max_length=log_search.MAX_TEXT_LENGTH),
    unit: str = Query("", max_length=200),
    priority: str = "",
    group: str = "",
    machines: str = Query("", max_length=500),
    range_key: str = Query(log_search.DEFAULT_RANGE, alias="range"),
    start: str = "",
    end: str = "",
) -> dict[str, str]:
    custom = _time(start) is not None and _time(end) is not None
    return {
        "q": q,
        "unit": unit,
        "priority": priority if priority in log_search.PRIORITIES else "",
        "group": group,
        "machines": machines,
        "range": range_key if range_key in log_search.RANGES else log_search.DEFAULT_RANGE,
        "start": start if custom else "",
        "end": end if custom else "",
    }


def _query(filters: dict[str, str]) -> log_search.Query:
    return log_search.make_query(
        filters["q"],
        filters["unit"],
        filters["priority"],
        _time(filters["start"]),
        _time(filters["end"]),
        filters["range"],
    )


@router.get("")
async def log_search_page(
    request: Request,
    filters: dict[str, str] = Depends(_filters),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    groups = (await db.scalars(await groups_visible_to(db, current_user))).all()
    query = _query(filters)
    return templates.TemplateResponse(
        request,
        "logs/search.html",
        {
            "filters": filters,
            "groups": sorted(groups, key=lambda g: g.name.lower()),
            "ranges": list(log_search.RANGES),
            "priorities": log_search.PRIORITIES,
            "asked": bool(request.url.query),
            "empty": query.is_empty,
            "bad_unit": bool(filters["unit"].strip()) and not query.unit,
            "results_query": urlencode({k: v for k, v in filters.items() if v}),
        },
    )


@router.get("/results")
async def log_search_results(
    request: Request,
    filters: dict[str, str] = Depends(_filters),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    query = _query(filters)
    if query.is_empty:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Nothing to look for.")
    machines, too_many = await log_search.choose_machines(
        db, current_user, group_id=_group(filters["group"]), names=filters["machines"]
    )
    context: dict[str, Any] = {
        "machine_count": len(machines),
        "too_many": too_many,
        "max_machines": log_search.MAX_MACHINES,
        "lines": [],
        "problems": [],
        "cut": [],
        "timed_out": False,
    }
    if machines:
        by_id = {str(m.id): m.name for m in machines}
        try:
            answer = await run_search(request, db, machines, query)
        except CeleryTimeoutError:
            context["timed_out"] = True
        except Exception:
            # A 5xx answer would leave "asking the machines…" on the page.
            logger.exception("The log search failed")
            context["failed"] = True
        else:
            context |= {
                "lines": [
                    {
                        "machine_id": line["machine_id"],
                        "machine": by_id.get(line["machine_id"], ""),
                        "at": datetime.fromtimestamp(line["at_us"] / 1_000_000, UTC),
                        "source": line["source"],
                        "level": _LEVELS.get(line["priority"]),
                        "segments": log_search.segments(line["message"], query.text),
                    }
                    for line in answer["lines"]
                ],
                "more": answer["more"],
                "cut": [by_id[m] for m in answer["cut"] if m in by_id],
                "problems": sorted(
                    (by_id[m], code) for m, code in answer["problems"].items() if m in by_id
                ),
            }
    return templates.TemplateResponse(request, "logs/_results.html", context)
