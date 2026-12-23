"""Machines → **Find in the network** (`app.services.network_scan`).

- `GET /machines/discover` — the form, with the networks of the machines
  already managed as suggestions.
- `POST /machines/discover` — scan one network and show what answered.

Both need `machine.manage`; a scan is audited as `network.scan`."""

from __future__ import annotations

import ipaddress
from typing import Any

from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, Form, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user, require_permission
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import network_scan
from app.tasks import network_scan as tasks
from app.tasks.wait import task_answer
from app.web.templating import t, templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_MANAGE))])


async def run_scan(
    request: Request,
    db: AsyncSession,
    user: User,
    network: ipaddress.IPv4Network,
    port: int,
    *,
    via: str = "",
) -> list[network_scan.Found]:
    """Audit the scan and wait for it. Raises TimeoutError (the worker's
    own limit) or Celery's (the worker did not get to it)."""
    await log_event(
        db,
        request=request,
        action="network.scan",
        summary=f"Searched {network} for machines with SSH on port {port}{via}",
        details={"network": str(network), "port": port},
    )
    rows = await task_answer(
        tasks.scan_network.delay(str(network), port), timeout=tasks.SCAN_SECONDS + 10
    )
    return await network_scan.compare(db, user, rows)


async def _page(
    request: Request,
    db: AsyncSession,
    user: User,
    *,
    status_code: int = status.HTTP_200_OK,
    **context: Any,
) -> Response:
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    suggestions = await network_scan.suggestions(db, user)
    response = templates.TemplateResponse(
        request,
        "machines/discover.html",
        {
            "network": suggestions[0] if suggestions else "",
            "port": "22",
            "error": None,
            "found": None,
            **context,
            "suggestions": suggestions,
            "csrf_token": csrf_token,
        },
        status_code=status_code,
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("/machines/discover")
async def network_scan_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    return await _page(request, db, current_user)


@router.post("/machines/discover", dependencies=[Depends(verify_csrf)])
async def network_scan_submit(
    request: Request,
    network: str = Form("", max_length=64),
    port: str = Form("22", max_length=5),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    async def refused(code: str, status_code: int) -> Response:
        return await _page(
            request, db, current_user,
            network=network, port=port, status_code=status_code,
            error=t(request, f"network_scan.error.{code}"),
        )

    try:
        wanted = network_scan.parse_network(network)
    except network_scan.NetworkNotAllowedError as exc:
        return await refused(exc.code, status.HTTP_400_BAD_REQUEST)
    if not (port.isascii() and port.isdecimal() and 0 < int(port) < 65536):
        return await refused("port", status.HTTP_400_BAD_REQUEST)
    try:
        found = await run_scan(request, db, current_user, wanted, int(port))
    except CeleryTimeoutError, TimeoutError:
        return await refused("timed_out", status.HTTP_504_GATEWAY_TIMEOUT)
    return await _page(
        request, db, current_user, network=str(wanted), port=port, found=found
    )
