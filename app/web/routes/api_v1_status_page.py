"""REST API for the public status page's settings.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.app_settings import AppSettings
from app.db.models.user import User
from app.db.session import get_db
from app.services import status_page
from app.services.access_scope import visible_machines_by_ids
from app.web.routes.api_v1_common import manage_machines

router = APIRouter(prefix="/api/v1")


class _StatusPage(BaseModel):
    enabled: bool = False
    title: str | None = Field(default=None, max_length=120)
    # A notice at the top of the page; null/empty = none.
    message: str | None = Field(default=None, max_length=500)
    show_latency: bool = False
    show_history: bool = False
    check_ids: list[uuid.UUID] = Field(default_factory=list, max_length=status_page.MAX_ITEMS)
    machine_ids: list[uuid.UUID] = Field(default_factory=list, max_length=status_page.MAX_ITEMS)
    # Replace the page's address; the old link stops working at once.
    new_link: bool = False


def _status_page_dict(app_settings: AppSettings) -> dict[str, object]:
    return {
        "enabled": app_settings.status_page_enabled,
        "title": app_settings.status_page_title,
        "message": app_settings.status_page_message,
        "show_latency": app_settings.status_page_show_latency,
        "show_history": app_settings.status_page_show_history,
        "path": (
            f"/status/{app_settings.status_page_token}"
            if app_settings.status_page_enabled and app_settings.status_page_token
            else None
        ),
        "check_ids": [str(i) for i in status_page.chosen_check_ids(app_settings)],
        "machine_ids": [str(i) for i in status_page.chosen_machine_ids(app_settings)],
    }


@router.get("/status-page", dependencies=[manage_machines])
async def get_status_page_api(db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    """The status page's setup: whether it is on, its `path` (the public
    address, with the token), and the checks and machines it shows. The
    page itself is `GET <path>` (HTML) or `<path>.json`, without a token
    header."""
    return _status_page_dict(await get_or_create_app_settings(db))


@router.put("/status-page", dependencies=[manage_machines])
async def set_status_page_api(
    request: Request,
    payload: _StatusPage,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Set the status page up. Machines outside the account's scope are
    dropped. Turning it on creates its address; `new_link` replaces it."""
    app_settings = await get_or_create_app_settings(db)
    machines = await visible_machines_by_ids(db, user, payload.machine_ids)
    app_settings.status_page_enabled = payload.enabled
    app_settings.status_page_title = (payload.title or "").strip()[:120] or None
    app_settings.status_page_message = (payload.message or "").strip()[:500] or None
    app_settings.status_page_show_latency = payload.show_latency
    app_settings.status_page_show_history = payload.show_history
    app_settings.status_page_check_ids = [str(i) for i in payload.check_ids]
    app_settings.status_page_machine_ids = [str(m.id) for m in machines]
    replaced = bool(payload.new_link and app_settings.status_page_token)
    if payload.enabled and (payload.new_link or not app_settings.status_page_token):
        app_settings.status_page_token = status_page.new_token()
    await db.commit()
    status_page.invalidate()
    await log_event(
        db,
        request=request,
        action="status_page.update",
        summary=(
            "Status page turned on or changed" if payload.enabled else "Status page turned off"
        ),
        details={
            "enabled": payload.enabled,
            "checks": len(payload.check_ids),
            "machine_count": len(machines),
            "link_replaced": replaced,
            "show_latency": payload.show_latency,
            "show_history": payload.show_history,
            "message": bool(app_settings.status_page_message),
        },
    )
    return _status_page_dict(app_settings)
