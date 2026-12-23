"""Health → **Power**: what each physical machine draws, and what that costs
a month (`app.services.power_costs`). Limited to the machines the account
can see."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user, require_permission
from app.core.app_settings import get_or_create_app_settings
from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import power_costs
from app.services.access_scope import machines_visible_to
from app.web.routes.health_tune_up import health_tabs
from app.web.templating import templates

router = APIRouter(dependencies=[Depends(require_permission(Permission.MACHINE_VIEW))])


async def overview_for(db: AsyncSession, user: User) -> power_costs.Overview:
    query = await machines_visible_to(db, user)
    machines = (
        await db.execute(
            query.options(*without_details(Machine.ipmi)).where(
                Machine.is_active.is_(True), Machine.is_physical.is_(True)
            )
        )
    ).scalars()
    return await power_costs.load(db, machines, await get_or_create_app_settings(db))


@router.get("/health/power")
async def power_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    return templates.TemplateResponse(
        request,
        "health/power.html",
        {
            "overview": await overview_for(db, current_user),
            "window_days": power_costs.WINDOW_DAYS,
            "tabs": health_tabs(request),
            "active_tab": "power",
        },
    )
