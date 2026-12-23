"""REST API for what the machines' electricity costs
(`app.services.power_costs`), the same numbers as Health → Power, scoped to
the machines the token's account can see (`machine.view`).

- `GET /api/v1/power` — every physical machine's average draw, its energy
  over up to the last 30 days, and what a month like that uses and costs,
  with the sums. `measured` is true where the machine's BMC measures the
  draw; the others are estimates. Costs are null until a price per kWh is
  set (`electricity_price` in `PATCH /api/v1/settings`)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import power_costs
from app.web.routes.power import overview_for

router = APIRouter(prefix="/api/v1")


@router.get("/power", dependencies=[Depends(require_api_permission(Permission.MACHINE_VIEW))])
async def get_power_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> dict[str, Any]:
    return power_costs.as_dict(await overview_for(db, user))
