"""REST API for finding machines in the network
(`app.services.network_scan`), the same as Machines → Find in the network:
`machine.manage`, audited as `network.scan`.

- `POST /api/v1/network-scan` `{"network": "192.168.1.0/24", "port": 22}` —
  every address with an SSH server, the ones not managed yet first.
  Private IPv4 networks of at most 1024 addresses (/22). Takes up to
  about 45 seconds. `managed` with no `machine_id` is a machine outside the
  account's groups."""

from __future__ import annotations

from typing import Any

from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import network_scan
from app.web.routes.network_scan import run_scan

router = APIRouter(prefix="/api/v1")


class NetworkScanRequest(BaseModel):
    network: str = Field(max_length=64)
    port: int = Field(default=22, ge=1, le=65535)


@router.post(
    "/network-scan", dependencies=[Depends(require_api_permission(Permission.MACHINE_MANAGE))]
)
async def scan_network_api(
    request: Request,
    payload: NetworkScanRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    try:
        network = network_scan.parse_network(payload.network)
    except network_scan.NetworkNotAllowedError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    try:
        found = await run_scan(request, db, user, network, payload.port, via=" via the API")
    except CeleryTimeoutError, TimeoutError:
        raise HTTPException(
            status.HTTP_504_GATEWAY_TIMEOUT, detail="The scan did not finish in time."
        ) from None
    return {
        "network": str(network),
        "port": payload.port,
        "found": [row.as_dict() for row in found],
    }
