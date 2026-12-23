"""The Celery task behind Find in the network (`app.services.network_scan`):
the worker is where debcontrol's own connections to the machines come from,
so it sees the network the same way."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

from app.services import network_scan
from app.tasks.celery_app import celery_app

SCAN_SECONDS = 45


async def _scan_network(network: str, port: int) -> list[dict[str, Any]]:
    async with asyncio.timeout(SCAN_SECONDS):
        return await network_scan.scan(ipaddress.IPv4Network(network), port)


@celery_app.task(name="app.tasks.network_scan.scan_network", time_limit=SCAN_SECONDS + 15)
def scan_network(network: str, port: int) -> list[dict[str, Any]]:
    return asyncio.run(_scan_network(network, port))
