"""Finding machines in the network that debcontrol does not manage yet
(Machines → Find in the network).

`app.tasks.network_scan` tries the SSH port of every address of one subnet,
from the worker, and reads the greeting an SSH server sends by itself: no
sign-in is attempted and nothing is installed or stored. Only private IPv4
networks of at most `MAX_ADDRESSES` addresses, so that debcontrol can't be
turned against the internet. Who may: `machine.manage`, the permission for
adding a machine; each scan is audited as `network.scan`.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import socket
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.user import User
from app.services import fleet_map
from app.services.access_scope import allowed_group_ids, machines_visible_to

MIN_PREFIX = 22
MAX_ADDRESSES = 2 ** (32 - MIN_PREFIX)
_ALLOWED = tuple(
    ipaddress.IPv4Network(network)
    # Private networks, and the shared range that overlay networks use.
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)
_AT_ONCE = 256
_CONNECT_SECONDS = 1.5
_GREETING_SECONDS = 2.0
_NAME_SECONDS = 2.0
_MAX_GREETING = 255


class NetworkNotAllowedError(ValueError):
    """`code` is the i18n key suffix (`network_scan.error.<code>`)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_network(text: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.IPv4Network(text.strip(), strict=False)
    except ValueError:
        raise NetworkNotAllowedError(
            "invalid", "Not an IPv4 network, such as 192.168.1.0/24."
        ) from None
    if not any(network.subnet_of(allowed) for allowed in _ALLOWED):
        raise NetworkNotAllowedError("not_private", "Only a private network can be scanned.")
    if network.prefixlen < MIN_PREFIX:
        raise NetworkNotAllowedError(
            "too_big", f"At most {MAX_ADDRESSES} addresses (/{MIN_PREFIX}) at once."
        )
    return network


# --- Scanning (in the worker) ---------------------------------------------------


async def _greeting(address: str, port: int) -> str | None:
    """What the SSH server at `address` says first, None when there is none."""
    try:
        async with asyncio.timeout(_CONNECT_SECONDS):
            reader, writer = await asyncio.open_connection(address, port, limit=_MAX_GREETING)
    except OSError, TimeoutError:
        return None
    try:
        async with asyncio.timeout(_GREETING_SECONDS):
            line = await reader.readline()
    except OSError, TimeoutError, ValueError:
        return None
    finally:
        writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            async with asyncio.timeout(1):
                await writer.wait_closed()
    text = line.decode("ascii", errors="replace").strip()
    return text if text.startswith("SSH-") else None


async def _name_of(address: str) -> str | None:
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(_NAME_SECONDS):
            name, _ = await loop.getnameinfo((address, 0), socket.NI_NAMEREQD)
    except OSError, TimeoutError:
        return None
    return name


async def scan(network: ipaddress.IPv4Network, port: int) -> list[dict[str, Any]]:
    """The addresses of `network` where an SSH server answers: `address`,
    `software` and the `name` the DNS knows it by."""
    slots = asyncio.Semaphore(_AT_ONCE)

    async def look(address: str) -> dict[str, Any] | None:
        async with slots:
            greeting = await _greeting(address, port)
        if greeting is None:
            return None
        return {
            "address": address,
            "software": greeting.split("-", 2)[-1][:100],
            "name": await _name_of(address),
        }

    found = await asyncio.gather(*(look(str(address)) for address in network.hosts()))
    return [row for row in found if row is not None]


# --- Comparing with the managed machines ----------------------------------------


@dataclass(frozen=True)
class Found:
    address: str
    software: str
    name: str | None
    managed: bool
    # Only for a machine the account may see.
    machine_id: uuid.UUID | None = None
    machine_name: str | None = None

    @property
    def suggested_name(self) -> str:
        """The name to add it under: the first part of its DNS name."""
        first = (self.name or "").split(".", 1)[0]
        return first if re.fullmatch(r"[A-Za-z0-9_-]{1,63}", first) else self.address

    def as_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "software": self.software,
            "name": self.name,
            "managed": self.managed,
            "machine_id": str(self.machine_id) if self.machine_id else None,
            "machine_name": self.machine_name,
        }


def _addresses(machine: Machine) -> set[str]:
    found = {machine.ip_address.strip()}
    for entry in machine.network_interfaces or []:
        if isinstance(entry, dict):
            found.add(str(entry.get("address") or "").partition("/")[0])
    return found - {""}


async def compare(db: AsyncSession, user: User, rows: list[dict[str, Any]]) -> list[Found]:
    """Which of the found addresses belong to a managed machine, the
    unmanaged ones first. Every machine counts, but one outside the
    account's groups is not named."""
    machines = (
        await db.scalars(
            select(Machine).options(*without_details(Machine.network_interfaces))
        )
    ).all()
    owner: dict[str, Machine] = {}
    # The address a machine is reached at goes before the ones seen on another.
    for machine in machines:
        for address in _addresses(machine):
            owner.setdefault(address, machine)
    for machine in machines:
        owner[machine.ip_address.strip()] = machine
    by_name = {str(row["name"]).lower(): str(row["address"]) for row in rows if row["name"]}
    for machine in machines:
        known_as = by_name.get(machine.ip_address.strip().lower())
        if known_as is not None:
            owner.setdefault(known_as, machine)
    groups = await allowed_group_ids(db, user)
    found: list[Found] = []
    for row in rows:
        managed_by = owner.get(row["address"])
        named = managed_by is not None and (groups is None or managed_by.group_id in groups)
        found.append(
            Found(
                address=row["address"],
                software=row["software"],
                name=row["name"],
                managed=managed_by is not None,
                machine_id=managed_by.id if managed_by and named else None,
                machine_name=managed_by.name if managed_by and named else None,
            )
        )
    found.sort(key=lambda f: (f.managed, ipaddress.IPv4Address(f.address)))
    return found


async def suggestions(db: AsyncSession, user: User) -> list[str]:
    """The networks the machines `user` sees are in and that may be
    scanned, the ones with most machines first."""
    query = (await machines_visible_to(db, user)).where(Machine.is_active.is_(True))
    machines = list(
        (
            await db.scalars(query.options(*without_details(Machine.network_interfaces)))
        ).all()
    )
    found: list[str] = []
    for network in fleet_map.networks(machines)[0]:
        try:
            parse_network(network.cidr)
        except NetworkNotAllowedError:
            continue
        found.append(network.cidr)
    return found[:20]
