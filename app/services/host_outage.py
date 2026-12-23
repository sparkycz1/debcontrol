"""One outage, one message: when a Proxmox VE host goes down, its VMs and
containers go down with it, and the host's notification speaks for them.

- A guest that stops answering within `TOGETHER` of its host is marked with
  the host (`Machine.outage_host_id`). Its own notification is recorded as
  suppressed for every rule the host's notification reaches; a rule scoped
  to the guest alone still fires (`app.services.notifications.notify`).
- The host's message names the guests that are down with it.
- To tell cause from coincidence in the same sweep, the hosts of guests that
  went down and the guests of hosts that did are probed right away, whether
  or not their turn has come (`related`).
- A guest still down `LEFT_BEHIND` after its host is back is its own
  problem: the mark goes and its notification is sent (`left_behind`).

Which machine is which guest: `app.services.proxmox_guest_links`, from the
last facts of the host.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.machine_columns import without_details
from app.db.models.machine import Machine
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.services.proxmox_guest_links import pair_guests
from app.ssh.proxmox import local_node

# A guest going down this long after its host is still the host's outage: a
# machine may be checked less often than every minute.
TOGETHER = timedelta(minutes=15)
# How long a guest may take to start once its host answers again.
LEFT_BEHIND = timedelta(minutes=10)


async def host_of_guest(db: AsyncSession) -> dict[uuid.UUID, uuid.UUID]:
    """`{guest machine: host machine}` for every active machine that is a
    guest of another one. Reads the hosts' guest lists only."""
    hosts = list(
        (
            await db.scalars(
                select(Machine)
                .options(
                    *without_details(
                        Machine.pve_guests,
                        Machine.pve_guest_details,
                        Machine.pve_cluster,
                        Machine.pve_resources,
                    )
                )
                .where(Machine.is_active, Machine.pve_version.is_not(None))
            )
        ).all()
    )
    if not hosts:
        return {}
    named = (
        await db.execute(
            select(
                Machine.id, Machine.name, Machine.discovered_hostname, Machine.ip_address
            ).where(Machine.is_active)
        )
    ).all()
    found: dict[uuid.UUID, uuid.UUID] = {}
    for host in hosts:
        node = local_node(host.pve_cluster, host.pve_resources)
        # Every node of a cluster lists all of its guests.
        here = [
            guest
            for guest in host.pve_guests or []
            if not (node and guest.get("node") and guest.get("node") != node)
        ]
        for guest in pair_guests(host.id, here, named, host.pve_guest_details).values():
            found[guest.id] = host.id
    return found


def related(
    links: dict[uuid.UUID, uuid.UUID],
    went_down: Iterable[uuid.UUID],
    checked: Collection[uuid.UUID],
) -> set[uuid.UUID]:
    """The machines to probe now as well: the hosts of those that went down,
    and the guests of those that are hosts."""
    down = set(went_down)
    wanted = {links[m] for m in down if m in links}
    wanted |= {guest for guest, host in links.items() if host in down}
    return wanted - set(checked)


async def lost_recently(
    db: AsyncSession, machine_ids: Collection[uuid.UUID], now: datetime
) -> set[uuid.UUID]:
    """Those of `machine_ids` that answered within `TOGETHER`."""
    if not machine_ids:
        return set()
    return set(
        (
            await db.scalars(
                select(MachineReachabilitySample.machine_id)
                .where(
                    MachineReachabilitySample.machine_id.in_(machine_ids),
                    MachineReachabilitySample.checked_at >= now - TOGETHER,
                    MachineReachabilitySample.reachable.is_(True),
                )
                .distinct()
            )
        ).all()
    )


def guests_text(guests: Iterable[Machine]) -> str:
    """For the notification, in every language alike."""
    names = sorted((g.name for g in guests), key=str.lower)
    return f"VM/CT ({len(names)}): {', '.join(names)}" if names else ""


async def left_behind(db: AsyncSession, now: datetime) -> list[Machine]:
    """Guests that went down with their host and still don't answer although
    the host has, for `LEFT_BEHIND`. Whole rows, for a notification."""
    waiting = list(
        (
            await db.scalars(
                select(Machine).where(
                    Machine.is_active,
                    Machine.outage_host_id.is_not(None),
                    Machine.is_reachable.is_(False),
                )
            )
        ).all()
    )
    if not waiting:
        return []
    host_ids = {m.outage_host_id for m in waiting}
    still_down = set(
        (
            await db.scalars(
                select(Machine.id).where(
                    Machine.id.in_(host_ids), Machine.is_active, Machine.is_reachable.is_(False)
                )
            )
        ).all()
    )
    just_back = set(
        (
            await db.scalars(
                select(MachineReachabilitySample.machine_id)
                .where(
                    MachineReachabilitySample.machine_id.in_(host_ids),
                    MachineReachabilitySample.checked_at > now - LEFT_BEHIND,
                    MachineReachabilitySample.reachable.is_(False),
                )
                .distinct()
            )
        ).all()
    )
    return [m for m in waiting if m.outage_host_id not in still_down | just_back]
