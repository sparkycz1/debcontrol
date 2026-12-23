"""What each page may read from the database with 300 machines.

Nothing here measures time, which differs from one CI runner to the next.
Counted are the queries a page makes, how much stored JSON it has to parse
(a machine row carries tens of kilobytes of it, see
`app.db.machine_columns`) and how large the page is: the three things that
made pages slow on a large fleet, and that nobody notices with five machines
on their desk.

A page over its budget most likely asks the database once per machine, or
loads whole machines for a list (`without_details`). Raise a budget only when
the page has to read more.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_access import MachineAccess, SshLogin
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.services import docker_inventory_snapshot, machine_health, nav_counts

MACHINES = 300
GIB = 1024**3


@dataclass
class Read:
    queries: int = 0
    json_bytes: int = 0


@dataclass(frozen=True)
class Budget:
    queries: int
    json_kb: int
    page_kb: int


# About a third above what each page needed when it was measured.
BUDGETS: dict[str, Budget] = {
    "/dashboard": Budget(40, 1200, 750),
    "/machines": Budget(25, 150, 350),
    "/fleet/cards": Budget(20, 1150, 700),
    "/health": Budget(25, 50, 100),
    "/health/problems": Budget(20, 50, 50),
    "/health/power": Budget(20, 50, 250),
    "/logs": Budget(15, 50, 50),
    "/machines/discover": Budget(20, 900, 50),
    "/health/jobs": Budget(20, 1900, 750),
    "/health/tune-up": Budget(25, 50, 100),
    "/tasks": Budget(25, 50, 50),
    "/checks": Budget(20, 50, 700),
    "/disks": Budget(20, 50, 50),
    "/map": Budget(20, 900, 2400),
    "/map/networks": Budget(20, 900, 100),
    "/map/capacity": Budget(20, 900, 50),
    "/machine-groups": Budget(20, 50, 50),
    "/machine-groups/all": Budget(20, 50, 150),
    "/machines/hardware": Budget(20, 50, 200),
    "/security/firewall": Budget(20, 50, 250),
    "/security/access": Budget(20, 1000, 600),
    "/security/logins": Budget(20, 1000, 350),
    "/security/updates": Budget(20, 50, 50),
    "/security/packages": Budget(15, 50, 50),
    "/security/audit": Budget(20, 50, 200),
    "/security/containers": Budget(20, 50, 50),
    "/docker/containers": Budget(25, 900, 650),
    "/docker/stacks": Budget(25, 4050, 450),
    "/docker/images": Budget(20, 3200, 400),
    "/docker/volumes": Budget(20, 3200, 150),
    "/docker/networks": Budget(20, 3200, 150),
    "/docker/backups": Budget(20, 50, 50),
    "/docker/hosts": Budget(25, 50, 350),
    "/docker/jobs": Budget(25, 50, 50),
    "/backup/machines": Budget(20, 50, 200),
    "/scheduling": Budget(15, 50, 50),
    "/scheduling/maintenance": Budget(15, 50, 50),
    "/notifications": Budget(20, 50, 50),
    "/audit": Budget(20, 50, 50),
    "/settings": Budget(30, 50, 50),
    "/terminals": Budget(20, 50, 100),
    "/search?q=node1": Budget(30, 250, 50),
    "/machines/inventory.csv": Budget(25, 50, 50),
}


@contextmanager
def _counting(db_session_factory: Any) -> Iterator[Read]:
    engine = db_session_factory.kw["bind"].sync_engine
    read = Read()

    def count_query(*_args: Any) -> None:
        read.queries += 1

    def count_json(text: str) -> Any:
        read.json_bytes += len(text)
        return json.loads(text)

    before = engine.dialect._json_deserializer
    engine.dialect._json_deserializer = count_json
    # Compiled queries keep the deserializer they were first run with.
    engine.clear_compiled_cache()
    engine.dialect._type_memos.clear()
    event.listen(engine, "before_cursor_execute", count_query)
    try:
        yield read
    finally:
        event.remove(engine, "before_cursor_execute", count_query)
        engine.dialect._json_deserializer = before
        engine.clear_compiled_cache()
        engine.dialect._type_memos.clear()


def _docker(number: int) -> dict[str, Any]:
    names = [f"service-{index}" for index in range(12)]
    return {
        "images": [
            {"id": f"sha256:{index:064}", "ref": f"registry.example/{name}:1.{number}",
             "repository": f"registry.example/{name}", "tag": f"1.{number}",
             "size_bytes": 10**8, "created": "2026-10-01 10:00", "in_use": True}
            for index, name in enumerate(names)
        ],
        "volumes": [
            {"name": f"{name}_data", "driver": "local", "used_by": [name]} for name in names
        ],
        "networks": [
            {"id": name, "name": f"{name}_default", "driver": "bridge", "scope": "local",
             "containers": [name]}
            for name in names
        ],
        "compose": [
            {"name": name, "status": "running(1)", "config_files": [f"/srv/{name}/compose.yaml"]}
            for name in names
        ],
    }


def _add_access(db: Any, machine: Machine, number: int, now: datetime) -> None:
    """Five accounts with two keys each, twenty timers and a login."""
    accounts = [
        {"name": f"person-{index}", "uid": 1000 + index, "home": f"/home/person-{index}",
         "login": True, "sudo": None, "sudo_group": False, "password": "set",
         "keys": [
             {"type": "ssh-ed25519", "blob": "A" * 68, "options": False, "authority": False,
              "fingerprint": f"SHA256:{number:03}{index}{which}", "comment": "person@laptop"}
             for which in range(2)
         ]}
        for index in range(5)
    ]
    jobs = [
        {"key": f"timer:{index}", "kind": "timer", "name": f"job-{index}.timer", "state": "ok",
         "description": "Something regular", "command": f"job-{index}.service", "user": None,
         "schedule": "*-*-* 00:00:00", "source": None, "detail": None,
         "next_at": now.isoformat(), "last_at": now.isoformat()}
        for index in range(20)
    ]
    db.add(MachineAccess(machine_id=machine.id, checked_at=now, accounts=accounts,
                         accounts_complete=True, jobs=jobs))
    db.add(SshLogin(machine_id=machine.id, at=now, username="root", address="10.0.0.1",
                    network="10.0.0.1", method="publickey"))


async def _seed(db_session_factory: Any) -> None:
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        for number in range(MACHINES):
            machine = Machine(
                name=f"node{number:03}", ip_address=f"10.1.{number // 250}.{number % 250 + 1}",
                port=22, username="root", auth_method=AuthMethod.PASSWORD,
                host_key_fingerprint="SHA256:x", is_reachable=number % 9 != 0,
                monitoring_updated_at=now, upgradable_count=number % 5,
                os_version="Debian GNU/Linux 13 (trixie)",
                filesystems=[
                    {"mount": f"/srv/{index}", "size_bytes": 64 * GIB, "used_bytes": 32 * GIB,
                     "avail_bytes": 32 * GIB, "use_percent": 50}
                    for index in range(6)
                ],
                pci_devices=[
                    {"address": f"0000:{index:02x}:00.0", "class": "PCI bridge",
                     "vendor": "Intel Corporation", "device": "Root Port", "driver": "pcieport"}
                    for index in range(40)
                ],
                docker_status="ok",
                docker_containers=[
                    {"id": f"{number:06}{index:06}", "name": f"service-{index}",
                     "state": "running", "status": "Up 3 hours", "health": "healthy",
                     "image": f"registry.example/service-{index}:1.{number}",
                     "ports": "0.0.0.0:80->80/tcp"}
                    for index in range(12)
                ],
                login_users=[f"person-{index}" for index in range(30)],
            )
            docker_inventory_snapshot.store(
                machine, _docker(number), docker_inventory_snapshot.SECTIONS
            )
            db.add(machine)
            await db.flush()
            db.add(
                MachineMonitoringSample(
                    machine_id=machine.id, sampled_at=now - timedelta(minutes=1),
                    cpu_percent=20.0, ram_used_bytes=2 * GIB, ram_total_bytes=8 * GIB,
                    filesystems=machine.filesystems,
                )
            )
            await machine_health.refresh(db, machine)
            _add_access(db, machine, number, now)
        db.add_all(
            EndpointCheck(name=f"Check {n}", kind="http", target=f"https://{n}.example.com")
            for n in range(100)
        )
        await db.commit()


async def test_pages_stay_light_with_300_machines(client: Any, db_session_factory: Any) -> None:
    await _seed(db_session_factory)
    over: list[str] = []
    for path, budget in BUDGETS.items():
        nav_counts.reset()
        with _counting(db_session_factory) as read:
            response = await client.get(path)
        assert response.status_code == 200, path
        for what, used, allowed in (
            ("queries", read.queries, budget.queries),
            ("KB of JSON", read.json_bytes // 1024, budget.json_kb),
            ("KB of page", len(response.content) // 1024, budget.page_kb),
        ):
            if used > allowed:
                over.append(f"{path}: {used} {what}, at most {allowed}")
    assert not over, "\n".join(over)
