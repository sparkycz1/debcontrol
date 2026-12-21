"""The app for the browser smoke test (`e2e/test_pages.py`): the real
FastAPI application on an in-memory SQLite database with a small, fixed
set of data — wired the same way `tests/conftest.py` wires it, so it needs
no Postgres, Redis or Celery.

    python -m e2e.serve [port]

Prints `SESSION_TOKEN=<token>` (a signed-in all-permissions session for
the `session` cookie) once the data is in, then serves on 127.0.0.1.
Also handy for looking at a change by hand.
"""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, date, datetime, timedelta
from typing import Any

os.environ.setdefault("SECRET_KEY", "e2e-only-secret-key-not-for-real-use-0000000000")
os.environ.setdefault("ENCRYPTION_KEY", "IYH8EiMlmjkDacPXmvWQgDjTojLMD6GDwD8STyL1x0Y=")
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://e2e:e2e@localhost/e2e")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("POSTGRES_PASSWORD", "e2e")
os.environ.setdefault("REDIS_PASSWORD", "e2e")
os.environ.setdefault("INFORM_TOKEN", "e2e-only-inform-token-not-for-real-use-0000000000")

import uvicorn
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from app.auth.sessions import create_session
from app.core.app_settings import get_or_create_app_settings
from app.db.base import Base
from app.db.models.config_backup import ConfigBackupRun
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_baseline import MachineBaseline
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_reachability_sample import (
    MachineReachabilitySample,
)
from app.db.models.notification_rule import (
    NotificationEventType,
    NotificationRule,
)
from app.db.models.role import Permission, Role, RolePermission
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from app.db.models.terminal_recording import TerminalRecording
from app.db.models.tune_up import TuneUpRun
from app.db.models.user import AuthProvider, User
from app.db.session import get_db
from app.main import app
from app.services import (
    config_backup,
    disk_history,
    machine_baseline,
    machine_health,
    terminal_recording,
    tune_up,
)
from app.services.machine_baseline import Bucket
from app.ssh import firewall, peripherals, ups
from tests.conftest import FakeRedis

DEFAULT_PORT = 8765
STATUS_PAGE_TOKEN = "e2e-status-page-token"
# A finished tune-up of web1 and a running one of db1 (Health → Tune-up).
TUNE_UP_BATCH = uuid.UUID("01890000-0000-7000-8000-000000000001")

engine = create_async_engine(
    "sqlite+aiosqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
factory = async_sessionmaker(engine, expire_on_commit=False)


async def seed() -> str:
    """Create the schema and the sample data; returns a session token."""
    now = datetime.now(UTC).replace(microsecond=0)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as db:
        role = Role(name="Administrator", description="Full access.")
        role.permission_grants = [RolePermission(permission=p) for p in Permission]
        user = User(
            username="admin",
            auth_provider=AuthProvider.LOCAL,
            is_active=True,
            role=role,
            api_access_enabled=True,
        )
        group = MachineGroup(name="Web")
        db.add_all([role, user, group])
        await db.flush()

        web = Machine(
            name="web1",
            ip_address="192.0.2.10",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            host_key_fingerprint="SHA256:e2e",
            group_id=group.id,
            is_reachable=True,
            os_id="debian",
            upgradable_count=4,
            security_upgradable_count=1,
            monitoring_updated_at=now,
            cpu_cores=4,
            default_gateway="192.0.2.1",
            network_links=[
                {"name": "eth0", "kind": "physical", "state": "up", "speed_mbps": 1000,
                 "master": None, "mtu": 1500},
                {"name": "docker0", "kind": "bridge", "state": "up", "speed_mbps": None,
                 "master": None, "mtu": 1500},
            ],
            # Two containers, so the Docker tab has a table to draw.
            docker_status="ok",
            docker_containers=[
                {
                    "name": "nginx",
                    "image": "nginx:1.27",
                    "state": "running",
                    "status": "Up 3 days (healthy)",
                    "health": "healthy",
                    "ports": "0.0.0.0:80->80/tcp",
                    "cpu_percent": 0.4,
                    "mem_bytes": 12_000_000,
                },
                {
                    "name": "worker",
                    "image": "example/worker:latest",
                    "state": "exited",
                    "status": "Exited (0) 2 hours ago",
                },
            ],
            # Docker -> Images / Volumes / Networks / Stacks have rows to draw.
            docker_inventory={
                "at": now.isoformat(),
                "images": [
                    {"id": "sha256:" + "a" * 64, "ref": "nginx:1.27", "repository": "nginx",
                     "tag": "1.27", "size_bytes": 190_000_000, "created": "2026-10-01 10:00",
                     "in_use": True, "dangling": False},
                    {"id": "sha256:" + "b" * 64, "ref": "", "repository": "", "tag": "",
                     "size_bytes": 5_000_000, "created": "2026-09-01 10:00",
                     "in_use": False, "dangling": True},
                ],
                "volumes": [
                    {"name": "site_data", "driver": "local", "compose_project": "site",
                     "anonymous": False, "used_by": ["nginx"], "size_bytes": None},
                ],
                "networks": [
                    {"id": "n1", "name": "bridge", "driver": "bridge", "scope": "local",
                     "internal": False, "builtin": True, "containers": []},
                    {"id": "n2", "name": "site_default", "driver": "bridge", "scope": "local",
                     "internal": False, "builtin": False, "containers": ["nginx"]},
                ],
                "projects": [
                    {"name": "site", "status": "running(1)",
                     "config_files": ["/srv/site/compose.yaml"], "working_dir": "/srv/site"},
                ],
            },
            # Docker -> Host has findings to list.
            docker_host_check={
                "at": now.isoformat(),
                "ok": True,
                "error": None,
                "facts": {
                    "version": "27.3.1",
                    "storage_driver": "overlay2",
                    "logging_driver": "json-file",
                    "log_max_size": "",
                    "cgroup_version": "2",
                    "containers": 2,
                    "running": 1,
                    "live_restore": False,
                    "logs_readable": True,
                    "daemon_json": False,
                },
                "findings": [
                    {"code": "log_rotation", "level": "warn", "items": ["nginx"], "default": True},
                    {"code": "big_logs", "level": "warn", "items": ["nginx: 1.2 GB"]},
                    {"code": "no_memory_limit", "level": "info", "items": ["nginx"]},
                    {"code": "live_restore", "level": "info", "items": []},
                ],
            },
        )
        db_host = Machine(
            name="db1",
            ip_address="192.0.2.11",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            is_reachable=False,
            os_id="ubuntu",
        )
        gib = 1 << 30
        # A Proxmox VE host running web1 as a VM: its Proxmox tab, the guest
        # page, the network picture and the Map tabs have something to draw.
        pve = Machine(
            name="pve1",
            ip_address="192.0.2.5",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            host_key_fingerprint="SHA256:e2e-pve",
            is_reachable=True,
            os_id="debian",
            pve_version="8.2.4",
            default_gateway="192.0.2.1",
            network_interfaces=[{"interface": "vmbr0", "address": "192.0.2.5/24"}],
            network_links=[
                {"name": "eno1", "kind": "physical", "state": "up", "speed_mbps": 1000,
                 "master": "vmbr0", "mtu": 1500},
                {"name": "vmbr0", "kind": "bridge", "state": "up", "speed_mbps": None,
                 "master": None, "mtu": 1500},
                {"name": "tap101i0", "kind": "virtual", "state": "up", "speed_mbps": None,
                 "master": "vmbr0", "mtu": 1500},
                {"name": "veth200i0", "kind": "virtual", "state": "up", "speed_mbps": None,
                 "master": "vmbr0", "mtu": 1500},
            ],
            pve_guests=[
                {"vmid": 101, "name": "web1", "type": "qemu", "node": "pve1",
                 "status": "running", "cpu_percent": 4.0, "cores": 4, "mem_bytes": 3 * gib,
                 "maxmem_bytes": 8 * gib, "maxdisk_bytes": 32 * gib, "uptime_seconds": 86400,
                 "template": False, "tags": ["web"], "disk_read_bps": 12000.0,
                 "disk_write_bps": 34000.0, "net_in_bps": 5600.0, "net_out_bps": 7800.0},
                {"vmid": 200, "name": "dns", "type": "lxc", "node": "pve1",
                 "status": "running", "cpu_percent": 0.5, "cores": 1, "mem_bytes": gib // 4,
                 "maxmem_bytes": gib, "uptime_seconds": 86400, "template": False, "tags": []},
            ],
            pve_resources={
                "nodes": [{"node": "pve1", "status": "online", "cpu_percent": 9.0, "cores": 8,
                           "mem_bytes": 12 * gib, "maxmem_bytes": 32 * gib,
                           "disk_bytes": 20 * gib, "maxdisk_bytes": 100 * gib,
                           "uptime_seconds": 864000}],
                "storages": [{"storage": "local-lvm", "node": "pve1", "type": "lvmthin",
                              "content": ["images", "rootdir"], "shared": False,
                              "status": "available", "used_bytes": 120 * gib,
                              "total_bytes": 400 * gib}],
            },
            pve_guest_details={
                "101": {"notes": "Web server\nowner: ops", "memory_mb": 8192, "cores": 4,
                        "onboot": True, "ostype": "l26", "agent": True, "unprivileged": False,
                        "disks": [{"key": "scsi0", "volume": "local-lvm:vm-101-disk-0",
                                   "size": "32G"}],
                        "mounts": [],
                        "nets": [{"key": "net0", "bridge": "vmbr0", "vlan": None,
                                  "mac": "bc:24:11:aa:bb:cc", "model": "virtio",
                                  "firewall": True, "link_down": False, "name": None,
                                  "ip": None}],
                        "ips": ["192.0.2.10"]},
                "200": {"notes": "", "memory_mb": 1024, "cores": 1, "onboot": True,
                        "ostype": "debian", "agent": False, "unprivileged": True, "disks": [],
                        "mounts": [{"key": "rootfs", "volume": "local-lvm:subvol-200-disk-0",
                                    "path": "/", "size": "8G", "backup": True,
                                    "read_only": False}],
                        "nets": [], "ips": ["192.0.2.53"]},
            },
        )
        check = EndpointCheck(name="shop", kind="http", target="https://shop.example.com")
        db.add_all([web, db_host, pve, check])
        await db.flush()

        for k in range(60):
            at = now - timedelta(minutes=2 * (59 - k))
            db.add(
                MachineMonitoringSample(
                    machine_id=web.id,
                    sampled_at=at,
                    cpu_percent=5.0 + (k % 7) * 3,
                    cpu_user_percent=3.0 + (k % 7) * 2,
                    cpu_system_percent=1.5,
                    cpu_iowait_percent=0.5,
                    load1=0.2,
                    load5=0.2,
                    load15=0.1,
                    ram_used_bytes=(3 << 30) + k * (8 << 20),
                    ram_total_bytes=8 << 30,
                    ram_cache_bytes=2 << 30,
                    filesystems=[{"mount": "/", "use_percent": 41, "used_bytes": 41 << 30,
                                  "size_bytes": 100 << 30}],
                    network_io=[{"iface": "eth0", "rx_bytes": k * 50_000_000,
                                 "tx_bytes": k * 9_000_000}],
                    gateway_latency_ms=0.4,
                    gateway_loss_percent=0.0,
                    internet_latency_ms=11.0 + k % 4,
                    internet_loss_percent=0.0,
                    dns_ok=True,
                    dns_ms=8.0,
                    ntp_synced=True,
                    ntp_offset_ms=0.8,
                )
            )
            db.add(
                MachineReachabilitySample(
                    machine_id=web.id, checked_at=at, reachable=True, latency_ms=4.0 + k % 3
                )
            )
            db.add(
                EndpointCheckResult(
                    check_id=check.id,
                    checked_at=at,
                    ok=k % 11 != 0,
                    status_code=200,
                    latency_ms=80.0 + k % 9,
                )
            )
        for days_ago, online in ((2, 1), (1, 2), (0, 1)):
            db.add(
                FleetSnapshot(
                    snapshot_date=date.today() - timedelta(days=days_ago),
                    total_machines=2,
                    online_machines=online,
                    offline_machines=2 - online,
                    needs_updates=1,
                    needs_security_updates=1,
                    needs_reboot=0,
                    health_score=(50, 75, 25)[days_ago],
                )
            )
        db.add(
            ScheduledTask(
                name="Nightly updates",
                action="system_update",
                target_type=ScheduleTargetType.ALL_MACHINES,
                cron_expression="0 3 * * *",
            )
        )
        db.add(
            NotificationRule(
                name="Outages",
                enabled=True,
                event_types=[NotificationEventType.MACHINE_UNREACHABLE.value],
            )
        )
        await db.flush()
        # The status page, at a fixed address the smoke test can open.
        app_settings = await get_or_create_app_settings(db)
        app_settings.status_page_enabled = True
        app_settings.status_page_token = STATUS_PAGE_TOKEN
        app_settings.status_page_check_ids = [str(check.id)]
        app_settings.status_page_machine_ids = [str(web.id), str(db_host.id)]
        _session, token = await create_session(db, user, ip_address=None, user_agent=None)
        # One recorded terminal session, so the player page has something
        # to load (Audit -> Terminal recordings).
        db.add(
            TerminalRecording(
                machine_id=None,
                machine_name="web1",
                username="admin",
                started_at=now - timedelta(hours=1),
                duration_seconds=42.0,
                cols=80,
                rows=24,
                output_bytes=22,
                data_encrypted=terminal_recording.pack(
                    '{"version": 2, "width": 80, "height": 24}\n'
                    '[0.2, "o", "$ uptime\\r\\n"]\n'
                    '[0.9, "o", " up 3 days\\r\\n"]\n'
                ),
            )
        )
        await db.commit()
        # Disks (app.services.disk_history): web1's NVMe over a few days,
        # its temperature moving and two sectors reallocated on the way.
        web.is_physical = True
        for k in range(48):
            web.smart_devices = [
                {
                    "device": "/dev/nvme0n1", "model": "Samsung SSD 980", "serial": "S64DNX0R1",
                    "firmware": "3B4QFXO7", "capacity_bytes": 1_000_204_886_016, "type": "nvme",
                    "rotation_rpm": None, "passed": True, "power_on_hours": 9000 + k,
                    "power_cycles": 120, "temperature_c": 40 + (k % 12),
                    "wear_percent": 20 + k / 24, "written_bytes": 40_000_000_000_000,
                    "read_bytes": 60_000_000_000_000,
                    "counters": {"media_errors": 0 if k < 30 else 2, "error_log_entries": 3},
                    "attributes": [{"id": None, "name": "PercentageUsed", "value": None,
                                    "worst": None, "threshold": None, "raw": "21",
                                    "failing": False}],
                }
            ]
            await disk_history.record(
                db, web, disk_history.DEFAULT_THRESHOLDS, now - timedelta(hours=47 - k)
            )
        await db.commit()
        # Devices, UPS, firewall and Fail2Ban (app.ssh.peripherals / ups /
        # firewall), as their parsers leave them.
        _seed_devices(web)
        await _seed_config_backup(db, web, db_host, now)
        _seed_baseline(db, web, now)
        await db.commit()
        # Health (app.services.machine_health): web1 has a security update
        # pending (a warning), db1 is down (critical).
        for machine in (web, db_host):
            await machine_health.refresh(db, machine, notify_changes=False)
        await _seed_tune_up(db, web, db_host, now)
    return token


def _seed_devices(machine: Machine) -> None:
    machine.pci_devices = peripherals.parse_pci_section(
        "@@LSPCI\nSlot:\t0000:00:02.0\nClass:\tVGA compatible controller [0300]\n"
        "Vendor:\tIntel Corporation [8086]\nDevice:\tUHD Graphics 630 [3e92]\n"
        "Driver:\ti915\n\nSlot:\t0000:01:00.0\nClass:\tEthernet controller [0200]\n"
        "Vendor:\tIntel Corporation [8086]\nDevice:\tI210 Gigabit Network Connection [1533]\n"
        "Driver:\tigb\n@@IOMMU\n0000:00:02.0 1\n0000:01:00.0 14\n"
    )
    machine.usb_devices = peripherals.parse_usb_section(
        "1-3\t1\t2\t051d\t0002\t12\t00\tAmerican Power Conversion\tBack-UPS ES 700"
        "\tusbhid,\n"
    )
    machine.ipmi = peripherals.parse_ipmi_section(
        "@@SDR\nCPU Temp | 45 degrees C | ok\nFAN1 | 1200 RPM | ok\n12V | 12.10 Volts | ok\n"
        "@@SEL\n   1 | 11/20/2026 | 10:00:00 | Power Supply #0x51 | Power Supply AC lost"
        " | Asserted\n"
    )
    machine.ups_devices = ups.parse_section(
        "@@UPS apc\nbattery.charge: 100\nbattery.runtime: 1500\n"
        "device.mfr: American Power Conversion\ndevice.model: Back-UPS ES 700\n"
        "ups.load: 12\ninput.voltage: 231.0\nups.status: OL\n"
    )
    machine.firewall = firewall.parse_firewall_section(
        "@@UNIT ufw active\n@@UFWCONF\nENABLED=yes\n@@UFW\nStatus: active\n"
        "Default: deny (incoming), allow (outgoing), disabled (routed)\n\n"
        "To                         Action      From\n--                         ------      ----\n"
        "22/tcp                     ALLOW IN    Anywhere\n"
    )
    machine.fail2ban = firewall.parse_fail2ban_section(
        "@@UNIT active\n@@OK\n@@JAIL sshd\n   |- Currently failed:\t1\n"
        "   |- Total failed:\t40\n   |- Currently banned:\t1\n   |- Total banned:\t9\n"
        "@@BANS\n192.0.2.7 \t2026-11-23 08:00:00 + 600 = 2026-11-23 08:10:00\n"
    )


def _seed_baseline(db: AsyncSession, web: Machine, now: datetime) -> None:
    """Four weeks of web1's usual behavior (app.services.machine_baseline):
    a quiet machine, so its seeded readings stand out."""
    def row(median: float, spread: float, low: float, high: float) -> list[Bucket | None]:
        return [Bucket(320, median, spread, low, high)] * machine_baseline.HOURS

    baseline = machine_baseline.Baseline(
        since=now - timedelta(days=28), computed_at=now, sample_count=8000,
        buckets={
            "cpu": row(6, 2, 2, 14), "memory": row(38, 2, 33, 44), "load": row(0.3, 0.1, 0.1, 0.8),
            "network": row(120_000, 40_000, 20_000, 400_000), "latency": row(14, 2, 10, 22),
        },
    )
    db.add(MachineBaseline(machine_id=web.id, computed_at=now, since=baseline.since,
                           sample_count=baseline.sample_count, data=baseline.as_data()))


async def _seed_config_backup(
    db: AsyncSession, web: Machine, db_host: Machine, now: datetime
) -> None:
    """A configured repository (the default local one), a good and a
    partial backup of web1, a failed one of db1."""
    settings = await get_or_create_app_settings(db)
    config_backup.apply_settings(
        settings, config_backup.SettingsChange(password="e2e-config-backup")
    )
    for machine, status, minutes, extra in (
        (web, "succeeded", 600, {"snapshot_id": "a" * 64, "file_count": 1204,
                                 "size_bytes": 3_400_000, "added_bytes": 3_100_000}),
        (web, "partial", 30, {"snapshot_id": "b" * 64, "file_count": 1198,
                              "size_bytes": 3_380_000, "added_bytes": 41_000,
                              "unreadable_count": 6}),
        (db_host, "failed", 20, {"error": "Could not connect: Connection refused"}),
    ):
        when = now - timedelta(minutes=minutes)
        db.add(ConfigBackupRun(
            machine_id=machine.id, status=status, started_by="admin", created_at=when,
            started_at=when, finished_at=when + timedelta(seconds=40), **extra,
        ))
        machine.config_backup_at = when
        machine.config_backup_status = status
        if status != "failed":
            machine.config_backup_last_success_at = when


async def _seed_tune_up(db: AsyncSession, web: Machine, db_host: Machine, now: datetime) -> None:
    def steps(state: dict[str, tuple[str, dict[str, Any] | None]]) -> list[dict[str, Any]]:
        plan = tune_up.plan(tune_up.Options())
        for step in plan:
            if step["key"] in state:
                step["status"], step["detail"] = state[step["key"]]
                step["finished_at"] = now.isoformat()
            elif step["status"] == "pending":
                step["status"], step["detail"] = "skipped", {"code": "unreachable"}
        return plan

    done = {
        "refresh": ("ok", None),
        "system_update": ("ok", {"code": "updated"}),
        "image_check": ("ok", {"code": "image_updates", "count": 2}),
        "docker_update": ("ok", {"code": "containers", "updated": 2, "current": 5,
                                 "blocked": 0, "failed": 0, "protected": 1}),
        "docker_prune": ("ok", {"code": "reclaimed", "bytes": 3_400_000_000}),
        "image_scan": ("ok", {"code": "scanned"}),
        "security_audit": ("ok", {"code": "audit", "index": 72, "warnings": 3}),
        "final_refresh": ("ok", {"code": "health", "status": "warning"}),
    }
    db.add_all([
        TuneUpRun(batch_id=TUNE_UP_BATCH, machine_id=web.id, status="succeeded",
                  options=tune_up.Options().as_dict(), steps=steps(done), started_by="admin",
                  created_at=now - timedelta(minutes=40), finished_at=now - timedelta(minutes=5)),
        TuneUpRun(batch_id=TUNE_UP_BATCH, machine_id=db_host.id, status="failed",
                  options=tune_up.Options().as_dict(), error="Connection refused",
                  steps=steps({"refresh": ("failed", {"error": "Connection refused"})}),
                  started_by="admin", created_at=now - timedelta(minutes=40),
                  finished_at=now - timedelta(minutes=39)),
    ])
    await db.commit()


async def _get_db() -> AsyncGenerator[AsyncSession]:
    async with factory() as session:
        yield session


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PORT
    token = asyncio.run(seed())
    app.dependency_overrides[get_db] = _get_db
    app.state.redis = FakeRedis()
    app.state.db_session_factory = factory
    print("SESSION_TOKEN=" + token, flush=True)
    # The same switch as in production (.env.example): UVICORN_HTTP=zttp
    # and UVICORN_HTTP2=true run this server on uvicorn's experimental
    # HTTP/1.1 + HTTP/2 protocol instead.
    http2 = os.environ.get("UVICORN_HTTP2", "").lower() in ("1", "true", "yes")
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        lifespan="off",
        http=os.environ.get("UVICORN_HTTP", "auto"),
        http2=http2,
    )


if __name__ == "__main__":
    main()
