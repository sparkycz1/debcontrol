"""Screenshots for the README and the wiki, taken from the real app.

Starts the same in-memory app as `e2e/serve.py`, adds a made-up fleet, and
saves one PNG per page into the `images` folder of a wiki checkout:

    uv sync --group e2e
    uv run playwright install chromium
    uv run python -m e2e.screenshots ../debcontrol.wiki/images

Every name and address below is invented; the addresses come from the
documentation ranges (RFC 5737), so no real network appears.
"""

from __future__ import annotations

import asyncio
import os
import random
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

# First: `serve` sets the environment the app's settings need on import.
from e2e import serve  # isort: skip

import uvicorn
from playwright.sync_api import Browser, sync_playwright
from sqlalchemy import select

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.maintenance_window import MaintenanceWindow
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from app.db.session import get_db
from app.main import app
from app.services import machine_health
from app.web.routes.machines_list import MACHINES_VIEW_COOKIE_NAME
from tests.conftest import FakeRedis

PORT = 8768
BASE = f"http://127.0.0.1:{PORT}"
GIB = 1 << 30

MACHINES = [
    # name, group, os_id, address, updates, security updates, reboot, CPU, RAM and disk %
    ("backup", "Storage", "debian", "192.0.2.21", 0, 0, False, 4, 22, 71),
    ("cache1", "Web", "debian", "192.0.2.12", 0, 0, False, 11, 64, 18),
    ("db2", "Databases", "ubuntu", "192.0.2.14", 7, 2, True, 38, 72, 55),
    ("dns1", "Network", "debian", "192.0.2.53", 0, 0, False, 2, 18, 12),
    ("files", "Storage", "debian", "192.0.2.22", 3, 0, False, 7, 41, 86),
    ("mail", "Web", "ubuntu", "192.0.2.25", 0, 0, False, 9, 47, 34),
    ("vpn", "Network", "debian", "192.0.2.4", 1, 1, False, 3, 15, 9),
    ("web2", "Web", "debian", "192.0.2.13", 0, 0, False, 16, 39, 40),
]
CHECKS = [
    # name, kind, target, latency in ms, passing
    ("Website", "http", "https://www.example.com", 62.0, True),
    ("Mail (SMTP)", "tcp", "mail.example.com:25", 9.0, True),
    ("DNS", "dns", "example.com", 4.0, True),
    ("Office gateway", "ping", "192.0.2.1", 1.0, True),
    ("Intranet", "http", "https://intranet.example.com", 0.0, False),
]

# (file name, path, height in pixels): "{web}" is the id of the machine with
# the most data; the page is cut off at that height.
PAGES = [
    ("dashboard", "/dashboard", 1300),
    ("machines", "/machines", 1000),
    ("machine-overview", "/machines/{web}", 1300),
    ("monitoring", "/machines/{web}/monitoring", 1200),
    ("docker", "/machines/{web}/docker", 900),
    ("checks", "/checks", 900),
    ("status-page", f"/status/{serve.STATUS_PAGE_TOKEN}", 600),
    ("calendar", "/scheduling/calendar", 1000),
    ("firewall", "/security/firewall", 900),
    ("tune-up", f"/health/tune-up/{serve.TUNE_UP_BATCH}", 1100),
    ("config-backup-fleet", "/backup/machines", 1300),
    ("swagger", "/api", 900),
]
# The machine list remembers its view in a cookie.
CARD_PAGES = [("machines-cards", "/machines", 1100)]
LIGHT_PAGES = [("dashboard-light", "/dashboard", 1300)]


async def seed_demo() -> str:
    """The `serve` data plus a made-up fleet; returns web1's id."""
    rng = random.Random(7)  # noqa: S311 - made-up demo data, not a secret
    now = datetime.now(UTC).replace(microsecond=0)
    async with serve.factory() as db:
        web = await db.scalar(select(Machine).where(Machine.name == "web1"))
        assert web is not None
        groups = {group.name: group for group in await db.scalars(select(MachineGroup))}
        for name in ("Storage", "Databases", "Network"):
            groups[name] = MachineGroup(name=name)
            db.add(groups[name])
        await db.flush()
        for name, group, os_id, address, updates, security, reboot, cpu, ram, disk in MACHINES:
            machine = Machine(
                name=name,
                discovered_hostname=name,
                ip_address=address,
                port=22,
                username="debcontrol",
                auth_method=AuthMethod.SSH_KEY,
                host_key_fingerprint="SHA256:demo",
                group_id=groups[group].id,
                is_reachable=True,
                last_ping_at=now,
                os_id=os_id,
                os_version="Ubuntu 26.04 LTS" if os_id == "ubuntu"
                else "Debian GNU/Linux 13 (trixie)",
                cpu_cores=4,
                ram_bytes=8 * GIB,
                uptime_seconds=rng.randint(2, 90) * 86400,
                facts_updated_at=now,
                updates_checked_at=now,
                monitoring_updated_at=now,
                upgradable_count=updates,
                security_upgradable_count=security,
                reboot_required=reboot,
            )
            db.add(machine)
            await db.flush()
            db.add(
                MachineMonitoringSample(
                    machine_id=machine.id,
                    sampled_at=now,
                    cpu_percent=float(cpu),
                    load1=cpu / 25,
                    load5=cpu / 25,
                    load15=cpu / 25,
                    ram_used_bytes=8 * GIB * ram // 100,
                    ram_total_bytes=8 * GIB,
                    filesystems=[{"mount": "/", "use_percent": disk, "used_bytes": disk * GIB,
                                  "size_bytes": 100 * GIB}],
                )
            )
            await db.commit()
            await machine_health.refresh(db, machine, notify_changes=False)

        for name, kind, target, latency, ok in CHECKS:
            check = EndpointCheck(
                name=name, kind=kind, target=target, last_checked_at=now, last_ok=ok,
                last_latency_ms=latency if ok else None,
                last_error=None if ok else "Connection timed out",
            )
            db.add(check)
            await db.flush()
            db.add_all(
                EndpointCheckResult(
                    check_id=check.id,
                    checked_at=now - timedelta(minutes=30 * n),
                    ok=ok or n > 3,
                    latency_ms=latency + rng.random() * 4,
                )
                for n in range(48)
            )

        for name, action, cron in (
            ("Security updates", "system_update", "0 3 * * *"),
            ("Weekly full upgrade", "system_update", "30 4 * * 0"),
            ("Monday reboot", "reboot", "0 5 * * 1"),
        ):
            db.add(ScheduledTask(name=name, action=action, cron_expression=cron,
                                 target_type=ScheduleTargetType.ALL_MACHINES))
        start = now.replace(hour=18, minute=0, second=0) + timedelta(days=1)
        db.add(MaintenanceWindow(name="Switch replacement", starts_at=start,
                                 ends_at=start + timedelta(hours=4), all_machines=True))

        # A month for the Dashboard's trends: `serve` seeds the last three days.
        total = len(MACHINES) + 3
        for snapshot in await db.scalars(select(FleetSnapshot)):
            snapshot.total_machines, snapshot.online_machines = total, total - 1
            snapshot.offline_machines, snapshot.health_score = 1, 78
            snapshot.needs_updates, snapshot.needs_security_updates = 4, 3
        for days_ago in range(3, 30):
            offline = 1 if days_ago % 9 == 0 else 0
            db.add(
                FleetSnapshot(
                    snapshot_date=now.date() - timedelta(days=days_ago),
                    total_machines=total,
                    online_machines=total - offline,
                    offline_machines=offline,
                    needs_updates=rng.randint(1, 6),
                    needs_security_updates=rng.randint(0, 2),
                    needs_reboot=rng.randint(0, 2),
                    health_score=rng.randint(80, 95),
                )
            )
        await db.commit()
        return str(web.id)


def _capture(
    browser: Browser, out: Path, token: str, web_id: str,
    pages: list[tuple[str, str, int]], theme: str, view: str = "table",
) -> None:
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    context.add_cookies([
        {"name": "session", "value": token, "url": BASE},
        {"name": "theme", "value": theme, "url": BASE},
        {"name": MACHINES_VIEW_COOKIE_NAME, "value": view, "url": BASE},
    ])
    page = context.new_page()
    for name, path, height in pages:
        response = page.goto(BASE + path.format(web=web_id))
        assert response is not None and response.ok, f"{path} did not open"
        page.wait_for_load_state("networkidle")
        # The place kept free for a scrollbar, which a picture has none of.
        page.evaluate(
            "const s = new CSSStyleSheet();"
            "s.replaceSync('html { scrollbar-gutter: auto !important }');"
            "document.adoptedStyleSheets = [s];"
        )
        page.wait_for_timeout(800)
        full = page.evaluate("document.documentElement.scrollHeight")
        page.screenshot(
            path=str(out / f"{name}.png"),
            full_page=True,
            clip={"x": 0, "y": 0, "width": 1440, "height": min(height, full)},
        )
        if name == "dashboard":
            page.locator("#fleet").screenshot(path=str(out / "dashboard-fleet.png"))
        print(f"saved {name}.png")
    context.close()


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m e2e.screenshots <wiki checkout>/images")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    token = asyncio.run(serve.seed())
    web_id = asyncio.run(seed_demo())
    app.dependency_overrides[get_db] = serve._get_db
    app.state.redis = FakeRedis()
    app.state.db_session_factory = serve.factory
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="critical", lifespan="off")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        if not thread.is_alive():
            raise SystemExit(f"the app did not start: is port {PORT} in use?")
        time.sleep(0.1)
    try:
        with sync_playwright() as playwright:
            # CHROMIUM_PATH: a browser already on the machine instead of
            # Playwright's own download.
            browser = playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
            _capture(browser, out, token, web_id, PAGES, "dark")
            _capture(browser, out, token, web_id, CARD_PAGES, "dark", view="cards")
            _capture(browser, out, token, web_id, LIGHT_PAGES, "light")
            browser.close()
    finally:
        server.should_exit = True
        thread.join()


if __name__ == "__main__":
    main()
