"""What the update health gate reads on a machine
(`app.services.update_health_gate`): the systemd units in the failed state
and the names of the running Docker containers. One read-only command,
the same reads the monitoring sample makes (`app.ssh.monitoring`)."""

from __future__ import annotations

from typing import TypedDict

from app.db.models.machine import Machine
from app.ssh import shell
from app.ssh.client import open_connection

# Each name is one line; a section that can't be read says so with a marker
# instead of an empty list, so "nothing failed" and "couldn't tell" differ.
COMMAND = (
    "echo ===FAILED===; "
    "if command -v systemctl >/dev/null 2>&1; then echo @@OK; "
    "systemctl --failed --plain --no-legend --no-pager 2>/dev/null "
    "| awk '$2 != \"not-found\" {print $1}'; "
    "fi; "
    "echo ===CONTAINERS===; "
    "if command -v docker >/dev/null 2>&1; then "
    "D=docker; "
    "if ! docker ps -q >/dev/null 2>&1; then "
    'DP="$(command -v docker)"; '
    'if sudo -n -l "$DP" >/dev/null 2>&1; then D="sudo -n $DP"; else D=; fi; '
    "fi; "
    'if [ -n "$D" ]; then echo @@OK; $D ps --format \'{{.Names}}\' 2>/dev/null; fi; '
    "fi"
)


class HealthReading(TypedDict):
    # None = couldn't tell (no systemd / no readable Docker).
    failed_units: list[str] | None
    containers: list[str] | None


def parse(output: str) -> HealthReading:
    sections: dict[str, list[str]] = {}
    current: list[str] | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if line in ("===FAILED===", "===CONTAINERS==="):
            current = sections.setdefault(line.strip("="), [])
            continue
        if current is not None and line:
            current.append(line)

    def names(key: str) -> list[str] | None:
        lines = sections.get(key)
        if not lines or lines[0] != "@@OK":
            return None
        return sorted({name[:255] for name in lines[1:] if not name.startswith("@@")})

    return {"failed_units": names("FAILED"), "containers": names("CONTAINERS")}


async def read(machine: Machine, secret: str | None, timeout_seconds: int) -> HealthReading:
    async with await open_connection(machine, secret, timeout_seconds) as conn:
        result = await shell.run(conn, COMMAND, check=False, timeout=timeout_seconds + 30)
    return parse(shell.output_text(result))
