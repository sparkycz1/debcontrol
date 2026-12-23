"""List systemd service units on a managed machine — the Logs/Monitoring
tabs' "Services" modal. Read-only, no root needed: listing unit state is
allowed for any user under systemd's default polkit policy.

Requires `systemd`/`systemctl` — a container-like or otherwise systemd-less
managed machine simply gets an empty list rather than an error (same "not
every command is guaranteed present" convention `app.ssh.facts` and
`app.ssh.packages` already follow).
"""

from __future__ import annotations

from typing import TypedDict

from app.db.models.machine import Machine
from app.ssh.pool import machine_connection
from app.ssh.shell import with_root_shim

# `--plain --no-legend --no-pager` for stable, script-friendly output (no
# ANSI, no header/footer, no pager prompt); `--all` so stopped/inactive
# units are included too, not just currently-running ones — a service that
# *should* be running but isn't is exactly what this list exists to surface.
#
# After the `@@SHOW@@` line: each *running* unit's own cgroup accounting
# (`systemctl show`, one `Key=value` block per unit, blank-line separated)
# — cumulative CPU time, current memory and (systemd 255+) peak memory. No
# root needed. CPU time is a counter, so a percentage needs the previous
# snapshot's reading — see `app.tasks.inventory_jobs._refresh_machine_services`;
# `ActiveEnterTimestampMonotonic` tells a restarted service (counter reset,
# peak no longer meaningful) apart from one that's kept running.
# The failed service units that still exist, one name per line. A unit
# whose package was removed lingers in systemd's failed list until
# `systemctl reset-failed` — as LOAD "not-found" after a daemon-reload, or
# still "loaded" (from memory) before one — so a unit is kept only when it
# is loaded and its unit file (or init script) is still on disk.
FAILED_EXISTING_UNITS = (
    "systemctl --failed --plain --no-legend --no-pager 2>/dev/null "
    "| awk '{u=$1; if (u == \"●\") u=$2; print u}' "
    "| while read -r u; do "
    '[ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" = loaded ] || continue; '
    'f="$(systemctl show -p FragmentPath --value "$u" 2>/dev/null)"; '
    's="$(systemctl show -p SourcePath --value "$u" 2>/dev/null)"; '
    'if [ -n "$f$s" ] && [ ! -e "$f" ] && [ ! -e "$s" ]; then continue; fi; '
    'echo "$u"; '
    "done"
)
SHOW_DELIMITER = "@@SHOW@@"
# Then the failed units that still exist (`FAILED_EXISTING_UNITS`).
FAILED_DELIMITER = "@@FAILED@@"
SERVICES_COMMAND = (
    "if command -v systemctl >/dev/null 2>&1; then "
    "systemctl list-units --type=service --all --plain --no-legend --no-pager "
    "2>/dev/null; "
    f"echo {SHOW_DELIMITER}; "
    "units=\"$(systemctl list-units --type=service --state=running --plain --no-legend "
    "--no-pager 2>/dev/null | awk '{u=$1; if (u == \"●\") u=$2; print u}')\"; "
    "if [ -n \"$units\" ]; then "
    "systemctl show --no-pager "
    "-p Id,CPUUsageNSec,MemoryCurrent,MemoryPeak,ActiveEnterTimestampMonotonic "
    "$units 2>/dev/null; "
    "fi; "
    f"echo {FAILED_DELIMITER}; "
    f"{FAILED_EXISTING_UNITS}; "
    "fi"
)

# systemd prints UINT64_MAX (or "[not set]") for a counter accounting
# isn't enabled for.
_UNSET = 18446744073709551615


class ServiceEntry(TypedDict):
    unit: str
    load_state: str
    active_state: str
    sub_state: str
    description: str
    # Only for running units, and only when cgroup accounting reports it.
    cpu_usage_nsec: int | None
    memory_bytes: int | None
    memory_peak_bytes: int | None
    active_enter_monotonic: int | None


def _counter(value: str | None) -> int | None:
    if value is None or not value.isdecimal():
        return None
    number = int(value)
    return None if number >= _UNSET else number


def _parse_show_blocks(raw: str) -> dict[str, dict[str, str]]:
    blocks: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for line in [*raw.splitlines(), ""]:
        if not line.strip():
            unit = current.get("Id")
            if unit:
                blocks[unit] = current
            current = {}
            continue
        key, sep, value = line.partition("=")
        if sep:
            current[key.strip()] = value.strip()
    return blocks


def parse_services_output(raw: str) -> list[ServiceEntry]:
    """Parse `systemctl list-units --type=service --all --plain --no-legend`
    output (then the running units' usage and the failed units that still
    exist); units whose file is gone are left out. Each line:
    `UNIT LOAD ACTIVE SUB DESCRIPTION`, the first four fields
    whitespace-separated with no internal spaces, the description free
    text running to end of line. A line that doesn't even have four
    fields (never seen in practice, but the input is a remote command's
    output, not something to trust blindly) is skipped rather than raising.
    """
    listing, _, rest = raw.partition(SHOW_DELIMITER)
    show, has_failed, failed_part = rest.partition(FAILED_DELIMITER)
    usage = _parse_show_blocks(show)
    # Failed units that still exist; without the section, trust the list.
    still_there = {line.strip() for line in failed_part.splitlines() if line.strip()}
    services: list[ServiceEntry] = []
    for line in listing.splitlines():
        # A unit name marked `not-found`/`masked` can be prefixed with a
        # bullet ("● ") by some systemd versions even with `--plain` —
        # strip it defensively.
        fields = line.strip().lstrip("●").strip().split(None, 4)
        if len(fields) < 4:
            continue
        unit, load_state, active_state, sub_state = fields[:4]
        # A unit whose file is gone (its package removed) is no service
        # any more, even while systemd still remembers it failed.
        if load_state == "not-found":
            continue
        if has_failed and active_state == "failed" and unit not in still_there:
            continue
        description = fields[4] if len(fields) > 4 else ""
        unit_usage = usage.get(unit, {})
        services.append(
            ServiceEntry(
                unit=unit,
                load_state=load_state,
                active_state=active_state,
                sub_state=sub_state,
                description=description,
                cpu_usage_nsec=_counter(unit_usage.get("CPUUsageNSec")),
                memory_bytes=_counter(unit_usage.get("MemoryCurrent")),
                memory_peak_bytes=_counter(unit_usage.get("MemoryPeak")),
                active_enter_monotonic=_counter(unit_usage.get("ActiveEnterTimestampMonotonic")),
            )
        )
    return services


async def gather_services(
    machine: Machine, secret: str | None, timeout_seconds: int
) -> list[ServiceEntry]:
    """Connect to a machine and list its systemd service units. Requires a
    pinned host key."""
    async with machine_connection(machine, secret, timeout_seconds) as conn:
        result = await conn.run(
            with_root_shim(SERVICES_COMMAND), check=False, timeout=timeout_seconds + 60
        )

    stdout = result.stdout or ""
    raw = stdout if isinstance(stdout, str) else stdout.decode()
    return parse_services_output(raw)
