"""Full S.M.A.R.T. detail per physical disk — the Monitoring tab's
S.M.A.R.T. table and its per-device attribute panel.

Gathered as one extra section of `app.ssh.facts.FACTS_COMMAND` (the facts
cadence, 10 minutes by default) rather than with every 2-minute monitoring
sample: the full `smartctl -a -j` dump is far bigger than the PASSED/FAILED
bit the monitoring sample already keeps for notifications, and none of it
(power-on hours, cycle counts, wear) moves on a minutes scale.

Only runs on bare metal (checked in-shell with `systemd-detect-virt`, the
same probe `Machine.is_physical` comes from — a virtual disk's S.M.A.R.T.
data is meaningless) and only when `smartctl` exists. Needs root on most
systems: the onboarding sudoers grant covers `/usr/sbin/smartctl`; without
it the plain (non-sudo) attempt usually just returns nothing useful.
`sudo -n -l <path>` asks whether the grant exists *before* running, so a
single `smartctl` run happens per disk — its exit status is a bitmask that
is non-zero even on a perfectly readable (just old or error-logged) disk,
so `sudo ... || plain ...` would run it twice and glue two JSON documents
together.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

SMART_DEVICE_DELIMITER = "@@SMART_DEVICE@@"
IO_ERRORS_PREFIX = "@@IOERR@@"
TEST_PREFIX = "@@TEST@@"

SMART_FACTS_SECTION = (
    "echo ===SMART===; "
    "if [ \"$(systemd-detect-virt 2>/dev/null)\" = none ] "
    "&& command -v smartctl >/dev/null 2>&1; then "
    "S=\"$(command -v smartctl)\"; "
    "if sudo -n -l \"$S\" >/dev/null 2>&1; then R=\"sudo -n $S\"; else R=\"$S\"; fi; "
    "for d in $(lsblk -d -n -o NAME,TYPE 2>/dev/null | awk '$2==\"disk\"{print $1}'); do "
    f"echo \"{SMART_DEVICE_DELIMITER} $d\"; "
    # The kernel's own I/O error count for the device since boot (hex,
    # SCSI/SATA only, world-readable) — no root needed.
    f"echo \"{IO_ERRORS_PREFIX} $(cat /sys/block/$d/device/ioerr_cnt 2>/dev/null)\"; "
    "$R -a -j \"/dev/$d\" 2>/dev/null; "
    "done; "
    "fi"
)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _num(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return None


# ATA attributes kept as counters for the disk's history: a rise in any of
# them is recorded as an event (`app.services.disk_history`).
_ATA_COUNTERS = {
    5: "reallocated",
    187: "uncorrectable_reported",
    197: "pending",
    198: "uncorrectable",
    199: "crc_errors",
}
# ATA attributes whose normalized value is "life left" (100 = new): the
# percent used is 100 minus it. In smartctl's order of preference.
_ATA_LIFE_LEFT = (231, 233, 177, 202, 169)


def _raw_number(row: dict[str, Any]) -> int | None:
    raw = _dict(row.get("raw"))
    value = raw.get("value")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _ata_rows(doc: dict[str, Any]) -> dict[int, dict[str, Any]]:
    ata = _dict(doc.get("ata_smart_attributes"))
    rows: dict[int, dict[str, Any]] = {}
    for row in ata.get("table") or []:
        if isinstance(row, dict) and isinstance(row.get("id"), int):
            rows[int(row["id"])] = row
    return rows


def _counters(doc: dict[str, Any]) -> dict[str, int]:
    """Error counters that only ever grow on a healthy disk's lifetime —
    reallocated/pending sectors, CRC errors, NVMe media errors, ..."""
    counters: dict[str, int] = {}
    rows = _ata_rows(doc)
    for attr_id, name in _ATA_COUNTERS.items():
        row = rows.get(attr_id)
        value = _raw_number(row) if row else None
        if value is not None:
            # Some firmwares pack extra data in the upper bytes of the raw
            # value; the low 32 bits hold the count.
            counters[name] = value & 0xFFFFFFFF
    nvme = _dict(doc.get("nvme_smart_health_information_log"))
    for key, name in (
        ("media_errors", "media_errors"),
        ("num_err_log_entries", "error_log_entries"),
        ("unsafe_shutdowns", "unsafe_shutdowns"),
    ):
        number = _num(nvme.get(key))
        if number is not None:
            counters[name] = int(number)
    grown = _num(doc.get("scsi_grown_defect_list"))
    if grown is not None:
        counters["reallocated"] = int(grown)
    return counters


def _wear_percent(doc: dict[str, Any]) -> float | None:
    """How much of an SSD's rated endurance is used, 0-100+ (NVMe
    `percentage_used` may pass 100). None for a disk that doesn't say."""
    nvme = _dict(doc.get("nvme_smart_health_information_log"))
    used = _num(nvme.get("percentage_used"))
    if used is not None:
        return float(used)
    endurance = _num(_dict(doc.get("endurance_used")).get("current_percent"))
    if endurance is not None:
        return float(endurance)
    rows = _ata_rows(doc)
    for attr_id in _ATA_LIFE_LEFT:
        row = rows.get(attr_id)
        value = _num(row.get("value")) if row else None
        if value is not None and 0 <= value <= 100:
            return float(100 - value)
    return None


def _written_bytes(doc: dict[str, Any], key_nvme: str, ata_id: int) -> int | None:
    """Host data written (or read) over the disk's life, in bytes."""
    nvme = _dict(doc.get("nvme_smart_health_information_log"))
    units = _num(nvme.get(key_nvme))
    if units is not None:
        # An NVMe "data unit" is 1000 sectors of 512 bytes.
        return int(units) * 512_000
    row = _ata_rows(doc).get(ata_id)
    lbas = _raw_number(row) if row else None
    if lbas is None:
        return None
    name = str(row.get("name") or "") if row else ""
    if "32MiB" in name:
        return lbas * 32 * 1024 * 1024
    if name.endswith("GiB") or "_GB" in name:
        return lbas * 1024 * 1024 * 1024
    block = _num(doc.get("logical_block_size"))
    return lbas * int(block or 512)


def _attributes(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The device's own attribute list, in the shape the detail panel shows
    — ATA's classic id/value/worst/threshold/raw table, or NVMe's flat
    health-log dict (no normalized value/threshold, just a raw number)."""
    attributes: list[dict[str, Any]] = []
    ata = doc.get("ata_smart_attributes")
    if isinstance(ata, dict):
        for row in ata.get("table") or []:
            if not isinstance(row, dict):
                continue
            raw = _dict(row.get("raw"))
            attributes.append(
                {
                    "id": row.get("id"),
                    "name": str(row.get("name", "")),
                    "value": _num(row.get("value")),
                    "worst": _num(row.get("worst")),
                    "threshold": _num(row.get("thresh")),
                    "raw": str(raw.get("string", raw.get("value", ""))),
                    "failing": bool(row.get("when_failed")),
                }
            )
    nvme = doc.get("nvme_smart_health_information_log")
    if isinstance(nvme, dict):
        for key, value in nvme.items():
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            elif isinstance(value, dict):
                continue
            attributes.append(
                {
                    "id": None,
                    "name": "".join(part.capitalize() for part in str(key).split("_")),
                    "value": None,
                    "worst": None,
                    "threshold": None,
                    "raw": str(value),
                    "failing": False,
                }
            )
    return attributes


_TEST_KINDS = {1: "short", 2: "long"}


def _self_test(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The disk's own test log: `{"running", "remaining_percent", "log":
    [{"kind", "status", "hours"}]}`, newest first, `status` "passed",
    "failed" or "aborted". None for a disk that keeps none."""
    log: list[dict[str, Any]] = []
    running, remaining = False, None

    def add(kind: Any, status: str, hours: Any) -> None:
        log.append({"kind": _TEST_KINDS.get(kind, "other"), "status": status, "hours": hours})

    ata = _dict(_dict(doc.get("ata_smart_self_test_log")).get("standard"))
    nvme = _dict(doc.get("nvme_self_test_log"))
    scsi = _dict(doc.get("scsi_self_test_0"))
    if ata or "ata_smart_data" in doc:
        status = _dict(_dict(_dict(doc.get("ata_smart_data")).get("self_test")).get("status"))
        # The upper half of the status byte: 15 while a test is running.
        running = int(_num(status.get("value")) or 0) >> 4 == 15
        remaining = _num(status.get("remaining_percent"))
        for row in ata.get("table") or []:
            code = int(_num(_dict(_dict(row).get("status")).get("value")) or 0) >> 4
            if code == 15:
                continue
            add(
                _num(_dict(row.get("type")).get("value")),
                "passed" if code == 0 else ("aborted" if code in (1, 2) else "failed"),
                _num(row.get("lifetime_hours")),
            )
    elif nvme:
        running = bool(_num(_dict(nvme.get("current_self_test_operation")).get("value")))
        done = _num(nvme.get("current_self_test_completion_percent"))
        remaining = 100 - done if running and done is not None else None
        for row in nvme.get("table") or []:
            code = int(_num(_dict(_dict(row).get("self_test_result")).get("value")) or 0)
            add(
                _num(_dict(row.get("self_test_code")).get("value")),
                "passed" if code == 0 else ("failed" if code in (5, 6, 7) else "aborted"),
                _num(row.get("power_on_hours")),
            )
    elif scsi:
        for index in range(20):
            row = _dict(doc.get(f"scsi_self_test_{index}"))
            if not row:
                break
            code = int(_num(_dict(row.get("result")).get("value")) or 0)
            if code == 15:
                running = True
                continue
            # 1, 2: background short and long; 5, 6: the foreground ones.
            kind = {5: 1, 6: 2}.get(int(_num(_dict(row.get("code")).get("value")) or 0))
            add(
                kind or _num(_dict(row.get("code")).get("value")),
                "passed" if code == 0 else ("aborted" if code in (1, 2) else "failed"),
                _num(_dict(row.get("power_on_time")).get("hours")),
            )
    else:
        return None
    return {"running": running, "remaining_percent": remaining, "log": log[:10]}


def self_test_command(device: str, serial: str, kind: str) -> str:
    """Start a "short" or "long" test of `/dev/<device>` — only while that
    is still the disk with `serial`: device names move on a reboot. Prints
    `@@TEST@@ started|changed|refused` and, refused, what smartctl said."""
    if not re.fullmatch(r"/dev/[A-Za-z0-9]+", device) or kind not in ("short", "long"):
        raise ValueError("not a disk or a kind of test")
    path = shlex.quote(device)
    return (
        'S="$(command -v smartctl || echo /usr/sbin/smartctl)"; '
        'if sudo -n -l "$S" >/dev/null 2>&1; then r() { sudo -n "$S" "$@"; }; '
        'else r() { "$S" "$@"; }; fi; '
        f"if ! r -i {path} 2>/dev/null | grep -i '^serial number:' "
        f"| grep -qwF -- {shlex.quote(serial)}; then echo '{TEST_PREFIX} changed'; "
        f'elif O="$(r -t {kind} {path} 2>&1)"; then echo \'{TEST_PREFIX} started\'; '
        f'else echo \'{TEST_PREFIX} refused\'; echo "$O" | tail -n 5; fi'
    )


def parse_self_test_output(output: str) -> tuple[str, str]:
    """`("started" | "changed" | "refused", what smartctl said)`."""
    _before, found, rest = output.partition(TEST_PREFIX + " ")
    state, _newline, text = rest.partition("\n")
    if not found or state.strip() not in ("started", "changed"):
        return "refused", (text if found else output).strip()[:500]
    return state.strip(), ""


def parse_smart_device(device: str, raw_json: str) -> dict[str, Any] | None:
    """One device's `smartctl -a -j` output → the stored summary. `None`
    when there's nothing usable (no JSON at all, or smartctl couldn't even
    open the device)."""
    try:
        doc = json.loads(raw_json)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None

    status = _dict(doc.get("smart_status"))
    passed = status.get("passed")
    capacity = _dict(doc.get("user_capacity"))
    nvme_capacity = _num(doc.get("nvme_total_capacity"))
    power_on = _dict(doc.get("power_on_time"))
    temperature = _dict(doc.get("temperature"))
    device_info = _dict(doc.get("device"))

    model = doc.get("model_name") or doc.get("model_family") or ""
    if not model and passed is None and not doc.get("serial_number"):
        return None

    protocol = str(device_info.get("protocol") or device_info.get("type") or "").lower()
    kind = "nvme" if "nvme" in protocol else ("sata" if protocol in ("ata", "sat") else protocol)
    rotation = _num(doc.get("rotation_rate"))

    return {
        "device": f"/dev/{device}",
        "model": str(model),
        "serial": str(doc.get("serial_number") or ""),
        "firmware": str(doc.get("firmware_version") or ""),
        "capacity_bytes": _num(capacity.get("bytes")) or nvme_capacity,
        "type": kind or None,
        "rotation_rpm": rotation if rotation else None,
        "passed": passed if isinstance(passed, bool) else None,
        "power_on_hours": _num(power_on.get("hours")),
        "power_cycles": _num(doc.get("power_cycle_count")),
        "temperature_c": _num(temperature.get("current")),
        "wear_percent": _wear_percent(doc),
        "written_bytes": _written_bytes(doc, "data_units_written", 241),
        "read_bytes": _written_bytes(doc, "data_units_read", 242),
        "counters": _counters(doc),
        "attributes": _attributes(doc),
        "self_test": _self_test(doc),
    }


def parse_smart_section(raw: str) -> list[dict[str, Any]] | None:
    """The whole facts SMART section → one summary per readable disk.
    `None` when the section is empty (a VM, no smartctl) — "not
    applicable", as opposed to `[]` ("ran, nothing readable")."""
    if not raw.strip():
        return None
    devices: list[dict[str, Any]] = []
    current_device: str | None = None
    buffer: list[str] = []

    def flush() -> None:
        if current_device is None or not buffer:
            return
        io_errors: int | None = None
        lines: list[str] = []
        for line in buffer:
            if line.startswith(IO_ERRORS_PREFIX):
                io_errors = _hex_count(line[len(IO_ERRORS_PREFIX) :])
            else:
                lines.append(line)
        parsed = parse_smart_device(current_device, "\n".join(lines))
        if parsed is not None:
            if io_errors is not None:
                parsed["counters"]["io_errors"] = io_errors
            devices.append(parsed)

    for line in raw.splitlines():
        if line.startswith(SMART_DEVICE_DELIMITER):
            flush()
            current_device = line[len(SMART_DEVICE_DELIMITER) :].strip() or None
            buffer = []
        else:
            buffer.append(line)
    flush()
    return devices


def _hex_count(text: str) -> int | None:
    """`/sys/block/<dev>/device/ioerr_cnt` ("0x1a") as a number."""
    text = text.strip()
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None
