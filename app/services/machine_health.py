"""Machine health: one verdict per machine — OK, info, warning or critical —
from the readings debcontrol already collects, split into twelve categories,
each problem with a stable key so it can be snoozed on its own.

How it fits together:

- `evaluate` is pure: a machine, its newest monitoring samples, its latest
  security audit and the thresholds (Settings → Checks & retention) in, the
  problems ("findings") out. Reachability is not one of them: it changes
  every minute and is applied when the status is worked out
  (`effective_findings`).
- `refresh` runs `evaluate` and stores the result on the machine
  (`Machine.health`, `Machine.health_status`). It is called after each
  monitoring sample (taken or failed), facts refresh, update check and
  security audit; `refresh_status_only` when the reachability check sees
  the machine come or go.
  It never raises: health must not break the job that called it.
- A snoozed problem (`MachineHealthSnooze`) no longer counts until its time
  passes, someone clears it, it goes away, or it gets worse than it was.
- On a change for the worse (or back to healthy) `refresh` sends
  `machine.health_degraded` / `machine.health_recovered`. Reachability is
  left out of that (it has notifications of its own), and snoozing or
  clearing a snooze never sends one.
- `score_of` turns the statuses into one number for the Dashboard and
  the daily trend.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.machine_columns import without_details
from app.db.models.app_settings import AppSettings
from app.db.models.machine import Machine
from app.db.models.machine_health_snooze import MachineHealthSnooze
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.notification_rule import NotificationEventType
from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus
from app.i18n import DEFAULT_LOCALE_CODE, get_locale, translate
from app.services import acknowledgements, disk_history, machine_baseline, proxmox_capacity
from app.services.disk_history import DEFAULT_THRESHOLDS as DEFAULT_DISK_THRESHOLDS
from app.services.disk_history import DiskThresholds
from app.services.machine_baseline import Baseline
from app.ssh import peripherals, proxmox

logger = logging.getLogger(__name__)

Severity = Literal["info", "warning", "critical"]
Status = Literal["ok", "info", "warning", "critical"]

SEVERITIES: tuple[Severity, ...] = ("info", "warning", "critical")
STATUSES: tuple[Status, ...] = ("ok", "info", "warning", "critical")
_RANK: dict[str, int] = {"ok": 0, "info": 1, "warning": 2, "critical": 3}

# In the order they are shown.
CATEGORIES: tuple[str, ...] = (
    "connection",
    "network",
    "cpu",
    "memory",
    "storage",
    "disks",
    "hardware",
    "services",
    "updates",
    "security",
    "docker",
    "backups",
)

# How many of the newest samples CPU use is averaged over, so one busy
# minute does not turn a machine yellow.
CPU_SAMPLES = 3
# A clock further off than this (ms) is a warning — TLS, Kerberos, TOTP
# and log correlation start to break well before a minute.
NTP_OFFSET_WARN_MS = 1000
# Internet packet loss (percent) from which it is a warning.
PACKET_LOSS_WARN_PERCENT = 20
# A failed backup task older than this is history, not a problem now.
BACKUP_FAILURE_DAYS = 2
# A guest's newest backup older than this many days is a warning.
# A machine whose last good configuration backup is older than this.
STALE_CONFIG_BACKUP_DAYS = 8
STALE_GUEST_BACKUP_DAYS = 7

# Snooze choices offered in the dialog; the API takes any number of hours.
# The same lengths as `acknowledgements.DURATION_CHOICES`: putting off a
# health problem, an unreachable machine and a failing check is one action
# to the person doing it.
SNOOZE_CHOICES: tuple[tuple[str, int | None], ...] = (
    ("1h", 1),
    ("8h", 8),
    ("24h", 24),
    ("3d", 24 * 3),
    ("7d", 24 * 7),
    ("gone", None),
)
# The problem that is the machine's own acknowledgement when snoozed: it
# also withholds every other notification about the machine.
UNREACHABLE_KEY = "connection.unreachable"
MAX_SNOOZE_HOURS = 24 * 366


def rank(status: str | None) -> int:
    return _RANK.get(status or "", -1)


def snooze_hours_for(choice: str) -> int | None:
    if choice == "until_recovered":  # what a check's form calls it
        return None
    for key, hours in SNOOZE_CHOICES:
        if key == choice:
            return hours
    raise ValueError(f'"{choice}" is not a snooze length.')


@dataclass(frozen=True)
class Thresholds:
    cpu_warn: int = 85
    cpu_critical: int = 95
    memory_warn: int = 85
    memory_critical: int = 95
    disk_warn: int = 85
    disk_critical: int = 95
    temperature_warn: int = 90
    temperature_critical: int = 97
    disk_full_warn_days: int = 7
    disk_full_critical_days: int = 2
    latency_warn: int = 150
    latency_critical: int = 500
    disks: DiskThresholds = DEFAULT_DISK_THRESHOLDS
    # Against the machine's usual behavior (app.services.machine_baseline).
    anomaly_detection: bool = True
    anomaly_deviations: int = machine_baseline.DEFAULT_DEVIATIONS
    mute_usual: bool = True

    @classmethod
    def from_settings(cls, settings: AppSettings) -> Thresholds:
        return cls(
            cpu_warn=settings.health_cpu_warn_percent,
            cpu_critical=settings.health_cpu_critical_percent,
            memory_warn=settings.health_memory_warn_percent,
            memory_critical=settings.health_memory_critical_percent,
            disk_warn=settings.health_disk_warn_percent,
            disk_critical=settings.health_disk_critical_percent,
            temperature_warn=settings.health_temperature_warn_celsius,
            temperature_critical=settings.health_temperature_critical_celsius,
            disk_full_warn_days=settings.health_disk_full_warn_days,
            disk_full_critical_days=settings.health_disk_full_critical_days,
            latency_warn=settings.health_latency_warn_ms,
            latency_critical=settings.health_latency_critical_ms,
            disks=DiskThresholds.from_settings(settings),
            anomaly_detection=settings.health_anomaly_detection,
            anomaly_deviations=settings.health_anomaly_deviations,
            mute_usual=settings.health_anomaly_mute_usual,
        )


@dataclass(frozen=True)
class Finding:
    """One problem. `message` is the i18n key `health.finding.<message>`,
    `params` its placeholders; `tab` is the machine tab that shows more."""

    key: str
    category: str
    severity: Severity
    message: str
    params: dict[str, Any] = field(default_factory=dict)
    tab: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "params": dict(self.params),
            "tab": self.tab,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding | None:
        severity = data.get("severity")
        category = data.get("category")
        if severity not in SEVERITIES or category not in CATEGORIES:
            return None
        return cls(
            key=str(data.get("key") or ""),
            category=str(category),
            severity=severity,
            message=str(data.get("message") or ""),
            params=dict(data.get("params") or {}),
            tab=data.get("tab"),
        )


def _level(value: float | None, warn: int, critical: int) -> Severity | None:
    if value is None:
        return None
    if value >= critical:
        return "critical"
    if value >= warn:
        return "warning"
    return None


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _usual_bucket(
    baseline: Baseline | None, metric: machine_baseline.Metric, th: Thresholds, now: datetime
) -> machine_baseline.Bucket | None:
    if baseline is None or not th.anomaly_detection:
        return None
    return baseline.usual(metric, now)


def _threshold_finding(
    key: str, category: str, value: float, warn: int, critical: int, message: str,
    bucket: machine_baseline.Bucket | None, th: Thresholds,
) -> Finding | None:
    """A percentage over its warning or critical level — information
    instead of a warning when the machine is usually this busy at this
    hour (machine_baseline), never instead of critical."""
    severity = _level(value, warn, critical)
    if severity is None:
        return None
    if severity == "warning" and th.mute_usual and bucket and machine_baseline.is_usual(
        value, bucket
    ):
        return Finding(key, category, "info", f"{message}_usual",
                       {"percent": round(value), "usual": round(bucket.p95)}, "monitoring")
    return Finding(key, category, severity, message, {"percent": round(value)}, "monitoring")


def _cpu(
    samples: Sequence[MachineMonitoringSample],
    th: Thresholds,
    baseline: Baseline | None = None,
    now: datetime | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    values = [s.cpu_percent for s in samples[:CPU_SAMPLES] if s.cpu_percent is not None]
    if values:
        average = sum(values) / len(values)
        bucket = _usual_bucket(baseline, "cpu", th, now or datetime.now(UTC))
        finding = _threshold_finding("cpu.usage", "cpu", average, th.cpu_warn,
                                     th.cpu_critical, "cpu_high", bucket, th)
        if finding:
            findings.append(finding)
    hottest = _hottest(samples[:CPU_SAMPLES], is_cpu_sensor)
    if hottest:
        severity = _level(hottest[0], th.temperature_warn, th.temperature_critical)
        if severity:
            findings.append(
                Finding("cpu.temperature", "cpu", severity, "temperature_high",
                        {"celsius": round(hottest[0]), "sensor": hottest[1]}, "monitoring")
            )
    return findings


# The CPU's own sensors (lm-sensors / hwmon chip names and labels): Intel
# coretemp, AMD k10temp/zenpower, ARM SoC thermal zones. Drives (NVMe
# "Sensor 2" is the controller, which runs far hotter), GPUs, board chips
# and ACPI zones are not the CPU — drives have their own limits (Disks),
# GPUs theirs (Hardware).
_CPU_CHIPS = ("coretemp", "k10temp", "zenpower", "k8temp", "cpu_thermal", "cpu-thermal",
              "soc_thermal", "cpu")
GPU_TEMP_WARN = 95
GPU_TEMP_CRITICAL = 105
_GPU_CHIPS = ("amdgpu", "i915", "xe ", "nouveau", "radeon", "gpu ")


def is_cpu_sensor(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith(_CPU_CHIPS) or lowered.startswith(("package id", "tctl", "tdie"))


def is_gpu_sensor(name: str) -> bool:
    return name.lower().startswith(_GPU_CHIPS)


def _hottest(
    samples: Sequence[MachineMonitoringSample], wanted: Any
) -> tuple[float, str] | None:
    """The hottest of the `wanted` sensors, each averaged over `samples`
    (a one-minute spike is not a problem). AMD's Tdie, where the CPU
    reports it, wins over Tctl (which carries an offset on some models)."""
    readings: dict[str, list[float]] = {}
    for sample in samples:
        for sensor in sample.sensor_temps or []:
            if not isinstance(sensor, dict):
                continue
            name = str(sensor.get("name") or "")
            celsius = _number(sensor.get("celsius"))
            if celsius is not None and wanted(name):
                readings.setdefault(name, []).append(celsius)
    if any("tdie" in name.lower() for name in readings):
        readings = {k: v for k, v in readings.items() if "tctl" not in k.lower()}
    hottest: tuple[float, str] | None = None
    for name, values in readings.items():
        average = sum(values) / len(values)
        if hottest is None or average > hottest[0]:
            hottest = (average, name)
    return hottest


def _network(
    machine: Machine, samples: Sequence[MachineMonitoringSample], th: Thresholds
) -> list[Finding]:
    """Connectivity seen from the machine (app.ssh.connectivity) and bond
    ports. A failure counts once it shows in the two newest samples (one
    lost round of pings is not an outage); latency is averaged like CPU."""
    findings: list[Finding] = []
    recent = list(samples[:2])

    def persistent(check: Any) -> bool:
        return bool(recent) and all(check(s) for s in recent)

    gateway_down = persistent(lambda s: (s.gateway_loss_percent or 0) >= 100)
    if gateway_down:
        findings.append(
            Finding("network.gateway", "network", "warning", "gateway_unreachable",
                    {"gateway": machine.default_gateway or "?"}, "monitoring")
        )
    if persistent(lambda s: (s.internet_loss_percent or 0) >= 100):
        if not gateway_down:
            findings.append(Finding("network.internet", "network", "warning",
                                    "internet_unreachable", {}, "monitoring"))
    else:
        newest = samples[0] if samples else None
        loss = newest.internet_loss_percent if newest else None
        if loss is not None and loss >= PACKET_LOSS_WARN_PERCENT:
            findings.append(
                Finding("network.packet_loss", "network", "warning", "internet_packet_loss",
                        {"percent": round(loss)}, "monitoring")
            )
        values = [
            s.internet_latency_ms for s in samples[:CPU_SAMPLES]
            if s.internet_latency_ms is not None
        ]
        if values:
            average = sum(values) / len(values)
            severity = _level(average, th.latency_warn, th.latency_critical)
            if severity:
                findings.append(
                    Finding("network.latency", "network", severity, "internet_latency_high",
                            {"ms": round(average)}, "monitoring")
                )
    if persistent(lambda s: s.dns_ok is False):
        findings.append(Finding("network.dns", "network", "warning", "dns_failing",
                                {}, "monitoring"))
    if persistent(lambda s: s.ntp_synced is False):
        findings.append(Finding("network.ntp", "network", "warning", "ntp_unsynced",
                                {}, "monitoring"))
    else:
        offset = samples[0].ntp_offset_ms if samples else None
        if offset is not None and abs(offset) >= NTP_OFFSET_WARN_MS:
            findings.append(
                Finding("network.ntp", "network", "warning", "ntp_offset",
                        {"ms": round(offset)}, "monitoring")
            )
    links = {str(link.get("name")): link for link in machine.network_links or []}
    for name, link in sorted(links.items()):
        master = links.get(str(link.get("master") or ""))
        if master and master.get("kind") == "bond" and link.get("state") == "down":
            findings.append(
                Finding(f"network.bond_port:{name}", "network", "warning", "bond_port_down",
                        {"name": name, "bond": master.get("name")}, "monitoring")
            )
    return findings


def _memory(
    machine: Machine,
    newest: MachineMonitoringSample | None,
    th: Thresholds,
    baseline: Baseline | None = None,
    now: datetime | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    # A Proxmox VE node whose running guests were given more memory than
    # it has (app.services.proxmox_capacity).
    node = proxmox_capacity.local_capacity(machine)
    if node is not None and node.overcommitted:
        findings.append(
            Finding("memory.overcommit", "memory", "warning", "memory_overcommitted",
                    {"given": _gib(node.mem_running_bytes),
                     "total": _gib(node.mem_total_bytes or 0)}, "proxmox")
        )
    if newest is None or newest.ram_used_bytes is None or not newest.ram_total_bytes:
        return findings
    percent = newest.ram_used_bytes / newest.ram_total_bytes * 100
    bucket = _usual_bucket(baseline, "memory", th, now or datetime.now(UTC))
    finding = _threshold_finding("memory.usage", "memory", percent, th.memory_warn,
                                 th.memory_critical, "memory_high", bucket, th)
    if finding:
        findings.append(finding)
    return findings


# Where each unusual metric is shown: (finding key, category, message).
_UNUSUAL: dict[str, tuple[str, str, str]] = {
    "cpu": ("cpu.unusual", "cpu", "cpu_unusual"),
    "load": ("cpu.load_unusual", "cpu", "load_unusual"),
    "memory": ("memory.unusual", "memory", "memory_unusual"),
    "network": ("network.traffic_unusual", "network", "traffic_unusual"),
    "latency": ("network.latency_unusual", "network", "latency_unusual"),
}
# Every finding about unusual behavior (the Dashboard's widget lists them).
UNUSUAL_KEYS: frozenset[str] = frozenset(
    {key for key, _category, _message in _UNUSUAL.values()} | {"network.traffic_dropped"}
)
# A fixed-threshold finding that already says the same thing.
_SAME_AS: dict[str, str] = {
    "cpu": "cpu.usage",
    "memory": "memory.usage",
    "latency": "network.latency",
}


def _shown(metric: str, value: float) -> float:
    """A reading as the finding text shows it: MB/s for traffic, one
    decimal for load, whole numbers otherwise."""
    if metric == "network":
        return round(value / 1_000_000, 1)
    if metric == "load":
        return round(value, 1)
    return round(value)


def _unusual(
    samples: Sequence[MachineMonitoringSample],
    baseline: Baseline | None,
    th: Thresholds,
    now: datetime,
    found: Sequence[Finding],
) -> list[Finding]:
    """What is out of the machine's usual behavior at this hour
    (app.services.machine_baseline)."""
    if baseline is None or not th.anomaly_detection or not baseline.ready(now):
        return []
    serious = {f.key for f in found if f.severity != "info"}
    findings: list[Finding] = []
    for metric, value in machine_baseline.current(samples).items():
        bucket = baseline.usual(metric, now)
        if bucket is None:
            continue
        verdict = machine_baseline.unusual(metric, value, bucket, th.anomaly_deviations)
        if verdict is None or _SAME_AS.get(metric) in serious:
            continue
        key, category, message = _UNUSUAL[metric]
        params = {"value": _shown(metric, value), "usual": _shown(metric, bucket.median)}
        if verdict == "low":
            findings.append(Finding("network.traffic_dropped", "network", "info",
                                    "traffic_dropped", params, "monitoring"))
            continue
        severity: Severity = "warning" if verdict == "very_high" else "info"
        findings.append(Finding(key, category, severity, message, params, "monitoring"))
    return findings


def _gib(value: int) -> str:
    return f"{value / 1024**3:.1f}".rstrip("0").rstrip(".")


def _storage(
    machine: Machine, newest: MachineMonitoringSample | None, th: Thresholds
) -> list[Finding]:
    findings: list[Finding] = []
    full_mounts: set[str] = set()
    for fs in (newest.filesystems or []) if newest else []:
        mount = str(fs.get("mount") or "")
        severity = _level(_number(fs.get("use_percent")), th.disk_warn, th.disk_critical)
        if mount and severity:
            full_mounts.add(mount)
            findings.append(
                Finding(f"storage.fs:{mount}", "storage", severity, "filesystem_full",
                        {"mount": mount, "percent": fs.get("use_percent")}, "monitoring")
            )
    for mount, forecast in sorted((machine.disk_forecast or {}).items()):
        days = _number((forecast or {}).get("days_until_full"))
        if days is None or mount in full_mounts:
            continue
        filling: Severity | None = None
        if days <= th.disk_full_critical_days:
            filling = "critical"
        elif days <= th.disk_full_warn_days:
            filling = "warning"
        if filling:
            findings.append(
                Finding(f"storage.forecast:{mount}", "storage", filling, "filesystem_filling",
                        {"mount": mount, "days": round(days, 1)}, "monitoring")
            )
    for storage in machine.pve_storage or []:
        name = str(storage.get("name") or "")
        if not name or not storage.get("enabled", True):
            continue
        if not storage.get("active"):
            findings.append(
                Finding(f"storage.pve:{name}", "storage", "warning", "pve_storage_inactive",
                        {"name": name}, "proxmox")
            )
            continue
        severity = _level(_number(storage.get("used_percent")), th.disk_warn, th.disk_critical)
        if severity:
            findings.append(
                Finding(f"storage.pve:{name}", "storage", severity, "pve_storage_full",
                        {"name": name, "percent": storage.get("used_percent")}, "proxmox")
            )
    return findings


def _disks(
    machine: Machine, newest: MachineMonitoringSample | None, th: Thresholds
) -> list[Finding]:
    findings: list[Finding] = []
    for smart in machine.smart_devices or []:
        if not isinstance(smart, dict):
            continue
        name = str(smart.get("device") or "")
        temp = smart.get("temperature_c")
        severity = disk_history.temperature_level(smart, th.disks)
        if severity:
            findings.append(
                Finding(f"disks.temperature:{name}", "disks", severity, "disk_temperature",
                        {"device": name, "value": temp}, "monitoring")
            )
        severity = disk_history.wear_level(smart, th.disks)
        if severity:
            findings.append(
                Finding(f"disks.wear:{name}", "disks", severity, "disk_wear",
                        {"device": name, "value": smart.get("wear_percent")}, "monitoring")
            )
        risk = str((smart.get("prediction") or {}).get("risk") or "")
        if risk in ("elevated", "high"):
            findings.append(
                Finding(f"disks.risk:{name}", "disks",
                        "critical" if risk == "high" else "warning", f"disk_risk_{risk}",
                        {"device": name}, "monitoring")
            )
    for disk in (newest.smart_disks or []) if newest else []:
        if isinstance(disk, dict) and disk.get("healthy") is False:
            device = str(disk.get("device") or "")
            findings.append(
                Finding(f"disks.smart:{device}", "disks", "critical", "smart_failed",
                        {"device": device}, "monitoring")
            )
    for pool in machine.zfs_pools or []:
        health = str(pool.get("health") or "")
        if health and health != "ONLINE":
            name = str(pool.get("name") or "")
            findings.append(
                Finding(f"disks.zfs:{name}", "disks",
                        "warning" if health == "DEGRADED" else "critical", "zfs_pool",
                        {"name": name, "health": health}, "proxmox")
            )
    return findings


def _hardware(
    machine: Machine, samples: Sequence[MachineMonitoringSample] = ()
) -> list[Finding]:
    """A UPS on battery or asking for a new battery, the sensors the BMC
    itself reports past a threshold (IPMI), and a GPU running hotter than
    any card is meant to."""
    findings: list[Finding] = []
    hottest = _hottest(samples[:CPU_SAMPLES], is_gpu_sensor)
    if hottest:
        severity = _level(hottest[0], GPU_TEMP_WARN, GPU_TEMP_CRITICAL)
        if severity:
            findings.append(
                Finding("hardware.gpu_temperature", "hardware", severity, "temperature_high",
                        {"celsius": round(hottest[0]), "sensor": hottest[1]}, "monitoring")
            )
    for device in machine.ups_devices or []:
        if not isinstance(device, dict):
            continue
        name = str(device.get("name") or "")
        if device.get("on_battery"):
            low = bool(device.get("low_battery"))
            findings.append(
                Finding(f"hardware.ups:{name}", "hardware", "critical" if low else "warning",
                        "ups_low_battery" if low else "ups_on_battery",
                        {"name": name}, "monitoring")
            )
        if device.get("replace_battery"):
            findings.append(
                Finding(f"hardware.ups_battery:{name}", "hardware", "warning",
                        "ups_replace_battery", {"name": name}, "monitoring")
            )
    for sensor in peripherals.ipmi_problems(machine.ipmi):
        name = str(sensor.get("name") or "")
        reading = sensor.get("value")
        findings.append(
            Finding(f"hardware.ipmi:{name}", "hardware",
                    "critical" if sensor.get("status") == "critical" else "warning",
                    "ipmi_sensor",
                    {"sensor": name,
                     "reading": f"{reading:g} {sensor.get('unit') or ''}".strip()
                     if isinstance(reading, (int, float)) else (sensor.get("reading") or "?")},
                    "monitoring")
        )
    return findings


def _services(machine: Machine) -> list[Finding]:
    findings = [
        Finding(f"services.unit:{unit}", "services", "warning", "unit_failed",
                {"unit": unit}, "monitoring")
        for unit in machine.failed_units or []
    ]
    cluster = machine.pve_cluster or {}
    if cluster.get("quorate") is False:
        findings.append(
            Finding("services.quorum", "services", "critical", "quorum_lost",
                    {"cluster": str(cluster.get("name") or "")}, "proxmox")
        )
    if machine.pmg_data and proxmox.mail_queue_backlog(machine.pmg_data) >= proxmox.MAIL_QUEUE_WARN:
        findings.append(
            Finding("services.mail_queue", "services", "warning", "mail_queue",
                    {"count": proxmox.mail_queue_backlog(machine.pmg_data)}, "proxmox")
        )
    return findings


def _updates(machine: Machine) -> list[Finding]:
    findings: list[Finding] = []
    if machine.security_upgradable_count:
        findings.append(
            Finding("updates.security", "updates", "warning", "security_updates",
                    {"count": machine.security_upgradable_count}, "updates")
        )
    if machine.reboot_required:
        findings.append(Finding("updates.reboot", "updates", "warning", "reboot_required",
                                {}, "updates"))
    pending = sum(
        count or 0
        for count in (
            machine.upgradable_count,
            machine.flatpak_upgradable_count,
            machine.snap_upgradable_count,
        )
    )
    if pending:
        findings.append(Finding("updates.pending", "updates", "info", "updates_pending",
                                {"count": pending}, "updates"))
    if machine.updates_check_error:
        findings.append(Finding("updates.check_error", "updates", "info", "update_check_failed",
                                {}, "updates"))
    return findings


@dataclass(frozen=True)
class AuditSummary:
    """The open findings of a machine's latest successful security audit."""

    failed_checks: int
    warnings: int


def _security(machine: Machine, audit: AuditSummary | None) -> list[Finding]:
    findings: list[Finding] = []
    # A failed check is a warning; Lynis warnings alone (every machine has
    # some) are information.
    if audit and (audit.failed_checks or audit.warnings):
        findings.append(
            Finding("security.audit", "security",
                    "warning" if audit.failed_checks else "info", "audit_findings",
                    {"failed": audit.failed_checks, "warnings": audit.warnings}, "security")
        )
    return findings


def _docker(machine: Machine) -> list[Finding]:
    findings: list[Finding] = []
    if machine.docker_status == "no_access":
        findings.append(Finding("docker.no_access", "docker", "info", "docker_no_access",
                                {}, "docker"))
    if machine.docker_status == "ok":
        for container in machine.docker_containers or []:
            name = str(container.get("name") or "")
            if container.get("health") == "unhealthy":
                findings.append(
                    Finding(f"docker.container:{name}", "docker", "warning",
                            "container_unhealthy", {"name": name}, "docker")
                )
            elif container.get("state") == "restarting":
                findings.append(
                    Finding(f"docker.container:{name}", "docker", "warning",
                            "container_restarting", {"name": name}, "docker")
                )
    vulns = machine.docker_vulnerabilities or {}
    critical, high = int(vulns.get("critical") or 0), int(vulns.get("high") or 0)
    if critical or high:
        findings.append(
            Finding("docker.vulnerabilities", "docker", "warning" if critical else "info",
                    "image_vulnerabilities", {"critical": critical, "high": high}, "docker")
        )
    return findings


def _backups(machine: Machine, now: datetime) -> list[Finding]:
    findings: list[Finding] = []
    uncovered, _signed_off = proxmox.split_not_backed_up(
        machine.pve_backups, machine.pve_backup_exempt, machine.pve_guests
    )
    if uncovered:
        findings.append(
            Finding("backups.not_backed_up", "backups", "warning", "guests_not_backed_up",
                    {"count": len(uncovered)}, "proxmox")
        )
    cutoff = int((now - timedelta(days=BACKUP_FAILURE_DAYS)).timestamp())
    last = proxmox.last_backup(machine.pve_backups)
    if last and last.get("ok") is False and int(last.get("started_at") or 0) >= cutoff:
        findings.append(Finding("backups.failed", "backups", "warning", "backup_failed",
                                {}, "proxmox"))
    oldest = proxmox.oldest_guest_backup_days(
        machine.pve_guests, machine.pve_guest_backups, machine.pve_backup_exempt,
        int(now.timestamp()),
    )
    if oldest is not None and oldest > STALE_GUEST_BACKUP_DAYS:
        findings.append(Finding("backups.stale", "backups", "warning", "guest_backup_stale",
                                {"days": oldest}, "proxmox"))
    pbs = proxmox.pbs_failures(machine.pbs_data)
    if pbs:
        findings.append(Finding("backups.pbs", "backups", "warning", "pbs_failures",
                                {"count": len(pbs)}, "proxmox"))
    # Configuration backup (app.services.config_backup): only once the
    # machine has been backed up at all, so a fleet that doesn't use it
    # stays green.
    if machine.config_backup_status == "failed":
        findings.append(Finding("backups.config_failed", "backups", "warning",
                                "config_backup_failed", {}, "backup"))
    last_ok = machine.config_backup_last_success_at
    if last_ok is not None:
        aware = last_ok if last_ok.tzinfo else last_ok.replace(tzinfo=UTC)
        days = (now - aware).days
        if days > STALE_CONFIG_BACKUP_DAYS:
            findings.append(Finding("backups.config_stale", "backups", "warning",
                                    "config_backup_stale", {"days": days}, "backup"))
    return findings


def evaluate(
    machine: Machine,
    samples: Sequence[MachineMonitoringSample],
    thresholds: Thresholds,
    *,
    audit: AuditSummary | None = None,
    now: datetime | None = None,
    baseline: Baseline | None = None,
) -> list[Finding]:
    """Every problem on `machine` right now, reachability aside. `samples`
    are its newest monitoring samples, newest first; `baseline` its usual
    behavior, when learned."""
    now = now or datetime.now(UTC)
    newest = samples[0] if samples else None
    findings: list[Finding] = []
    if machine.host_key_changed_fingerprint:
        findings.append(Finding("connection.host_key", "connection", "critical",
                                "host_key_changed", {}, None))
    findings += _network(machine, samples, thresholds)
    findings += _cpu(samples, thresholds, baseline, now)
    findings += _memory(machine, newest, thresholds, baseline, now)
    findings += _unusual(samples, baseline, thresholds, now, findings)
    findings += _storage(machine, newest, thresholds)
    findings += _disks(machine, newest, thresholds)
    findings += _hardware(machine, samples)
    findings += _services(machine)
    findings += _updates(machine)
    findings += _security(machine, audit)
    findings += _docker(machine)
    findings += _backups(machine, now)
    return findings


# --- Reading what is stored -------------------------------------------------

# Failed samples in a row before "SSH failed" is critical.
SSH_FAILURES_CRITICAL = 2


def stored_findings(machine: Machine) -> list[Finding]:
    record = machine.health or {}
    findings = [Finding.from_dict(f) for f in record.get("findings") or [] if isinstance(f, dict)]
    result = [f for f in findings if f is not None]
    error = record.get("error")
    if error:
        # One failed sample is often a blip (a reboot, a busy sshd): only
        # informational until it happens SSH_FAILURES_CRITICAL times in a
        # row. A record from before the counter existed counts as critical.
        failures = record.get("error_count")
        severity: Severity = (
            "info"
            if isinstance(failures, int) and failures < SSH_FAILURES_CRITICAL
            else "critical"
        )
        message = "ssh_failed"
        if record.get("error_kind") == "timeout":
            # Signed in fine, the command was only too slow: the machine is
            # up, so never more than a warning.
            message = "sample_timed_out"
            severity = "info" if severity == "info" else "warning"
        result.insert(0, Finding("connection.ssh", "connection", severity, message,
                                 {"error": str(error)[:300]}, None))
    return result


def effective_findings(machine: Machine) -> list[Finding]:
    """The stored findings plus reachability: an unreachable machine is
    critical, and its SSH error (which follows from it) is left out."""
    findings = stored_findings(machine)
    if machine.is_reachable is False:
        findings = [f for f in findings if f.key != "connection.ssh"]
        findings.insert(0, Finding(UNREACHABLE_KEY, "connection", "critical",
                                   "unreachable", {}, None))
    return findings


def acknowledgement_as_snooze(machine: Machine) -> MachineHealthSnooze | None:
    """An acknowledged machine as the snooze of its "unreachable" problem —
    never stored (the acknowledgement on the machine is what counts), only
    shaped like one so both are shown and counted alike."""
    if not acknowledgements.is_active(machine):
        return None
    return MachineHealthSnooze(
        id=machine.id,
        machine_id=machine.id,
        finding_key=UNREACHABLE_KEY,
        severity="critical",
        until=machine.acknowledged_until,
        note=machine.acknowledged_note,
        created_by=machine.acknowledged_by,
        created_at=machine.acknowledged_at,
    )


def snooze_active(
    snooze: MachineHealthSnooze, finding: Finding | None, now: datetime
) -> bool:
    """Still in force for `finding` (its current state)."""
    if snooze.until is not None:
        until = snooze.until if snooze.until.tzinfo else snooze.until.replace(tzinfo=UTC)
        if until <= now:
            return False
    return not (finding is not None and rank(finding.severity) > rank(snooze.severity))


@dataclass
class HealthView:
    """A machine's health as shown: the status, what counts, what is
    snoozed (with its snooze), and what each category says."""

    status: Status | None
    active: list[Finding]
    snoozed: list[tuple[Finding, MachineHealthSnooze]]
    evaluated_at: datetime | None

    def category_status(self, category: str) -> Status:
        worst: Status = "ok"
        for finding in self.active:
            if finding.category == category and rank(finding.severity) > rank(worst):
                worst = finding.severity
        return worst

    @property
    def categories(self) -> list[tuple[str, Status, list[Finding], list[Finding]]]:
        return [
            (
                category,
                self.category_status(category),
                [f for f in self.active if f.category == category],
                [f for f, _s in self.snoozed if f.category == category],
            )
            for category in CATEGORIES
        ]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "evaluated_at": self.evaluated_at.isoformat() if self.evaluated_at else None,
            "categories": {c: self.category_status(c) for c in CATEGORIES},
            "problems": [f.as_dict() for f in self.active],
            "snoozed": [
                {**f.as_dict(), "snooze": snooze_to_dict(s)} for f, s in self.snoozed
            ],
        }


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _evaluated_at(machine: Machine) -> datetime | None:
    raw = (machine.health or {}).get("at")
    try:
        return datetime.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


def build_view(
    machine: Machine, snoozes: Iterable[MachineHealthSnooze], now: datetime | None = None
) -> HealthView:
    now = now or datetime.now(UTC)
    by_key = {s.finding_key: s for s in snoozes}
    if (acknowledged := acknowledgement_as_snooze(machine)) is not None:
        by_key[UNREACHABLE_KEY] = acknowledged
    active: list[Finding] = []
    snoozed: list[tuple[Finding, MachineHealthSnooze]] = []
    findings = effective_findings(machine)
    for finding in findings:
        snooze = by_key.get(finding.key)
        if snooze is not None and snooze_active(snooze, finding, now):
            snoozed.append((finding, snooze))
        else:
            active.append(finding)
    status: Status | None
    if machine.health is None and machine.is_reachable is not False:
        status = None
    else:
        status = "ok"
        for finding in active:
            if rank(finding.severity) > rank(status):
                status = finding.severity
    order = {c: i for i, c in enumerate(CATEGORIES)}
    active.sort(key=lambda f: (-rank(f.severity), order.get(f.category, 99), f.key))
    return HealthView(status=status, active=active, snoozed=snoozed,
                      evaluated_at=_evaluated_at(machine))


async def snoozes_for(db: AsyncSession, machine_id: uuid.UUID) -> list[MachineHealthSnooze]:
    result = await db.execute(
        select(MachineHealthSnooze)
        .where(MachineHealthSnooze.machine_id == machine_id)
        .order_by(MachineHealthSnooze.created_at)
    )
    return list(result.scalars().all())


async def view_for(db: AsyncSession, machine: Machine) -> HealthView:
    return build_view(machine, await snoozes_for(db, machine.id))


def snooze_to_dict(snooze: MachineHealthSnooze) -> dict[str, Any]:
    return {
        "id": str(snooze.id),
        "machine_id": str(snooze.machine_id),
        "finding_key": snooze.finding_key,
        "severity": snooze.severity,
        "until": snooze.until.isoformat() if snooze.until else None,
        "note": snooze.note,
        "created_by": snooze.created_by,
        "created_at": snooze.created_at.isoformat() if snooze.created_at else None,
    }


# --- Text -------------------------------------------------------------------


def finding_text(finding: Finding, locale_code: str | None = None) -> str:
    """The finding as one sentence, in `locale_code` (English by default)."""
    locale = get_locale(locale_code or DEFAULT_LOCALE_CODE)
    return translate(locale, f"health.finding.{finding.message}", **finding.params)


# --- Evaluating and storing -------------------------------------------------


async def _newest_samples(db: AsyncSession, machine_id: uuid.UUID) -> list[MachineMonitoringSample]:
    result = await db.execute(
        select(MachineMonitoringSample)
        .where(MachineMonitoringSample.machine_id == machine_id)
        .order_by(MachineMonitoringSample.sampled_at.desc())
        .limit(CPU_SAMPLES)
    )
    return list(result.scalars().all())


@dataclass(frozen=True)
class UsualNow:
    """A machine's usual behavior at this hour next to its readings now
    (the Health panel and `GET /api/v1/machines/{id}/health/usual`)."""

    enabled: bool
    baseline: Baseline | None
    ranges: list[machine_baseline.Range]
    now: datetime

    @property
    def ready_at(self) -> datetime | None:
        """When a machine still learning starts being compared."""
        if self.baseline is None or self.baseline.since is None:
            return None
        since = self.baseline.since
        return (since if since.tzinfo else since.replace(tzinfo=UTC)) + machine_baseline.MIN_HISTORY

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            **machine_baseline.status_dict(self.baseline, self.now),
            "hour_of_week": machine_baseline.hour_of_week(self.now),
            "ranges": [r.as_dict() for r in self.ranges],
        }


async def usual_now(db: AsyncSession, machine: Machine) -> UsualNow:
    from app.core.app_settings import get_or_create_app_settings

    settings = await get_or_create_app_settings(db)
    now = datetime.now(UTC)
    baseline = await machine_baseline.load(db, machine.id)
    ranges = machine_baseline.ranges_now(
        baseline,
        await _newest_samples(db, machine.id),
        now,
        settings.health_anomaly_deviations,
    )
    return UsualNow(settings.health_anomaly_detection, baseline, ranges, now)


async def _audit_summary(db: AsyncSession, machine: Machine) -> AuditSummary | None:
    # Imported here: security_audit imports the SSH layer, which this
    # module (read by templates) does not otherwise need.
    from app.services import platform_expectations, security_audit

    machine_id = machine.id

    audit = await db.scalar(
        select(SecurityAudit)
        .where(
            SecurityAudit.machine_id == machine_id,
            SecurityAudit.status == SecurityAuditStatus.SUCCEEDED,
        )
        .order_by(SecurityAudit.created_at.desc())
        .limit(1)
    )
    if audit is None:
        return None
    suppressed = set(await security_audit.suppressions(db, machine_id))
    suppressed |= set(platform_expectations.expected_audit_keys(machine, audit))
    counts = security_audit.counts(audit, suppressed)
    return AuditSummary(failed_checks=counts.failed_checks, warnings=counts.warnings)


async def apply_status(db: AsyncSession, machine: Machine) -> HealthView:
    """Recompute `Machine.health_status` from what is stored, the snoozes
    and reachability, dropping snoozes whose problem has gone or whose time
    has passed. The caller commits."""
    now = datetime.now(UTC)
    snoozes = await snoozes_for(db, machine.id)
    if machine.health is not None:
        present = {f.key for f in effective_findings(machine)}
        stale = [
            s.id
            for s in snoozes
            if s.finding_key not in present
            or (s.until is not None and not snooze_active(s, None, now))
        ]
        if stale:
            await db.execute(delete(MachineHealthSnooze).where(MachineHealthSnooze.id.in_(stale)))
            snoozes = [s for s in snoozes if s.id not in stale]
    view = build_view(machine, snoozes, now)
    machine.health_status = view.status
    return view


async def refresh(
    db: AsyncSession,
    machine: Machine,
    *,
    error: str | None = None,
    error_kind: str | None = None,
    notify_changes: bool = True,
) -> None:
    """Evaluate `machine` and store the result, then notify on a change of
    status. `error`: the sample could not be taken (SSH failed) — the
    previous findings are kept and the error is added; `error_kind`
    "timeout" = connected, but the command ran out of time. Commits; never
    raises."""
    try:
        # The calling job may have rolled back (expiring the machine) or
        # another job may have written since: start from what is stored.
        await db.refresh(machine)
        previous = _notified(machine)
        status_before = machine.health_status
        now = datetime.now(UTC)
        if error is not None:
            record = dict(machine.health or {"findings": []})
            previous_failures = record.get("error_count") if record.get("error") else 0
            record["error"] = error[:500]
            record["error_kind"] = error_kind
            record["error_count"] = (
                previous_failures + 1 if isinstance(previous_failures, int) else 1
            )
            record.setdefault("at", now.isoformat())
            machine.health = record
        else:
            from app.core.app_settings import get_or_create_app_settings

            settings = await get_or_create_app_settings(db)
            findings = evaluate(
                machine,
                await _newest_samples(db, machine.id),
                Thresholds.from_settings(settings),
                audit=await _audit_summary(db, machine),
                now=now,
                baseline=await machine_baseline.load(db, machine.id),
            )
            machine.health = {
                "at": now.isoformat(),
                "findings": [f.as_dict() for f in findings],
                "error": None,
            }
        view = await apply_status(db, machine)
        current = _basis(view)
        _remember_notified(machine, current)
        await db.commit()
        # The open pages redraw on a change (the first evaluation shows up
        # with their next poll).
        if status_before is not None and machine.health_status != status_before:
            await _publish_status(machine)
        if notify_changes:
            await _notify_change(db, machine, previous, current, view)
    except Exception:
        logger.warning("Health evaluation failed for %s", machine.name, exc_info=True)
        await db.rollback()


async def _publish_status(machine: Machine) -> None:
    from app.services.live_updates import KIND_STATUS, publish_fleet_event, publish_machine_event

    await publish_machine_event(str(machine.id), KIND_STATUS)
    await publish_fleet_event(KIND_STATUS)


def _basis(view: HealthView) -> str | None:
    """The status notifications go by: reachability left out, since being
    unreachable (and back) has notifications of its own."""
    if view.status is None:
        return None
    worst: Status = "ok"
    for finding in view.active:
        if finding.key != UNREACHABLE_KEY and rank(finding.severity) > rank(worst):
            worst = finding.severity
    return worst


def _notified(machine: Machine) -> str | None:
    value = (machine.health or {}).get("notified")
    return value if isinstance(value, str) and value in STATUSES else None


def _remember_notified(machine: Machine, status: str | None) -> None:
    if machine.health is not None and machine.health.get("notified") != status:
        machine.health = {**machine.health, "notified": status}


def degraded(previous: str | None, current: str | None) -> bool:
    """Worse than before, and at least a warning. Never from unknown: the
    first evaluation (after an upgrade) does not page anyone about problems
    that were already there."""
    return previous is not None and rank(current) >= rank("warning") and rank(current) > rank(
        previous
    )


def recovered(previous: str | None, current: str | None) -> bool:
    return rank(previous) >= rank("warning") and current in ("ok", "info")


async def _notify_change(
    db: AsyncSession,
    machine: Machine,
    previous: str | None,
    current: str | None,
    view: HealthView,
) -> None:
    from app.services.notifications import notify

    if degraded(previous, current):
        event = NotificationEventType.HEALTH_DEGRADED
    elif recovered(previous, current):
        event = NotificationEventType.HEALTH_RECOVERED
    else:
        return
    problems = [
        f for f in view.active if f.severity != "info" and f.key != UNREACHABLE_KEY
    ]
    await notify(
        db,
        event,
        machine=machine,
        context={
            "status": current or "",
            "previous_status": previous or "",
            "problem_count": len(problems),
            "problems": "\n".join(f"- {finding_text(f)}" for f in problems) or "-",
        },
    )


async def refresh_status_only(db: AsyncSession, machine: Machine) -> None:
    """After reachability changed: recompute the status from what is
    stored. Sends nothing — reachability has its own notifications, and the
    caller rings the live-update doorbell. Commits; never raises."""
    try:
        await apply_status(db, machine)
        await db.commit()
    except Exception:
        logger.warning("Health status update failed for %s", machine.name, exc_info=True)
        await db.rollback()


# --- Snoozing ---------------------------------------------------------------


class UnknownFindingError(LookupError):
    """No current problem with that key on the machine."""


async def snooze(
    db: AsyncSession,
    machine: Machine,
    key: str,
    *,
    hours: int | None,
    by: str | None,
    note: str | None = None,
) -> MachineHealthSnooze:
    """Snooze the current problem `key` for `hours` (None = until it is
    gone). Replaces an earlier snooze of the same problem. The caller
    commits."""
    finding = next((f for f in effective_findings(machine) if f.key == key), None)
    if finding is None:
        raise UnknownFindingError(key)
    if key == UNREACHABLE_KEY:
        await acknowledge(db, machine, by=by or "", note=note, hours=hours)
        row = acknowledgement_as_snooze(machine)
        assert row is not None
        return row
    if hours is not None and not 1 <= hours <= MAX_SNOOZE_HOURS:
        raise ValueError(f"hours must be between 1 and {MAX_SNOOZE_HOURS}")
    await db.execute(
        delete(MachineHealthSnooze).where(
            MachineHealthSnooze.machine_id == machine.id, MachineHealthSnooze.finding_key == key
        )
    )
    row = MachineHealthSnooze(
        machine_id=machine.id,
        finding_key=key,
        severity=finding.severity,
        until=datetime.now(UTC) + timedelta(hours=hours) if hours is not None else None,
        note=(note or "").strip()[:500] or None,
        created_by=by,
        created_at=datetime.now(UTC),
    )
    db.add(row)
    await db.flush()
    # Silently: snoozing the last problem is not "healthy again".
    _remember_notified(machine, _basis(await apply_status(db, machine)))
    return row


async def acknowledge(
    db: AsyncSession, machine: Machine, *, by: str, note: str | None, hours: int | None
) -> None:
    """Acknowledge the machine (`app.services.acknowledgements`) and stop
    counting its being unreachable. The caller commits."""
    acknowledgements.acknowledge(machine, by=by, note=note, hours=hours)
    await apply_status(db, machine)


async def clear_acknowledgement(db: AsyncSession, machine: Machine) -> None:
    acknowledgements.clear(machine)
    await apply_status(db, machine)


async def unsnooze(db: AsyncSession, machine: Machine, key: str) -> bool:
    """End the snooze of `key`. False when there was none. The caller
    commits."""
    if key == UNREACHABLE_KEY:
        was_active = acknowledgements.is_active(machine)
        await clear_acknowledgement(db, machine)
        return was_active
    result = await db.execute(
        delete(MachineHealthSnooze).where(
            MachineHealthSnooze.machine_id == machine.id, MachineHealthSnooze.finding_key == key
        )
    )
    _remember_notified(machine, _basis(await apply_status(db, machine)))
    return bool(getattr(result, "rowcount", 0))


# Which problem each notification event is about, and where its context
# names the affected items ("" = the problem has none). A snoozed problem
# withholds its own notification too; the events not listed here
# (a new disk event, a crash, an update result) report something new.
_EVENT_PROBLEMS: dict[NotificationEventType, tuple[str, str]] = {
    NotificationEventType.REBOOT_REQUIRED: ("updates.reboot", ""),
    NotificationEventType.SECURITY_UPDATES_AVAILABLE: ("updates.security", ""),
    NotificationEventType.SMART_FAILED: ("disks.smart", "devices"),
    NotificationEventType.SERVICE_FAILED: ("services.unit", "units"),
    NotificationEventType.DISK_FULL_PREDICTED: ("storage.forecast", "mount"),
    NotificationEventType.ZFS_POOL_UNHEALTHY: ("disks.zfs", "pools"),
    NotificationEventType.MAIL_QUEUE_BACKLOG: ("services.mail_queue", ""),
    NotificationEventType.CLUSTER_QUORUM_LOST: ("services.quorum", ""),
    NotificationEventType.UPS_ON_BATTERY: ("hardware.ups", "ups"),
    NotificationEventType.CONFIG_BACKUP_FAILED: ("backups.config_failed", ""),
    NotificationEventType.DOCKER_CONTAINER_UNHEALTHY: ("docker.container", "containers"),
    NotificationEventType.DOCKER_CONTAINER_RESTART_LOOP: ("docker.container", "containers"),
}


async def snoozed_event(
    db: AsyncSession,
    machine: Machine,
    event_type: NotificationEventType,
    context: dict[str, Any],
) -> MachineHealthSnooze | None:
    """The snooze that keeps this event from being sent: every item it
    names has to be snoozed (one failed unit out of two is still news)."""
    problem = _EVENT_PROBLEMS.get(event_type)
    if problem is None:
        return None
    prefix, field_name = problem
    if field_name:
        names = [n.strip() for n in str(context.get(field_name) or "").split(",") if n.strip()]
        wanted = {f"{prefix}:{name}" for name in names}
    else:
        wanted = {prefix}
    if not wanted:
        return None
    now = datetime.now(UTC)
    active = {
        row.finding_key: row
        for row in await snoozes_for(db, machine.id)
        if snooze_active(row, None, now)
    }
    if not wanted <= active.keys():
        return None
    return active[min(wanted)]


# --- The fleet --------------------------------------------------------------


@dataclass
class FleetHealth:
    counts: dict[str, int]
    unknown: int
    score: int | None

    def as_dict(self) -> dict[str, Any]:
        return {"counts": dict(self.counts), "unknown": self.unknown, "score": self.score}


def score_of(counts: dict[str, int]) -> int | None:
    """0-100: a healthy (or only informational) machine counts fully, one
    with a warning half, a critical one not at all. None with no machine
    evaluated."""
    known = sum(counts.get(s, 0) for s in STATUSES)
    if not known:
        return None
    points = counts.get("ok", 0) + counts.get("info", 0) + counts.get("warning", 0) * 0.5
    return round(points / known * 100)


async def fleet_health(
    db: AsyncSession, group_ids: AbstractSet[uuid.UUID] | None = None
) -> FleetHealth:
    """Counts per status over active machines (`group_ids`: the groups a
    restricted account may see, or None for the whole fleet)."""
    query = select(Machine.health_status, func.count()).where(Machine.is_active)
    if group_ids is not None:
        query = query.where(Machine.group_id.in_(group_ids))
    rows = (await db.execute(query.group_by(Machine.health_status))).all()
    counts: dict[str, int] = dict.fromkeys(STATUSES, 0)
    unknown = 0
    for status, count in rows:
        if status in counts:
            counts[status] = count
        else:
            unknown += count
    return FleetHealth(counts=counts, unknown=unknown, score=score_of(counts))


async def worst_machines(
    db: AsyncSession, group_ids: AbstractSet[uuid.UUID] | None = None, limit: int = 5
) -> list[tuple[Machine, HealthView]]:
    """The machines with a warning or a critical problem, worst first
    (`limit` 0 = all of them)."""
    query = (
        select(Machine)
        .options(*without_details(Machine.health))
        .where(Machine.is_active, Machine.health_status.in_(("warning", "critical")))
    )
    if group_ids is not None:
        query = query.where(Machine.group_id.in_(group_ids))
    machines = list((await db.execute(query)).scalars().all())
    if not machines:
        return []
    snooze_rows = (
        await db.execute(
            select(MachineHealthSnooze).where(
                MachineHealthSnooze.machine_id.in_([m.id for m in machines])
            )
        )
    ).scalars().all()
    by_machine: dict[uuid.UUID, list[MachineHealthSnooze]] = {}
    for row in snooze_rows:
        by_machine.setdefault(row.machine_id, []).append(row)
    views = [(m, build_view(m, by_machine.get(m.id, []))) for m in machines]
    views.sort(
        key=lambda mv: (
            -rank(mv[1].status),
            -sum(1 for f in mv[1].active if f.severity != "info"),
            mv[0].name.lower(),
        )
    )
    return views[:limit] if limit else views


async def all_snoozes(
    db: AsyncSession, group_ids: AbstractSet[uuid.UUID] | None = None
) -> list[tuple[Machine, MachineHealthSnooze, Finding | None]]:
    """Every snooze in force across the (visible) fleet, newest first, with
    the problem it is for."""
    query = (
        select(MachineHealthSnooze, Machine)
        .join(Machine, Machine.id == MachineHealthSnooze.machine_id)
        .options(*without_details(Machine.health))
    )
    if group_ids is not None:
        query = query.where(Machine.group_id.in_(group_ids))
    rows = (await db.execute(query.order_by(MachineHealthSnooze.created_at.desc()))).all()
    now = datetime.now(UTC)
    result: list[tuple[Machine, MachineHealthSnooze, Finding | None]] = []
    for snooze_row, machine in rows:
        finding = next(
            (f for f in effective_findings(machine) if f.key == snooze_row.finding_key), None
        )
        if snooze_row.until is not None and not snooze_active(snooze_row, None, now):
            continue
        result.append((machine, snooze_row, finding))
    # The acknowledged machines, in the same list.
    acknowledged = (
        select(Machine)
        .options(*without_details(Machine.health))
        .where(Machine.is_active, Machine.acknowledged_at.is_not(None))
    )
    if group_ids is not None:
        acknowledged = acknowledged.where(Machine.group_id.in_(group_ids))
    for machine in (await db.execute(acknowledged)).scalars():
        row = acknowledgement_as_snooze(machine)
        if row is not None:
            finding = next(
                (f for f in effective_findings(machine) if f.key == UNREACHABLE_KEY), None
            )
            result.append((machine, row, finding))
    result.sort(key=lambda item: _aware(item[1].created_at), reverse=True)
    return result
