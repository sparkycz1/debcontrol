"""Turns a machine's raw `MachineMonitoringSample` history into the
downsampled series the Monitoring tab's graphs actually render.

A machine sampled every `MONITORING_INTERVAL_SECONDS` (2 minutes by
default) accumulates ~720 rows/day — a 90-day view is ~65,000 rows, far
more points than an SVG sparkline (or a human) can usefully show. Rather
than have Postgres or the ORM do time-bucketed aggregation (which would
need either a raw/dialect-specific query or pulling in a real
time-series-friendly extension neither this app nor its SQLite test
backend has), this fetches the raw rows in the requested window (capped —
see `MAX_RAW_SAMPLES`; a longer window keeps every n-th row, evenly
across the whole window, see `load_spread_rows`) and downsamples them in
Python by simple
positional bucketing (every consecutive run of rows averaged into one
point) — not time-aligned buckets, just "spread evenly across however many
rows came back," which is good enough for a *trend* line and keeps this
portable and dependency-free.

Network/disk I/O are stored as cumulative counters (bytes since boot —
see `app.ssh.monitoring`'s module docstring), so a *rate* (bytes/sec) is
computed here from the delta between each consecutive pair of samples,
before downsampling — a counter that went backwards (device/interface
reset, e.g. a reboot) or a non-positive time delta yields a gap (`None`)
for that point rather than a nonsensical negative or infinite rate.

The builders below are pure functions; `load_machine_history` at the end
is the one I/O helper — the DB query both the Monitoring tab and
`GET /api/v1/machines/{id}/monitoring` run before handing rows to them.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_reachability_sample import MachineReachabilitySample

# Every option the Monitoring tab's range selector offers, and how far back
# each looks. Kept as an ordered dict-like tuple so the template can render
# the selector in this exact order.
TIME_RANGES: tuple[tuple[str, str, timedelta], ...] = (
    ("1h", "Last hour", timedelta(hours=1)),
    ("24h", "Last 24 hours", timedelta(hours=24)),
    ("7d", "Last 7 days", timedelta(days=7)),
    ("30d", "Last 30 days", timedelta(days=30)),
    ("90d", "Last 90 days", timedelta(days=90)),
)
DEFAULT_TIME_RANGE = "1h"

# At most this many raw rows (plus the newest one) are pulled into memory
# per series before downsampling; a window holding more is thinned evenly
# (`load_spread_rows`), never cut short. About 13 rows per chart point
# (`_TARGET_POINTS`) is plenty for an average; 20,000 (before 0.152.0) made
# a 7-day view load and crunch seconds' worth of JSON for the same chart.
MAX_RAW_SAMPLES = 2_000

# How many points a downsampled series targets — enough resolution for a
# ~560px-wide sparkline (see macros/charts.html) to look like a real trend
# line, not so many that the SVG itself gets heavy.
_TARGET_POINTS = 150


def time_range_delta(range_key: str) -> timedelta:
    by_key = {key: delta for key, _label, delta in TIME_RANGES}
    return by_key.get(range_key, by_key[DEFAULT_TIME_RANGE])


# `TimeWindow.range_key` for a from-to window that is not one of TIME_RANGES.
CUSTOM_RANGE = "custom"
# A custom window shorter than this shows nothing useful (samples are at
# least a minute apart); longer than the longest preset has no data left.
MIN_CUSTOM_SPAN = timedelta(minutes=5)
MAX_CUSTOM_SPAN = timedelta(days=366)


@dataclass(frozen=True)
class TimeWindow:
    """What stretch of history a chart page shows: one of `TIME_RANGES`
    ending now, or a custom from-to window (the from/to boxes, or a drag
    across a chart)."""

    range_key: str
    since: datetime
    # None = "up to now" (a preset), so a refresh keeps moving forward.
    until: datetime | None = None

    @property
    def is_custom(self) -> bool:
        return self.range_key == CUSTOM_RANGE

    @property
    def axis_format(self) -> str:
        """strftime format for the X axis: clock times within two days,
        dates beyond."""
        end = self.until or datetime.now(UTC)
        return "%H:%M" if end - self.since <= timedelta(hours=48) else "%d.%m."


def resolve_window(
    range_key: str,
    start: datetime | None = None,
    end: datetime | None = None,
    *,
    now: datetime | None = None,
) -> TimeWindow:
    """The window a request asks for. `start` and `end` together (aware
    datetimes) make a custom window — clamped to not end in the future and
    to span `MIN_CUSTOM_SPAN`..`MAX_CUSTOM_SPAN`; a pair in the wrong order
    is swapped. Otherwise `range_key`, falling back to the default like
    `normalize_range_key`."""
    now = now or datetime.now(UTC)
    if start is not None and end is not None:
        if end < start:
            start, end = end, start
        end = min(end, now)
        start = min(start, end - MIN_CUSTOM_SPAN)
        start = max(start, end - MAX_CUSTOM_SPAN)
        return TimeWindow(CUSTOM_RANGE, start, end)
    key = normalize_range_key(range_key)
    return TimeWindow(key, now - time_range_delta(key))


def _bucket_timestamps(timestamps: list[datetime], target_points: int) -> list[datetime]:
    """The same positional bucketing `_bucket_average` does, but returning
    one representative timestamp (the bucket's middle sample) per bucket
    instead of an average — used to label the X axis / hover tooltip of
    every graph built from the same `samples` list, since they all bucket
    identically (bucketing depends only on `len(samples)`, never on the
    values themselves)."""
    n = len(timestamps)
    if n <= target_points:
        return timestamps
    bucket_size = -(-n // target_points)
    return [
        timestamps[i + len(timestamps[i : i + bucket_size]) // 2]
        for i in range(0, n, bucket_size)
    ]


def _bucket_average(values: list[float | None], target_points: int) -> list[float | None]:
    """Averages `values` down to at most `target_points` entries, in order.
    A bucket that's entirely `None` (nothing measurable in that stretch)
    stays `None` rather than being silently treated as 0 — a real gap in
    the graph is more honest than a fake dip to zero."""
    n = len(values)
    if n <= target_points:
        return values
    bucket_size = -(-n // target_points)  # ceil division
    buckets: list[float | None] = []
    for i in range(0, n, bucket_size):
        chunk = [v for v in values[i : i + bucket_size] if v is not None]
        buckets.append(sum(chunk) / len(chunk) if chunk else None)
    return buckets


def _cumulative_series(
    samples: list[MachineMonitoringSample],
    list_attr: str,
    key_field: str,
) -> tuple[list[str], dict[str, list[dict[str, Any] | None]]]:
    """`list_attr` is `"network_io"` or `"disk_io"` — each sample's JSON
    list of `{key_field: ..., <value fields>: ...}` dicts. Returns (keys in
    first-seen order, {key: [entry-or-None per sample]})."""
    rows: list[dict[Any, dict[str, Any]]] = []
    seen: dict[str, None] = {}  # insertion-ordered set: first-seen order
    for s in samples:
        entries = {
            e.get(key_field): e for e in (getattr(s, list_attr) or []) if isinstance(e, dict)
        }
        rows.append(entries)
        for k in entries:
            if k and k not in seen:
                seen[k] = None
    keys = list(seen)
    per_key: dict[str, list[dict[str, Any] | None]] = {
        k: [entries.get(k) for entries in rows] for k in keys
    }
    return keys, per_key


def _filesystem_usage_series(
    samples: list[MachineMonitoringSample],
) -> tuple[list[str], dict[str, list[float | None]]]:
    """`{mount: [use_percent per sample]}` — one series per mount seen
    anywhere in the window, in first-seen order. Unlike network/disk I/O,
    `use_percent` is already a gauge (a snapshot value, not a cumulative
    counter), so this just reads it straight off each sample rather than
    computing a rate — a gap (`None`) is a sample where that mount wasn't
    reported at all (missing entirely, or unparseable), not zero usage."""
    keys: list[str] = []
    for s in samples:
        for entry in s.filesystems or []:
            mount = entry.get("mount")
            if mount and mount not in keys:
                keys.append(mount)

    per_key: dict[str, list[float | None]] = {k: [] for k in keys}
    for s in samples:
        entries: dict[Any, dict[str, Any]] = {
            e.get("mount"): e for e in (s.filesystems or [])
        }
        for mount in keys:
            matched = entries.get(mount)
            per_key[mount].append(matched.get("use_percent") if matched else None)
    return keys, per_key


_Cumulative = tuple[list[str], dict[str, list[dict[str, Any] | None]]]


def _gauge_series(
    samples: list[MachineMonitoringSample],
    list_attr: str,
    key_field: str,
    value_field: str,
    cumulative: _Cumulative | None = None,
) -> dict[str, list[float | None]]:
    """`{key: [value per sample]}` for a per-sample JSON list of gauges
    (temperatures, fan speeds, GPU utilization, container CPU/memory, ...)
    — one series per key seen anywhere in the window, first-seen order; a
    sample that didn't report that key is a gap (`None`), never zero.
    `cumulative`: `_cumulative_series`'s result when the caller has it."""
    keys, per_key = cumulative or _cumulative_series(samples, list_attr, key_field)
    series: dict[str, list[float | None]] = {}
    for key in keys:
        values: list[float | None] = []
        for entry in per_key[key]:
            value = entry.get(value_field) if entry else None
            values.append(
                float(value)
                if isinstance(value, (int, float)) and not isinstance(value, bool)
                else None
            )
        series[key] = values
    return series


def _rate_series_by_key(
    samples: list[MachineMonitoringSample],
    timestamps: list[datetime],
    list_attr: str,
    key_field: str,
    value_fields: tuple[str, ...],
    cumulative: _Cumulative | None = None,
) -> dict[str, list[float | None]]:
    keys, per_key = cumulative or _cumulative_series(samples, list_attr, key_field)
    return {
        key: _bucket_average(
            _combined_rate_series(per_key[key], timestamps, value_fields), _TARGET_POINTS
        )
        for key in keys
    }


def _combined_rate_series(
    entries: list[dict[str, Any] | None],
    timestamps: list[datetime],
    value_fields: tuple[str, ...],
) -> list[float | None]:
    """The combined (summed) bytes/sec rate across `value_fields` (e.g.
    `("rx_bytes", "tx_bytes")` or `("read_bytes", "write_bytes")`) between
    each consecutive pair of cumulative-counter readings. The first point
    is always `None` — there's no prior sample to diff against yet."""

    # Each reading is summed once, not once as "current" and again as
    # "previous" (this runs for every interface, disk and container).
    totals: list[float | None] = []
    for entry in entries:
        value: Any = None
        if entry is not None:
            try:
                value = sum(entry[f] for f in value_fields)
            except (KeyError, TypeError):
                value = None
        totals.append(value if type(value) in (int, float) else None)
    return _scalar_rate_series(totals, timestamps)


def _scalar_rate_series(
    values: Sequence[float | None], timestamps: list[datetime], *, divisor: float = 1.0
) -> list[float | None]:
    """Same idea as `_combined_rate_series`, for a single cumulative
    counter (e.g. `cpu_energy_uj`) rather than a dict of named fields —
    `divisor` converts the counter's own unit into the rate's (microjoules
    per second / 1e6 = watts)."""
    rates: list[float | None] = [None]
    for i in range(1, len(values)):
        prev, cur = values[i - 1], values[i]
        dt = (timestamps[i] - timestamps[i - 1]).total_seconds()
        if prev is None or cur is None or dt <= 0 or cur < prev:  # counter reset
            rates.append(None)
        else:
            rates.append((cur - prev) / divisor / dt)
    return rates


@dataclass
class MonitoringHistory:
    range_key: str
    sample_count: int
    # Kept for API compatibility; always False since 0.126.2 (a long window
    # is thinned evenly instead of cut short, see `load_spread_rows`).
    truncated: bool
    # One timestamp per point in every series below — they all bucket
    # identically (see _bucket_timestamps), so this is shared rather than
    # repeated per graph. Rendered as data attributes for the hover
    # tooltip (see static/js/monitoring-chart.js).
    bucket_timestamps: list[datetime]
    cpu_percent: list[float | None]
    ram_percent: list[float | None]
    # The ZFS ARC and the page cache as a percent of RAM — memory the
    # kernel reclaims under pressure, stacked on top of `ram_percent` on
    # the Memory chart. All None when no sample in the window has them.
    ram_arc_percent: list[float | None]
    ram_cache_percent: list[float | None]
    load1: list[float | None]
    load5: list[float | None]
    load15: list[float | None]
    # {iface: [combined rx+tx bytes/sec, ...]} — one downsampled series per
    # network interface seen anywhere in the window.
    network_rate_by_iface: dict[str, list[float | None]]
    # {device: [combined read+write bytes/sec, ...]} — one downsampled
    # series per whole disk seen anywhere in the window.
    disk_rate_by_device: dict[str, list[float | None]]
    # {mount: [use_percent, ...]} — one downsampled series per filesystem
    # mount seen anywhere in the window.
    filesystem_usage_by_mount: dict[str, list[float | None]]
    latest_cpu_percent: float | None
    latest_load1: float | None
    latest_load5: float | None
    latest_load15: float | None
    latest_ram_used_bytes: int | None
    latest_ram_total_bytes: int | None
    latest_ram_arc_bytes: int | None
    latest_ram_cache_bytes: int | None
    # {iface: {"rx_bytes": ..., "tx_bytes": ...}} — the most recent raw
    # cumulative reading per interface, for a "current" display alongside
    # the rate graph (the graph itself needs a rate, not a running total).
    latest_network_io: dict[str, dict[str, int]]
    latest_disk_io: dict[str, dict[str, int]]
    # {mount: {"size_bytes": ..., "used_bytes": ..., "avail_bytes": ...,
    # "use_percent": ...}} — the most recent raw reading per mount.
    latest_filesystems: dict[str, dict[str, Any]]
    latest_failed_services_count: int | None
    latest_sampled_at: datetime | None
    # --- Hardware (app.ssh.monitoring's _HARDWARE_COMMAND) — only ever
    # populated for a physical machine; empty/None throughout on a VM. ---
    # Average watts, computed from consecutive `cpu_energy_uj` readings —
    # a rate, same treatment as the network/disk-I/O series above, not a
    # "latest" gauge (a single instantaneous energy-counter reading means
    # nothing on its own).
    cpu_power_watts: list[float | None]
    latest_sensor_temps: list[dict[str, Any]]
    latest_sensor_fans: list[dict[str, Any]]
    latest_smart_disks: list[dict[str, Any]]
    latest_gpu_power_watts: float | None
    # --- Added with the Beszel-style layout: direction-split I/O, and
    # per-sensor / per-GPU / per-container history. Every dict is keyed by
    # the sensor/GPU/container name, first-seen order. ---
    network_rx_by_iface: dict[str, list[float | None]]
    network_tx_by_iface: dict[str, list[float | None]]
    disk_read_by_device: dict[str, list[float | None]]
    disk_write_by_device: dict[str, list[float | None]]
    temps_by_sensor: dict[str, list[float | None]]
    fans_by_sensor: dict[str, list[float | None]]
    gpu_power_watts: list[float | None]
    # {gpu id: {"name", "vendor", "pci_slot", "present" (in the newest
    # sample), "util": [...], "vram_used": [...],
    # "vram_total": latest total bytes or None, "power": [...]}}
    gpus: dict[str, dict[str, Any]]
    docker_cpu_by_container: dict[str, list[float | None]]
    docker_mem_by_container: dict[str, list[float | None]]
    docker_net_by_container: dict[str, list[float | None]]
    # Read + write bytes/sec of each container's block devices.
    docker_blkio_by_container: dict[str, list[float | None]]
    # CPU time spent waiting for I/O (percent, since 0.142.0).
    cpu_iowait_percent: list[float | None] = field(default_factory=list)
    # Connectivity from the machine (app.ssh.connectivity), ms / percent.
    gateway_latency_ms: list[float | None] = field(default_factory=list)
    internet_latency_ms: list[float | None] = field(default_factory=list)
    internet_loss_percent: list[float | None] = field(default_factory=list)
    dns_ms: list[float | None] = field(default_factory=list)
    latest_gateway_latency_ms: float | None = None
    latest_internet_latency_ms: float | None = None
    latest_internet_loss_percent: float | None = None
    latest_dns_ms: float | None = None
    latest_ntp_offset_ms: float | None = None


def _gpu_history(
    samples: list[MachineMonitoringSample],
    cumulative: _Cumulative | None = None,
) -> dict[str, dict[str, Any]]:
    cumulative = cumulative or _cumulative_series(samples, "gpus", "id")
    util = _gauge_series(samples, "gpus", "id", "util_percent", cumulative)
    vram = _gauge_series(samples, "gpus", "id", "vram_used_bytes", cumulative)
    power = _gauge_series(samples, "gpus", "id", "power_watts", cumulative)
    shown = set(cumulative[0])
    gpus: dict[str, dict[str, Any]] = {}
    for sample in samples:
        for entry in sample.gpus or []:
            gpu_id = entry.get("id")
            if not gpu_id or gpu_id not in shown:
                continue
            info = gpus.setdefault(gpu_id, {"name": gpu_id, "vendor": None, "vram_total": None})
            info["name"] = entry.get("name") or info["name"]
            info["vendor"] = entry.get("vendor") or info["vendor"]
            info["pci_slot"] = entry.get("pci_slot") or info.get("pci_slot")
            if entry.get("vram_total_bytes"):
                info["vram_total"] = entry["vram_total_bytes"]
    # A card not in the newest sample but seen in the last few minutes
    # (`CURRENT_WINDOW`) may have just dropped out: its series ends where
    # it was last seen, and the page says so. One gone for longer is not
    # shown at all (`_current_only`).
    current = {e.get("id") for e in (samples[-1].gpus or [])} if samples else set()
    for gpu_id, info in gpus.items():
        info["present"] = gpu_id in current
        info["util"] = _bucket_average(util.get(gpu_id, []), _TARGET_POINTS)
        info["vram_used"] = _bucket_average(vram.get(gpu_id, []), _TARGET_POINTS)
        info["power"] = _bucket_average(power.get(gpu_id, []), _TARGET_POINTS)
        for key in ("util", "vram_used", "power"):
            if not any(v is not None for v in info[key]):
                info[key] = []
    return gpus


def _bucketed(series: dict[str, list[float | None]]) -> dict[str, list[float | None]]:
    return {key: _bucket_average(values, _TARGET_POINTS) for key, values in series.items()}


# A sensor, disk, interface, mount, container or GPU that no sample of the
# last `CURRENT_WINDOW` (before the newest sample) reported no longer
# exists on the machine: its history is left out of every chart and list,
# so a removed card or container disappears instead of lingering as a
# flat line until retention drops it. The window rides out one sample
# where a sensor did not answer.
CURRENT_WINDOW = timedelta(minutes=15)


def _current_only(
    samples: list[MachineMonitoringSample], cumulative: _Cumulative
) -> _Cumulative:
    keys, per_key = cumulative
    if not samples:
        return cumulative
    since = samples[-1].sampled_at - CURRENT_WINDOW
    start = len(samples)
    while start > 0 and samples[start - 1].sampled_at >= since:
        start -= 1
    current = [k for k in keys if any(e is not None for e in per_key[k][start:])]
    if len(current) == len(keys):
        return cumulative
    return current, {k: per_key[k] for k in current}


class _SeriesCache:
    """`_cumulative_series` once per (list, key) for one build, with the
    items that are gone left out (`_current_only`)."""

    def __init__(self, samples: list[MachineMonitoringSample]) -> None:
        self.samples = samples
        self._cache: dict[tuple[str, str], _Cumulative] = {}

    def __call__(self, list_attr: str, key_field: str) -> _Cumulative:
        found = self._cache.get((list_attr, key_field))
        if found is None:
            found = _current_only(
                self.samples, _cumulative_series(self.samples, list_attr, key_field)
            )
            self._cache[(list_attr, key_field)] = found
        return found


def build_monitoring_history(
    samples: list[MachineMonitoringSample], range_key: str
) -> MonitoringHistory:
    """Pure function, no I/O — the caller (`load_machine_history`) does
    the DB query (oldest first, within the requested window, thinned to
    about `MAX_RAW_SAMPLES` rows) and hands the rows here."""
    truncated = False
    timestamps = [s.sampled_at for s in samples]
    cum = _SeriesCache(samples)
    bucket_timestamps = _bucket_timestamps(timestamps, _TARGET_POINTS)

    cpu_series = _bucket_average([s.cpu_percent for s in samples], _TARGET_POINTS)
    load1_series = _bucket_average([s.load1 for s in samples], _TARGET_POINTS)
    load5_series = _bucket_average([s.load5 for s in samples], _TARGET_POINTS)
    load15_series = _bucket_average([s.load15 for s in samples], _TARGET_POINTS)

    ram_percent_raw: list[float | None] = []
    for s in samples:
        if s.ram_total_bytes and s.ram_used_bytes is not None and s.ram_total_bytes > 0:
            ram_percent_raw.append(s.ram_used_bytes / s.ram_total_bytes * 100)
        else:
            ram_percent_raw.append(None)
    ram_series = _bucket_average(ram_percent_raw, _TARGET_POINTS)

    def _ram_share(value: int | None, total: int | None) -> float | None:
        return value / total * 100 if value is not None and total else None

    ram_arc_series = _bucket_average(
        [_ram_share(s.ram_arc_bytes, s.ram_total_bytes) for s in samples], _TARGET_POINTS
    )
    ram_cache_series = _bucket_average(
        [_ram_share(s.ram_cache_bytes, s.ram_total_bytes) for s in samples], _TARGET_POINTS
    )

    net_keys, net_by_key = cum("network_io", "iface")
    network_rate_by_iface = {
        iface: _bucket_average(
            _combined_rate_series(net_by_key[iface], timestamps, ("rx_bytes", "tx_bytes")),
            _TARGET_POINTS,
        )
        for iface in net_keys
    }

    disk_keys, disk_by_key = cum("disk_io", "device")
    disk_rate_by_device = {
        device: _bucket_average(
            _combined_rate_series(disk_by_key[device], timestamps, ("read_bytes", "write_bytes")),
            _TARGET_POINTS,
        )
        for device in disk_keys
    }

    fs_current = set(cum("filesystems", "mount")[0])
    fs_keys, fs_raw_by_mount = _filesystem_usage_series(samples)
    fs_keys = [mount for mount in fs_keys if mount in fs_current]
    filesystem_usage_by_mount = {
        mount: _bucket_average(fs_raw_by_mount[mount], _TARGET_POINTS) for mount in fs_keys
    }

    cpu_power_watts = _bucket_average(
        _scalar_rate_series(
            [s.cpu_energy_uj for s in samples], timestamps, divisor=1_000_000.0
        ),
        _TARGET_POINTS,
    )

    latest = samples[-1] if samples else None
    latest_network_io = {
        iface: entries[-1] for iface, entries in net_by_key.items() if entries and entries[-1]
    }
    latest_disk_io = {
        device: entries[-1] for device, entries in disk_by_key.items() if entries and entries[-1]
    }
    latest_filesystems = {
        entry["mount"]: entry
        for entry in ((latest.filesystems or []) if latest else [])
        if entry.get("mount")
    }

    return MonitoringHistory(
        range_key=range_key,
        sample_count=len(samples),
        truncated=truncated,
        bucket_timestamps=bucket_timestamps,
        cpu_percent=cpu_series,
        ram_percent=ram_series,
        ram_arc_percent=ram_arc_series,
        ram_cache_percent=ram_cache_series,
        load1=load1_series,
        load5=load5_series,
        load15=load15_series,
        network_rate_by_iface=network_rate_by_iface,
        disk_rate_by_device=disk_rate_by_device,
        filesystem_usage_by_mount=filesystem_usage_by_mount,
        latest_cpu_percent=latest.cpu_percent if latest else None,
        latest_load1=latest.load1 if latest else None,
        latest_load5=latest.load5 if latest else None,
        latest_load15=latest.load15 if latest else None,
        latest_ram_used_bytes=latest.ram_used_bytes if latest else None,
        latest_ram_total_bytes=latest.ram_total_bytes if latest else None,
        latest_ram_arc_bytes=latest.ram_arc_bytes if latest else None,
        latest_ram_cache_bytes=latest.ram_cache_bytes if latest else None,
        latest_network_io=latest_network_io,
        latest_disk_io=latest_disk_io,
        latest_filesystems=latest_filesystems,
        latest_failed_services_count=latest.failed_services_count if latest else None,
        latest_sampled_at=latest.sampled_at if latest else None,
        cpu_power_watts=cpu_power_watts,
        latest_sensor_temps=(latest.sensor_temps or []) if latest else [],
        latest_sensor_fans=(latest.sensor_fans or []) if latest else [],
        latest_smart_disks=(latest.smart_disks or []) if latest else [],
        latest_gpu_power_watts=latest.gpu_power_watts if latest else None,
        network_rx_by_iface=_rate_series_by_key(
            samples, timestamps, "network_io", "iface", ("rx_bytes",), cum("network_io", "iface")
        ),
        network_tx_by_iface=_rate_series_by_key(
            samples, timestamps, "network_io", "iface", ("tx_bytes",), cum("network_io", "iface")
        ),
        disk_read_by_device=_rate_series_by_key(
            samples, timestamps, "disk_io", "device", ("read_bytes",), cum("disk_io", "device")
        ),
        disk_write_by_device=_rate_series_by_key(
            samples, timestamps, "disk_io", "device", ("write_bytes",), cum("disk_io", "device")
        ),
        temps_by_sensor=_bucketed(
            _gauge_series(
                samples, "sensor_temps", "name", "celsius", cum("sensor_temps", "name")
            )
        ),
        fans_by_sensor=_bucketed(
            _gauge_series(samples, "sensor_fans", "name", "rpm", cum("sensor_fans", "name"))
        ),
        gpu_power_watts=_bucket_average([s.gpu_power_watts for s in samples], _TARGET_POINTS),
        gpus=_gpu_history(samples, cum("gpus", "id")),
        docker_cpu_by_container=_bucketed(
            _gauge_series(
                samples, "docker_stats", "name", "cpu_percent", cum("docker_stats", "name")
            )
        ),
        docker_mem_by_container=_bucketed(
            _gauge_series(
                samples, "docker_stats", "name", "mem_bytes", cum("docker_stats", "name")
            )
        ),
        docker_net_by_container=_rate_series_by_key(
            samples,
            timestamps,
            "docker_stats",
            "name",
            ("net_rx_bytes", "net_tx_bytes"),
            cum("docker_stats", "name"),
        ),
        docker_blkio_by_container=_rate_series_by_key(
            samples,
            timestamps,
            "docker_stats",
            "name",
            ("block_read_bytes", "block_write_bytes"),
            cum("docker_stats", "name"),
        ),
        cpu_iowait_percent=_bucket_average(
            [s.cpu_iowait_percent for s in samples], _TARGET_POINTS
        ),
        gateway_latency_ms=_bucket_average(
            [s.gateway_latency_ms for s in samples], _TARGET_POINTS
        ),
        internet_latency_ms=_bucket_average(
            [s.internet_latency_ms for s in samples], _TARGET_POINTS
        ),
        internet_loss_percent=_bucket_average(
            [s.internet_loss_percent for s in samples], _TARGET_POINTS
        ),
        dns_ms=_bucket_average([s.dns_ms for s in samples], _TARGET_POINTS),
        latest_gateway_latency_ms=latest.gateway_latency_ms if latest else None,
        latest_internet_latency_ms=latest.internet_latency_ms if latest else None,
        latest_internet_loss_percent=latest.internet_loss_percent if latest else None,
        latest_dns_ms=latest.dns_ms if latest else None,
        latest_ntp_offset_ms=latest.ntp_offset_ms if latest else None,
    )


@dataclass
class AvailabilityHistory:
    """The "Availability" category's own history, built from
    `MachineReachabilitySample` rows — a separate table and cadence from
    `MonitoringHistory` above (see that model's own docstring for why: a
    reachability check is written whether it succeeded or not, so it can
    actually show an outage; a monitoring sample is skipped entirely when
    SSH can't even connect)."""

    range_key: str
    sample_count: int
    truncated: bool
    bucket_timestamps: list[datetime]
    # 0-100 — the percentage of checks in each bucket that succeeded. A gap
    # (`None`) only happens if a bucket had zero samples at all, which
    # `_bucket_average` already never produces here since every bucket by
    # construction contains at least one row.
    uptime_percent: list[float | None]
    # Average connect latency of the *successful* checks in each bucket —
    # a failed check contributes no latency value to average (see
    # `ReachabilityResult.latency_ms`'s own docstring for why a failure
    # has no meaningful connect time at all).
    latency_ms: list[float | None]
    latest_reachable: bool | None
    latest_latency_ms: float | None
    latest_checked_at: datetime | None


def build_availability_history(
    samples: list[MachineReachabilitySample], range_key: str
) -> AvailabilityHistory:
    """Pure function, no I/O — same shape as `build_monitoring_history`:
    the caller does the DB query (oldest first, within the requested
    window, thinned to about `MAX_RAW_SAMPLES` rows) and hands the rows
    here."""
    truncated = False
    timestamps = [s.checked_at for s in samples]
    bucket_timestamps = _bucket_timestamps(timestamps, _TARGET_POINTS)

    uptime_raw: list[float | None] = [100.0 if s.reachable else 0.0 for s in samples]
    uptime_series = _bucket_average(uptime_raw, _TARGET_POINTS)

    latency_raw: list[float | None] = [s.latency_ms for s in samples]
    latency_series = _bucket_average(latency_raw, _TARGET_POINTS)

    latest = samples[-1] if samples else None

    return AvailabilityHistory(
        range_key=range_key,
        sample_count=len(samples),
        truncated=truncated,
        bucket_timestamps=bucket_timestamps,
        uptime_percent=uptime_series,
        latency_ms=latency_series,
        latest_reachable=latest.reachable if latest else None,
        latest_latency_ms=latest.latency_ms if latest else None,
        latest_checked_at=latest.checked_at if latest else None,
    )


def normalize_range_key(range_key: str) -> str:
    """`range_key` if it's one of `TIME_RANGES`'s keys, else the default —
    an unrecognized value quietly falls back rather than erroring."""
    valid = {key for key, _label, _delta in TIME_RANGES}
    return range_key if range_key in valid else DEFAULT_TIME_RANGE


async def load_spread_rows[RowT](
    db: AsyncSession,
    model: type[RowT],
    id_column: InstrumentedAttribute[uuid.UUID],
    time_column: InstrumentedAttribute[datetime],
    conditions: list[Any],
) -> tuple[list[RowT], int]:
    """The rows of `model` matching `conditions`, oldest first, and how
    many there are in all. Up to `MAX_RAW_SAMPLES` rows come back as they
    are; more are thinned to every n-th row (plus the newest one), so the
    result still spans the whole window. Cutting the list at
    `MAX_RAW_SAMPLES` instead would silently drop the newest days of a
    30/90-day view. Every kept row is a real sample, so rates computed from
    consecutive cumulative counters stay right. Portable SQL (a window
    function), so the SQLite test backend runs the same query."""
    total = (
        await db.execute(select(func.count()).select_from(model).where(*conditions))
    ).scalar_one()
    query = select(model).where(*conditions).order_by(time_column)
    if total > MAX_RAW_SAMPLES:
        stride = -(-total // MAX_RAW_SAMPLES)
        numbered = (
            select(
                id_column.label("row_id"),
                func.row_number().over(order_by=time_column).label("rn"),
            )
            .where(*conditions)
            .subquery()
        )
        query = (
            select(model)
            .join(numbered, id_column == numbered.c.row_id)
            .where(or_((numbered.c.rn - 1) % stride == 0, numbered.c.rn == total))
            .order_by(time_column)
        )
    rows = list((await db.execute(query)).scalars().all())
    return rows, total


async def load_machine_history(
    db: AsyncSession,
    machine_id: uuid.UUID,
    window: TimeWindow | str,
    *,
    availability: bool = True,
) -> tuple[MonitoringHistory, AvailabilityHistory]:
    """Fetch one machine's monitoring and reachability samples inside
    `window` (oldest first, thinned evenly to about `MAX_RAW_SAMPLES` each,
    `load_spread_rows`) and downsample both. A plain range key (already
    normalized, `normalize_range_key`) is accepted for "that preset, ending
    now". Both queries are served by the `(machine_id, sampled_at)`/
    `(machine_id, checked_at)` indexes."""
    if isinstance(window, str):
        window = resolve_window(window)
    range_key = window.range_key
    sampled = [
        MachineMonitoringSample.machine_id == machine_id,
        MachineMonitoringSample.sampled_at >= window.since,
    ]
    checked = [
        MachineReachabilitySample.machine_id == machine_id,
        MachineReachabilitySample.checked_at >= window.since,
    ]
    if window.until is not None:
        sampled.append(MachineMonitoringSample.sampled_at <= window.until)
        checked.append(MachineReachabilitySample.checked_at <= window.until)
    samples, sample_total = await load_spread_rows(
        db,
        MachineMonitoringSample,
        MachineMonitoringSample.id,
        MachineMonitoringSample.sampled_at,
        sampled,
    )
    history = build_monitoring_history(samples, range_key)
    history.sample_count = sample_total

    if not availability:
        # A page that draws no availability chart (Docker) skips the query.
        return history, build_availability_history([], range_key)
    checks, check_total = await load_spread_rows(
        db,
        MachineReachabilitySample,
        MachineReachabilitySample.id,
        MachineReachabilitySample.checked_at,
        checked,
    )
    reachability = build_availability_history(checks, range_key)
    reachability.sample_count = check_total
    return history, reachability
