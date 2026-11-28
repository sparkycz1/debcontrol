"""Gather one monitoring sample from a managed machine — the Monitoring
tab's trend graphs. Read-only; nothing here strictly needs root (S.M.A.R.T.
health and Docker access use a scoped `sudo -n` grant when one exists, and
are simply skipped when it doesn't).

Deliberately its own, much lighter, round trip than `app.ssh.facts` — this
runs on a much shorter cadence (`MONITORING_INTERVAL_SECONDS`, 2 minutes by
default, vs. facts' default 10 minutes), so it only gathers what a
frequent sample actually needs: CPU/load/RAM/network/disk-I/O/filesystem
usage right now, a cheap *count* of failed systemd services (the full unit
list, with per-service CPU/memory, is `app.ssh.services`, on the facts
cadence), Docker container stats when Docker is present, and — on a
physical machine only — hardware sensors/fans/S.M.A.R.T. health/power/GPUs.

Filesystem usage (`df`, same command `app.ssh.facts` already runs) *is*
gathered here too, on this shorter cadence, precisely so the Monitoring
tab can show a *history* of how full a mount is over time.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any, NotRequired, TypedDict

import asyncssh

from app.db.models.machine import Machine
from app.ssh import connectivity as connectivity_probe
from app.ssh import proxmox, ups
from app.ssh.connectivity import Connectivity
from app.ssh.exceptions import CommandTimeoutError, describe_command_timeout
from app.ssh.pool import machine_connection
from app.ssh.shell import with_root_shim

_SECTION_MARKERS = (
    "CPU",
    "LOAD",
    "RAM_KB",
    "NET",
    "NETLINKS",
    "DISKIO",
    "FILESYSTEMS",
    "FAILED_SERVICES",
    "DOCKER",
    "ZFS_ARC",
    ups.MARKER,
    *proxmox.LIVE_MARKERS,
    "CONNECTIVITY",
)

# Appended to MONITORING_COMMAND only for a machine with `is_physical`
# True (app.ssh.facts's systemd-detect-virt probe) — none of this is
# meaningful, and S.M.A.R.T. in particular actively misleading, against a
# virtual disk.
_HARDWARE_SECTION_MARKERS = ("SENSORS", "SMART", "CPU_ENERGY_UJ", "GPUS", "GPU_COUNTERS")

_ALL_MARKERS = frozenset(_SECTION_MARKERS + _HARDWARE_SECTION_MARKERS)
# Sections printed after MONITORING_COMMAND has finished.
_AFTER_MAIN_MARKERS = frozenset(("CONNECTIVITY", *_HARDWARE_SECTION_MARKERS))
_MARKER_RE = re.compile(r"^===([A-Z_]+)===[ \t]*$", re.MULTILINE)

# SENSORS: `sensors -j` (lm-sensors, no root needed — reads hwmon sysfs
# directly) — parsed in Python (_parse_sensors_json) rather than the
# human-readable default output, since the JSON schema is documented and
# stable while the plain-text layout varies by chip/version. Without
# lm-sensors (debcontrol never installs it) the same hwmon readings are
# read straight from `/sys/class/hwmon` instead — `@@SYSFS`, one
# `chip<TAB>device<TAB>file<TAB>label<TAB>raw value` line per reading —
# so CPU (coretemp, k10temp, zenpower), drive and GPU temperatures and
# fans show up on any machine (_parse_sensors_sysfs).
#
# SMART: per-whole-disk overall-health via smartctl -H — needs root on
# most systems (see app.ssh.onboarding's sudoers grant); no grant just
# means that disk's health is never reported, not a crash. The full
# attribute dump (model, hours, cycles, ...) is gathered with facts
# instead — see app.ssh.smart.
#
# CPU_ENERGY_UJ: RAPL's own cumulative package-energy counter (microjoules)
# — read as a plain gauge here, same as network/disk-I/O's cumulative
# byte counters; the *rate* (average watts) is computed downstream from
# consecutive samples (app.services.monitoring_history). The powercap
# zones are called `intel-rapl:N` on Intel *and* AMD (Zen, kernel 5.11+);
# `amd-rapl:N` is kept for older out-of-tree drivers. Only the top-level
# zones (packages, and `psys` on some laptops) are read — their sub-zones
# (core, uncore, dram) are already inside a package's total. Since Linux 5.10
# (CVE-2020-8694) `energy_uj` is readable by root only, so an
# unprivileged account reads it through the exact-path sudoers grant
# (`app.ssh.onboarding.RAPL_GRANTS`).
#
# GPUS: one tab-separated line per GPU. NVIDIA via `nvidia-smi` (MiB,
# watts, °C, plus its PCI address); AMD/Intel via the DRM driver's own
# sysfs files — `gpu_busy_percent` and `mem_info_vram_*` (amdgpu), the
# hwmon `power1_average`/`power1_input` reading in microwatts when the
# driver registers one (amdgpu), and for Intel (i915/xe), which exposes
# neither: the VRAM size xe reports per tile, and — readable by root only —
# the driver's own debugfs memory summary (`i915_gem_objects` /
# `vram0_mm`). NVIDIA DRM entries are skipped there (nvidia-smi already
# covers them). The card's name comes from its own `product_name` file
# when present, else `lspci -mm` for that PCI slot, else just the card id.
# Every line ends with the card's PCI address and device id — what a GPU's
# history is keyed by, so a card swapped for another starts its own
# series instead of continuing the old one's.
#
# GPU_COUNTERS: Intel GPUs report power and load only as cumulative
# counters — the hwmon `energy1_input` (microjoules) and the render GT's
# RC6/idle residency (milliseconds asleep) — and an Intel iGPU's power is
# RAPL's `uncore` domain. `_GPU_COUNTERS_PRELUDE` reads them (with
# `/proc/uptime`) before the sample's other work and this section again
# after it, so `_parse_gpu_counters` gets watts and busy-percent over that
# second or two without waiting on the previous sample.
_GPU_COUNTERS_FUNCTION = (
    "dc_gc() { "
    "awk '{print \"T\", $1}' /proc/uptime 2>/dev/null; "
    "for c in /sys/class/drm/card[0-9]*; do "
    "case \"${c##*/}\" in *-*) continue;; esac; "
    "d=\"$c/device\"; [ \"$(cat \"$d/vendor\" 2>/dev/null)\" = 0x8086 ] || continue; "
    "e=\"$(cat \"$d\"/hwmon/hwmon*/energy1_input 2>/dev/null | head -n1)\"; "
    "i=\"$(cat \"$c/gt/gt0/rc6_residency_ms\" \"$d/tile0/gt0/gtidle/idle_residency_ms\" "
    "\"$c/power/rc6_residency_ms\" 2>/dev/null | head -n1)\"; "
    "echo \"${c##*/} $e $i\"; "
    "done; "
    "for z in /sys/class/powercap/intel-rapl:0:[0-9]; do "
    "[ \"$(cat \"$z/name\" 2>/dev/null)\" = uncore ] || continue; "
    "echo \"uncore $(cat \"$z/energy_uj\" 2>/dev/null "
    "|| sudo -n cat \"$z/energy_uj\" 2>/dev/null)\"; "
    "done; "
    "}"
)
_GPU_COUNTERS_PRELUDE = f'{_GPU_COUNTERS_FUNCTION}; DC_G0="$(dc_gc)"'

_HARDWARE_COMMAND = (
    "echo ===SENSORS===; "
    "if command -v sensors >/dev/null 2>&1; then sensors -j 2>/dev/null; else "
    "echo @@SYSFS; "
    "for h in /sys/class/hwmon/hwmon*; do "
    "n=\"$(cat \"$h/name\" 2>/dev/null)\"; [ -n \"$n\" ] || continue; "
    "v=\"$(basename \"$(readlink -f \"$h/device\" 2>/dev/null)\")\"; "
    "for f in \"$h\"/temp*_input \"$h\"/fan*_input \"$h\"/power*_average \"$h\"/power*_input; do "
    "[ -r \"$f\" ] || continue; r=\"$(cat \"$f\" 2>/dev/null)\" || continue; "
    "k=\"${f##*/}\"; l=\"$(cat \"${f%_*}_label\" 2>/dev/null)\"; "
    "printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$n\" \"$v\" \"$k\" \"$l\" \"$r\"; "
    "done; "
    "done; "
    "fi; "
    "echo ===SMART===; "
    "if command -v smartctl >/dev/null 2>&1; then "
    "for d in $(lsblk -d -n -o NAME,TYPE 2>/dev/null | awk '$2==\"disk\"{print $1}'); do "
    "status=\"$( (sudo -n smartctl -H /dev/$d 2>/dev/null || smartctl -H /dev/$d 2>/dev/null) "
    "| awk -F': ' '/overall-health/{print $2; exit}')\"; "
    "if [ -n \"$status\" ]; then echo \"$d $status\"; fi; "
    "done; "
    "fi; "
    "echo ===CPU_ENERGY_UJ===; "
    "for f in /sys/class/powercap/*-rapl:[0-9]/energy_uj; do "
    "[ -f \"$f\" ] || continue; "
    "d=\"$(dirname \"$f\")\"; "
    "printf '%s ' \"$(cat \"$d/name\" 2>/dev/null || basename \"$d\")\"; "
    "cat \"$f\" 2>/dev/null || sudo -n cat \"$f\" 2>/dev/null || echo; "
    "done; "
    "echo ===GPUS===; "
    "if command -v nvidia-smi >/dev/null 2>&1; then "
    "nvidia-smi --query-gpu=index,utilization.gpu,memory.used,memory.total,power.draw,"
    "temperature.gpu,pci.bus_id,pci.device_id,name "
    "--format=csv,noheader,nounits 2>/dev/null "
    "| awk -F', *' '{printf \"nvidia\\t%s\\t\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t\\n\", "
    "$1, $2, $3, $4, $5, $9, $7, $8, $6}'; "
    "fi; "
    "for c in /sys/class/drm/card[0-9]*; do "
    "case \"${c##*/}\" in *-*) continue;; esac; "
    "d=\"$c/device\"; [ -r \"$d/vendor\" ] || continue; "
    "v=\"$(cat \"$d/vendor\" 2>/dev/null)\"; [ \"$v\" = 0x10de ] && continue; "
    "s=\"$(basename \"$(readlink -f \"$d\")\")\"; "
    "b=\"$(cat \"$d/gpu_busy_percent\" 2>/dev/null)\"; "
    "u=\"$(cat \"$d/mem_info_vram_used\" 2>/dev/null)\"; "
    "t=\"$(cat \"$d/mem_info_vram_total\" 2>/dev/null)\"; "
    "[ -n \"$t\" ] || t=\"$(cat \"$d\"/tile*/physical_vram_size_bytes 2>/dev/null "
    "| awk '{s+=$1} END {if (s > 0) print s}')\"; "
    "m=; for g in \"/sys/kernel/debug/dri/${c##*/card}\" \"/sys/kernel/debug/dri/$s\"; do "
    "if [ -r \"$g/i915_gem_objects\" ]; then "
    "m=\"$(grep -A8 '^local0' \"$g/i915_gem_objects\" 2>/dev/null | grep -m1 'total:')\"; break; "
    "elif [ -r \"$g/vram0_mm\" ]; then "
    "m=\"$(grep -m1 'total:' \"$g/vram0_mm\" 2>/dev/null)\"; break; fi; "
    "done; "
    "p=\"$(cat \"$d\"/hwmon/hwmon*/power1_average 2>/dev/null | head -n1)\"; "
    "[ -n \"$p\" ] || p=\"$(cat \"$d\"/hwmon/hwmon*/power1_input 2>/dev/null | head -n1)\"; "
    "n=\"$(cat \"$d/product_name\" 2>/dev/null)\"; "
    "if [ -z \"$n\" ] && command -v lspci >/dev/null 2>&1; then "
    "n=\"$(lspci -mm -s \"$s\" 2>/dev/null | head -n1)\"; "
    "fi; "
    "printf 'drm\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' "
    "\"${c##*/}\" \"$v\" \"$b\" \"$u\" \"$t\" \"$p\" \"$n\" \"$s\" "
    "\"$(cat \"$d/device\" 2>/dev/null)\" \"\" \"$m\"; "
    "done; "
    "echo ===GPU_COUNTERS===; "
    "echo \"${DC_G0:-}\"; echo @@; dc_gc 2>/dev/null"
)

# CPU percent needs two samples of /proc/stat a moment apart — computed
# entirely in the one round trip (a 1-second `sleep`) rather than as two
# separate SSH round trips. POSIX `read` (works in `sh`/`dash`, Debian's
# default `/bin/sh`) splits the line into the named fields; `awk` does the
# float-safe percentage math `sh` arithmetic can't.
#
# NET: `/proc/net/dev`'s own column layout — `face: rx_bytes rx_packets
# ... tx_bytes ...` (fields 2 and 10). `lo` is skipped. Cumulative counters
# since boot; the *rate* is computed later from consecutive samples
# (`app.services.monitoring_history`), not here.
#
# DISKIO: `/proc/diskstats`'s `sectors_read`/`sectors_written` columns
# (fields 6 and 10; 512-byte sectors, the kernel's own fixed unit) filtered
# down to whole disks only (via `lsblk -d`) — a partition's numbers would
# otherwise double-count against its parent disk's.
#
# DOCKER: only when a `docker` CLI exists. Plain `docker` first (the
# account is in the `docker` group), else `sudo -n docker` when a sudoers
# rule allows exactly that binary (`sudo -n -l <path>` asks without
# prompting); neither → `@@NOACCESS`, reported as such rather than as "no
# containers". `ps -a` gives the table (image/state/status/ports), `stats
# --no-stream` the CPU/memory. Network bytes come from each container's
# own network namespace (`/proc/<pid>/net/dev`, exact counters) rather
# than `stats`' rounded, human-readable NetIO — which is only the fallback
# when that file isn't readable. Host-network containers are skipped
# there, since their namespace *is* the host's.
#
# `@@EVENTS` prints the machine's own clock (Unix seconds), then — when the
# caller set `DC_EVENTS_SINCE` to the clock of its previous sample — the
# container events since then that can call for a notification (exit,
# OOM kill, health check result), at most the last hour and 200 of them
# (`app.services.container_events`).
_DOCKER_COMMAND = (
    "echo ===DOCKER===; "
    "if command -v docker >/dev/null 2>&1; then "
    "D=docker; "
    "if ! docker ps -q >/dev/null 2>&1; then "
    "DP=\"$(command -v docker)\"; "
    "if sudo -n -l \"$DP\" >/dev/null 2>&1; then D=\"sudo -n $DP\"; else D=; fi; "
    "fi; "
    "if [ -z \"$D\" ]; then echo @@NOACCESS; else "
    "echo @@PS; $D ps -a --no-trunc --format '{{json .}}' 2>/dev/null; "
    "echo @@STATS; $D stats --no-stream --no-trunc --format '{{json .}}' 2>/dev/null; "
    "echo @@NET; ids=\"$($D ps -q 2>/dev/null)\"; "
    "if [ -n \"$ids\" ]; then "
    "$D inspect -f '{{.Name}} {{.State.Pid}} {{.HostConfig.NetworkMode}}' $ids 2>/dev/null "
    "| while read -r n p m; do "
    "[ \"$m\" = host ] && continue; [ -r \"/proc/$p/net/dev\" ] || continue; "
    "awk -v n=\"${n#/}\" 'NR>2 {gsub(\":\", \" \"); if ($1 != \"lo\") {rx+=$2; tx+=$10}} "
    "END {printf \"%s %.0f %.0f\\n\", n, rx, tx}' \"/proc/$p/net/dev\" 2>/dev/null; "
    "done; "
    "fi; "
    # Stopped containers' restart policy: a finished one-shot job (a
    # migration, an import) is "completed", not a stopped service.
    "echo @@STOPPED; ids=\"$($D ps -aq --filter status=exited --filter status=dead 2>/dev/null)\"; "
    "if [ -n \"$ids\" ]; then "
    "$D inspect -f '{{.Name}} {{if .HostConfig.RestartPolicy.Name}}"
    "{{.HostConfig.RestartPolicy.Name}}{{else}}no{{end}}' $ids 2>/dev/null; "
    "fi; "
    "echo @@EVENTS; n=\"$(date +%s)\"; echo \"$n\"; s=\"${DC_EVENTS_SINCE:-}\"; "
    "if [ -n \"$s\" ]; then "
    "[ \"$s\" -lt \"$((n-3600))\" ] && s=\"$((n-3600))\"; "
    "$D events --since \"$s\" --until \"$n\" --filter type=container "
    "--filter event=die --filter event=oom --filter event=health_status "
    "--format '{{json .}}' 2>/dev/null | tail -n 200; "
    "fi; "
    "fi; "
    "fi"
)

# `docker stats --no-stream` alone takes about two seconds (it waits for
# two cgroup readings): it runs in the background from the start, alongside
# the CPU probe's `sleep 1`, and its output is collected where the DOCKER
# section belongs. Without `mktemp` it runs in line, as before 0.152.0.
_DOCKER_START = (
    'DC_DK="$(mktemp 2>/dev/null)"; '
    f'if [ -n "$DC_DK" ]; then ( {_DOCKER_COMMAND} ) > "$DC_DK" 2>/dev/null & DC_DK_PID=$!; fi; '
)
_DOCKER_COLLECT = (
    'if [ -n "$DC_DK" ]; then wait "$DC_DK_PID"; cat "$DC_DK"; rm -f "$DC_DK"; '
    f"else {_DOCKER_COMMAND}; fi"
)

MONITORING_COMMAND = (
    f"{_DOCKER_START}"
    "echo ===CPU===; "
    "{ read -r _ u1 n1 s1 i1 w1 irq1 sirq1 _ < /proc/stat; "
    "sleep 1; "
    "read -r _ u2 n2 s2 i2 w2 irq2 sirq2 _ < /proc/stat; "
    "awk -v u1=\"$u1\" -v n1=\"$n1\" -v s1=\"$s1\" -v i1=\"$i1\" -v w1=\"$w1\" "
    "-v irq1=\"$irq1\" -v sirq1=\"$sirq1\" "
    "-v u2=\"$u2\" -v n2=\"$n2\" -v s2=\"$s2\" -v i2=\"$i2\" -v w2=\"$w2\" "
    "-v irq2=\"$irq2\" -v sirq2=\"$sirq2\" 'BEGIN { "
    "t1 = u1+n1+s1+i1+w1+irq1+sirq1; t2 = u2+n2+s2+i2+w2+irq2+sirq2; "
    "idle1 = i1+w1; idle2 = i2+w2; "
    "td = t2-t1; idled = idle2-idle1; "
    # Busy total, then its user (incl. nice), system (incl. IRQ) and
    # I/O-wait shares — all percent of the whole second.
    "if (td > 0) printf \"%.1f %.1f %.1f %.1f\\n\", (td-idled)*100/td, "
    "(u2+n2-u1-n1)*100/td, (s2+irq2+sirq2-s1-irq1-sirq1)*100/td, (w2-w1)*100/td; "
    "}'; "
    "} 2>/dev/null; "
    "echo ===LOAD===; "
    "awk '{print $1, $2, $3}' /proc/loadavg 2>/dev/null; "
    # total, used (total - available) and buff/cache (what `free` shows).
    "echo ===RAM_KB===; "
    "awk '/^MemTotal:/ {total=$2} /^MemAvailable:/ {avail=$2} /^Buffers:/ {buf=$2} "
    "/^Cached:/ {cached=$2} /^SReclaimable:/ {srec=$2} "
    "END { if (total > 0) printf \"%d %d %d\\n\", total, total-avail, buf+cached+srec }' "
    "/proc/meminfo 2>/dev/null; "
    # The ZFS ARC's current size (bytes). The kernel doesn't count it as
    # "available" memory, so on a ZFS host it would otherwise all show up
    # as used — see parse_monitoring_output.
    # In a container the kstat is the *host's* ARC (the container's own
    # /proc/meminfo is LXCFS's view): not ours to subtract there.
    "echo ===ZFS_ARC===; "
    "if [ ! -e /run/systemd/container ] && [ ! -e /run/host/container-manager ] "
    "&& ! grep -qa 'container=' /proc/1/environ 2>/dev/null; then "
    "awk '$1 == \"size\" {print $3; exit}' /proc/spl/kstat/zfs/arcstats 2>/dev/null; fi; "
    "echo ===NET===; "
    # rx/tx bytes, then rx errors, rx drops, tx errors, tx drops. The
    # colon is spaced out first: a busy counter can run into the name.
    "awk 'NR>2 {sub(\":\", \" \"); if ($1 != \"lo\") "
    "print $1, $2, $10, $4, $5, $12, $13}' "
    "/proc/net/dev 2>/dev/null; "
    # One line per interface: name, kind, state, speed (Mbit/s), the
    # bridge/bond it belongs to, MTU. Kinds from sysfs: a `bridge`/`bonding`
    # directory, DEVTYPE=vlan, a backing device (a real card), else virtual
    # (veth, tap, tun, WireGuard...).
    "echo ===NETLINKS===; "
    "for i in /sys/class/net/*; do n=\"${i##*/}\"; [ \"$n\" = lo ] && continue; "
    "[ -e \"$i/operstate\" ] || continue; k=virtual; "
    "if [ -d \"$i/bridge\" ]; then k=bridge; elif [ -d \"$i/bonding\" ]; then k=bond; "
    "elif grep -q '^DEVTYPE=vlan' \"$i/uevent\" 2>/dev/null; then k=vlan; "
    "elif [ -d \"$i/wireless\" ] || [ -d \"$i/phy80211\" ]; then k=wireless; "
    "elif [ -e \"$i/device\" ]; then k=physical; fi; "
    "m=; [ -L \"$i/master\" ] && m=\"$(basename \"$(readlink \"$i/master\")\")\"; "
    "printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$n\" \"$k\" "
    "\"$(cat \"$i/operstate\" 2>/dev/null)\" \"$(cat \"$i/speed\" 2>/dev/null)\" \"$m\" "
    "\"$(cat \"$i/mtu\" 2>/dev/null)\"; "
    "done; "
    "echo ===DISKIO===; "
    "disks=\"$(lsblk -d -n -o NAME 2>/dev/null)\"; "
    "awk -v disks=\"$disks\" 'BEGIN { n = split(disks, arr, \" \"); "
    "for (i = 1; i <= n; i++) want[arr[i]] = 1 } "
    "$3 in want { print $3, $6*512, $10*512 }' /proc/diskstats 2>/dev/null; "
    "echo ===FILESYSTEMS===; "
    "df -B1 --output=target,size,used,avail,pcent "
    "-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | tail -n +2; "
    # `@@OK` first — telling "systemd, nothing failed" apart from "no
    # systemd" — then one failed unit name per line. A unit whose file is
    # gone (package removed, LOAD "not-found") is left out: it lingers in
    # the failed list until `systemctl reset-failed`, but no longer exists.
    "echo ===FAILED_SERVICES===; "
    "if command -v systemctl >/dev/null 2>&1; then echo @@OK; "
    "systemctl --failed --plain --no-legend --no-pager 2>/dev/null "
    "| awk '$2 != \"not-found\" {print $1}'; "
    "fi; "
    f"{_DOCKER_COLLECT}; "
    # UPS state through NUT — app.ssh.ups.
    f"{ups.SECTION}; "
    f"{proxmox.LIVE_COMMAND}"
)


class MonitoringSample(TypedDict):
    cpu_percent: float | None
    # Its user (with nice), system (with IRQ) and I/O-wait parts.
    cpu_user_percent: NotRequired[float | None]
    cpu_system_percent: NotRequired[float | None]
    cpu_iowait_percent: NotRequired[float | None]
    # 1/5/15-minute load averages (`/proc/loadavg`).
    load1: float | None
    load5: float | None
    load15: float | None
    # Used by processes — total minus available, minus the ZFS ARC.
    ram_used_bytes: int | None
    ram_total_bytes: int | None
    # ZFS ARC size (None = no ZFS) and the page cache/buffers — both give
    # memory back under pressure, charted apart from `ram_used_bytes`.
    ram_arc_bytes: int | None
    ram_cache_bytes: int | None
    # Latest ZFS pools / Proxmox VE guests (app.ssh.proxmox), None = none.
    zfs_pools: list[dict[str, Any]] | None
    pve_guests: list[dict[str, Any]] | None
    pve_cluster: dict[str, Any] | None
    # The cluster's nodes and storages (app.ssh.proxmox.parse_resources).
    pve_resources: NotRequired[dict[str, list[dict[str, Any]]] | None]
    # Set when the command ran out of time and this is what came back
    # before that: the section it was still in.
    timed_out_at: NotRequired[str]
    # Each {"iface": ..., "rx_bytes": ..., "tx_bytes": ...} — cumulative
    # counters since boot, one entry per non-loopback interface found.
    network_io: list[dict[str, Any]]
    # Each {"device": ..., "read_bytes": ..., "write_bytes": ...} —
    # cumulative counters since boot, one entry per whole disk found.
    disk_io: list[dict[str, Any]]
    # Each {"name", "kind" (physical/wireless/bridge/bond/vlan/virtual),
    # "state" (up/down/...), "speed_mbps", "master", "mtu"} — see NETLINKS.
    network_links: NotRequired[list[dict[str, Any]]]
    # From the machine's own point of view (app.ssh.connectivity); None
    # when the probe is off or didn't run.
    connectivity: NotRequired[Connectivity | None]
    # Each {"mount", "size_bytes", "used_bytes", "avail_bytes", "use_percent"}.
    filesystems: list[dict[str, Any]]
    # None = couldn't tell (no systemd), not "zero failed".
    failed_services_count: int | None
    # The failed units' names (None = couldn't tell).
    failed_units: list[str] | None
    # None = no docker CLI at all; "no_access" = present but this account
    # can't talk to the daemon; "ok" = `docker_containers` is authoritative.
    docker_status: str | None
    # Each {"name", "image", "state", "status", "health", "ports",
    # "cpu_percent", "mem_bytes", "mem_limit_bytes", "net_rx_bytes",
    # "net_tx_bytes", "block_read_bytes", "block_write_bytes",
    # "link_labels"} — every container `docker ps -a` lists, stats only
    # for running ones (None otherwise). Net and block bytes are cumulative
    # since the container started; `link_labels` is just the labels the
    # Docker tab turns into links (`link_labels_of`).
    docker_containers: list[dict[str, Any]]
    # The machine's clock (Unix seconds) when Docker was read, and the
    # container events since `DC_EVENTS_SINCE` (`_parse_docker_events`) —
    # absent when Docker wasn't readable.
    docker_clock: NotRequired[int | None]
    docker_events: NotRequired[list[dict[str, Any]]]
    # One entry per UPS the machine's NUT serves (app.ssh.ups); None = no
    # NUT or no UPS.
    ups_devices: NotRequired[list[dict[str, Any]] | None]
    # --- Hardware — only ever populated for a physical machine
    # (Machine.is_physical); always [] / None on a VM, meaning "not
    # applicable", not "nothing found". ---
    sensor_temps: list[dict[str, Any]]
    sensor_fans: list[dict[str, Any]]
    # Each {"device": ..., "healthy": bool | None}.
    smart_disks: list[dict[str, Any]]
    # Cumulative RAPL package-energy counter, microjoules.
    cpu_energy_uj: int | None
    # Each {"id", "name", "vendor", "util_percent", "vram_used_bytes",
    # "vram_total_bytes", "power_watts"} — any metric the driver doesn't
    # expose is None.
    gpus: list[dict[str, Any]]
    # Sum of every GPU's power draw (watts), falling back to an AMD/Intel
    # GPU chip's hwmon reading in `sensors -j` — see `_parse_sensors_json`.
    gpu_power_watts: float | None


def _split_sections(raw: str, markers: tuple[str, ...] = _SECTION_MARKERS) -> dict[str, str]:
    """`{name: text}` for each of `markers` present in `raw`, matched by
    *name* — every known marker (base, Docker and hardware alike) ends the
    section before it, whichever of them this particular call asked for,
    so a section missing from the middle (or trailing text from a command
    appended to the same round trip) never shifts another section's
    content."""
    wanted = set(markers)
    matches = [m for m in _MARKER_RE.finditer(raw) if m.group(1) in _ALL_MARKERS]
    sections: dict[str, str] = {}
    for i, match in enumerate(matches):
        name = match.group(1)
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw)
        if name in wanted and name not in sections:
            sections[name] = raw[match.end() : end].strip()
    return sections


_FLOAT_RE = re.compile(r"^-?\d+(\.\d+)?$")


def _parse_float(value: str) -> float | None:
    return float(value) if _FLOAT_RE.match(value.strip()) else None


def _ram(sections: dict[str, str]) -> tuple[int | None, int | None, int | None, int | None]:
    """(total, used, cache/buffers, ZFS ARC) in bytes from RAM_KB and ZFS_ARC."""
    ram_used_bytes: int | None = None
    ram_total_bytes: int | None = None
    ram_cache_bytes: int | None = None
    arc_text = sections.get("ZFS_ARC", "").strip()
    ram_arc_bytes = int(arc_text) if arc_text.isdecimal() else None
    ram_fields = sections.get("RAM_KB", "").split()
    if len(ram_fields) in (2, 3) and all(f.isdecimal() for f in ram_fields):
        total_kb, used_kb = int(ram_fields[0]), int(ram_fields[1])
        ram_total_bytes = total_kb * 1024
        ram_used_bytes = used_kb * 1024
        if ram_arc_bytes and ram_arc_bytes >= ram_used_bytes:
            # Larger than all memory in use: not this system's ARC (a
            # container seeing its host's kstat).
            ram_arc_bytes = None
        if ram_arc_bytes:
            # The ARC shrinks on demand like the page cache does; counting
            # it as "used" made a ZFS host look nearly full all the time.
            ram_used_bytes -= ram_arc_bytes
        if len(ram_fields) == 3:
            ram_cache_bytes = int(ram_fields[2]) * 1024
    return ram_total_bytes, ram_used_bytes, ram_cache_bytes, ram_arc_bytes


def parse_monitoring_output(raw: str, *, is_physical: bool = False) -> MonitoringSample:
    """Parse `MONITORING_COMMAND`'s output (plus `_HARDWARE_COMMAND`'s,
    appended in the same round trip when `is_physical`). Pure function, no
    I/O — kept separate from `gather_monitoring_sample` so it can be
    unit-tested against canned output."""
    sections = _split_sections(raw)
    hardware_sections = (
        _split_sections(raw, _HARDWARE_SECTION_MARKERS) if is_physical else {}
    )

    cpu_fields = [_parse_float(f) for f in sections.get("CPU", "").split()]
    cpu_percent = cpu_fields[0] if cpu_fields else None
    cpu_user = cpu_system = cpu_iowait = None
    if len(cpu_fields) == 4:
        cpu_user, cpu_system, cpu_iowait = cpu_fields[1:]

    load1 = load5 = load15 = None
    load_fields = sections.get("LOAD", "").split()
    if len(load_fields) == 3:
        load1, load5, load15 = (_parse_float(f) for f in load_fields)

    ram_total_bytes, ram_used_bytes, ram_cache_bytes, ram_arc_bytes = _ram(sections)

    network_io: list[dict[str, Any]] = []
    for line in sections.get("NET", "").splitlines():
        fields = line.split()
        if len(fields) in (3, 7) and all(f.isdecimal() for f in fields[1:]):
            entry: dict[str, Any] = {
                "iface": fields[0], "rx_bytes": int(fields[1]), "tx_bytes": int(fields[2])
            }
            if len(fields) == 7:
                entry.update(
                    rx_errors=int(fields[3]),
                    rx_dropped=int(fields[4]),
                    tx_errors=int(fields[5]),
                    tx_dropped=int(fields[6]),
                )
            network_io.append(entry)

    disk_io: list[dict[str, Any]] = []
    for line in sections.get("DISKIO", "").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1].isdecimal() and fields[2].isdecimal():
            disk_io.append(
                {"device": fields[0], "read_bytes": int(fields[1]), "write_bytes": int(fields[2])}
            )

    filesystems: list[dict[str, Any]] = []
    for line in sections.get("FILESYSTEMS", "").splitlines():
        fields = line.split()
        # target size used avail pcent — the last four fields are
        # unambiguous even if a mount point contains a space.
        if len(fields) < 5:
            continue
        size, used, avail, pcent = fields[-4], fields[-3], fields[-2], fields[-1]
        target = " ".join(fields[:-4])
        if not (size.isdecimal() and used.isdecimal() and avail.isdecimal()):
            continue
        filesystems.append(
            {
                "mount": target,
                "size_bytes": int(size),
                "used_bytes": int(used),
                "avail_bytes": int(avail),
                "use_percent": int(pcent.rstrip("%")) if pcent.rstrip("%").isdecimal() else None,
            }
        )

    failed_services_count: int | None = None
    failed_units: list[str] | None = None
    failed_lines = [
        line.strip() for line in sections.get("FAILED_SERVICES", "").splitlines() if line.strip()
    ]
    if failed_lines and failed_lines[0] == "@@OK":
        failed_units = sorted(set(failed_lines[1:]))
        failed_services_count = len(failed_units)
    elif len(failed_lines) == 1 and failed_lines[0].isdecimal():
        # The older `wc -l` form.
        failed_services_count = int(failed_lines[0])

    docker_status, docker_containers = _parse_docker(sections.get("DOCKER"))
    docker_clock, docker_events = _parse_docker_events(sections.get("DOCKER"))

    sensor_temps, sensor_fans, sensor_gpu_power_watts = _parse_sensors(
        hardware_sections.get("SENSORS", "")
    )
    smart_disks = _parse_smart(hardware_sections.get("SMART", ""))
    cpu_energy_uj = _parse_cpu_energy(hardware_sections.get("CPU_ENERGY_UJ", ""))
    gpus = _parse_gpus(
        hardware_sections.get("GPUS", ""),
        _parse_gpu_counters(hardware_sections.get("GPU_COUNTERS", "")),
    )
    # NVIDIA registers no hwmon chip, so its temperature joins the others
    # here (lm-sensors and sysfs never see it).
    taken = {t["name"] for t in sensor_temps}
    for gpu in gpus:
        celsius = gpu.pop("temp_celsius", None)
        if celsius is None or gpu["vendor"] != "nvidia":
            continue
        # "GPU …" so the Temperature chart counts it among its primary
        # series (app.web.charts' markers match "gpu").
        base = f"GPU {gpu['name']}"
        name, n = base, 1
        while name in taken:
            n += 1
            name = f"{base} ({n})"
        taken.add(name)
        sensor_temps.append({"name": name, "celsius": celsius})

    gpu_powers = [g["power_watts"] for g in gpus if g["power_watts"] is not None]
    gpu_power_watts = round(sum(gpu_powers), 2) if gpu_powers else sensor_gpu_power_watts

    connectivity_text = sections.get("CONNECTIVITY")
    return MonitoringSample(
        cpu_percent=cpu_percent,
        cpu_user_percent=cpu_user,
        cpu_system_percent=cpu_system,
        cpu_iowait_percent=cpu_iowait,
        network_links=parse_network_links(sections.get("NETLINKS", "")),
        connectivity=(
            connectivity_probe.parse(connectivity_text) if connectivity_text is not None else None
        ),
        load1=load1,
        load5=load5,
        load15=load15,
        ram_used_bytes=ram_used_bytes,
        ram_total_bytes=ram_total_bytes,
        ram_arc_bytes=ram_arc_bytes,
        ram_cache_bytes=ram_cache_bytes,
        zfs_pools=proxmox.parse_zfs_pools(
            sections.get("ZFS_POOLS", ""), sections.get("ZFS_STATUS", "")
        ),
        pve_guests=proxmox.parse_guests(sections.get("PVE_GUESTS", "")),
        pve_resources=proxmox.parse_resources(sections.get("PVE_GUESTS", "")),
        pve_cluster=proxmox.parse_cluster(sections.get("PVE_CLUSTER", "")),
        network_io=network_io,
        disk_io=disk_io,
        filesystems=filesystems,
        failed_services_count=failed_services_count,
        failed_units=failed_units,
        docker_status=docker_status,
        docker_containers=docker_containers,
        docker_clock=docker_clock,
        docker_events=docker_events,
        sensor_temps=sensor_temps,
        sensor_fans=sensor_fans,
        smart_disks=smart_disks,
        cpu_energy_uj=cpu_energy_uj,
        gpus=gpus,
        gpu_power_watts=gpu_power_watts,
        ups_devices=ups.parse_section(sections.get(ups.MARKER, "")),
    )


LINK_KINDS = ("physical", "wireless", "bridge", "bond", "vlan", "virtual")


def parse_network_links(raw: str) -> list[dict[str, Any]]:
    """The NETLINKS section: one dict per interface, sorted by name."""
    links: list[dict[str, Any]] = []
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) != 6 or not fields[0].strip():
            continue
        name, kind, state, speed, master, mtu = (f.strip() for f in fields)
        links.append(
            {
                "name": name,
                "kind": kind if kind in LINK_KINDS else "virtual",
                "state": state.lower() or "unknown",
                # -1 (or nothing) when the driver doesn't know, e.g. no cable.
                "speed_mbps": int(speed) if speed.isdecimal() and int(speed) > 0 else None,
                "master": master or None,
                "mtu": int(mtu) if mtu.isdecimal() else None,
            }
        )
    return sorted(links, key=lambda link: link["name"])


# Chip-name prefixes lm-sensors uses for the kernel drivers that expose a
# GPU's own power draw — `amdgpu` (AMD), `i915`/`xe` (Intel, newer kernels).
_GPU_SENSOR_CHIP_PREFIXES = ("amdgpu", "i915", "xe")


def _sensor_label(chip_name: str, label: str) -> str:
    """A reading's display name — the feature label alone is ambiguous
    across chips (every NVMe drive has its own "Composite", every hwmon
    driver its own "temp1"), so it's prefixed with the chip's driver name
    (`nvme-pci-0100` → "nvme") unless the label already says which device
    it is."""
    driver = chip_name.split("-", 1)[0]
    if not driver or label.lower().startswith(driver.lower()):
        return label
    return f"{driver} {label}"


def _parse_sensors_json(
    raw: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], float | None]:
    """`sensors -j`'s shape: `{chip: {"Adapter": "...", feature_label: {key:
    value, ...}, ...}, ...}` — every `*_input` reading under a feature
    whose key starts with `temp`/`fan` is one temperature/fan reading. A
    `power`-prefixed reading under a GPU chip (see
    `_GPU_SENSOR_CHIP_PREFIXES`) is an AMD/Intel GPU's power draw, already
    in watts. A name repeated across chips/features gets a numeric suffix
    so every series stays distinct. Malformed/empty input yields empty/None
    rather than raising — a sample must never fail over an optional
    reading."""
    temps: list[dict[str, Any]] = []
    fans: list[dict[str, Any]] = []
    gpu_power_watts: float | None = None
    if not raw.strip():
        return temps, fans, gpu_power_watts
    try:
        chips = json.loads(raw)
    except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
        return temps, fans, gpu_power_watts
    if not isinstance(chips, dict):
        return temps, fans, gpu_power_watts

    seen: dict[str, int] = {}

    def unique(name: str) -> str:
        count = seen.get(name, 0) + 1
        seen[name] = count
        return name if count == 1 else f"{name} ({count})"

    for chip_name, features in chips.items():
        if not isinstance(features, dict) or not isinstance(chip_name, str):
            continue
        is_gpu_chip = chip_name.startswith(_GPU_SENSOR_CHIP_PREFIXES)
        for label, readings in features.items():
            if label == "Adapter" or not isinstance(readings, dict):
                continue
            for key, value in readings.items():
                if not isinstance(value, (int, float)) or isinstance(value, bool):
                    continue
                if key.endswith("_input") and key.startswith("temp"):
                    temps.append(
                        {"name": unique(_sensor_label(chip_name, label)), "celsius": float(value)}
                    )
                elif key.endswith("_input") and key.startswith("fan"):
                    fans.append(
                        {"name": unique(_sensor_label(chip_name, label)), "rpm": float(value)}
                    )
                elif (
                    is_gpu_chip
                    and gpu_power_watts is None
                    and _GPU_POWER_KEY_RE.match(key)
                ):
                    gpu_power_watts = float(value)
    return temps, fans, gpu_power_watts


# Only a *measured* draw counts — `power1_cap`/`power1_max`/`power1_crit`
# are the card's limits (i915 lists `power1_max` first), not what it uses.
_GPU_POWER_KEY_RE = re.compile(r"^power\d+_(average|input)$")
# hwmon's raw sysfs units: millidegrees, RPM, microwatts.
_SYSFS_SCALE = {"temp": 1000.0, "fan": 1.0, "power": 1_000_000.0}


def _parse_sensors_sysfs(
    raw: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], float | None]:
    """The `@@SYSFS` fallback (no lm-sensors): one `chip<TAB>device<TAB>
    file<TAB>label<TAB>raw` line per hwmon reading, turned into the same
    `sensors -j` shape — `{"coretemp-coretemp.0": {"Package id 0":
    {"temp1_input": 45.0}}}` — so names, GPU power and de-duplication are
    exactly `_parse_sensors_json`'s. A reading without a label is named
    after its file (`temp1`), as lm-sensors does."""
    chips: dict[str, dict[str, dict[str, float]]] = {}
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) != 5:
            continue
        chip, device, key, label, value = (f.strip() for f in fields)
        kind = next((k for k in _SYSFS_SCALE if key.startswith(k)), None)
        number = _parse_float(value)
        if not chip or kind is None or number is None:
            continue
        if kind == "temp" and number <= -273_000:
            continue  # a sensor the chip lists but never fills in
        feature = label or key.split("_", 1)[0]
        chips.setdefault(f"{chip}-{device}" if device else chip, {}).setdefault(feature, {})[
            key
        ] = number / _SYSFS_SCALE[kind]
    return _parse_sensors_json(json.dumps(chips)) if chips else ([], [], None)


def _parse_sensors(
    raw: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], float | None]:
    """SENSORS: `sensors -j`'s JSON, or the `@@SYSFS` fallback."""
    text = raw.strip()
    if text.startswith("@@SYSFS"):
        return _parse_sensors_sysfs(text[len("@@SYSFS") :])
    return _parse_sensors_json(text)


def _parse_smart(raw: str) -> list[dict[str, Any]]:
    """Each line is `<device> <PASSED|FAILED|...>`. Anything other than a
    literal "PASSED"/"OK"/"FAILED" is `healthy: None` — "ran, but couldn't
    tell" — rather than guessed at."""
    disks: list[dict[str, Any]] = []
    for line in raw.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) != 2:
            continue
        device, status = fields
        status = status.strip()
        healthy: bool | None
        if status in ("PASSED", "OK"):
            healthy = True
        elif status.startswith("FAILED"):
            healthy = False
        else:
            healthy = None
        disks.append({"device": device, "healthy": healthy})
    return disks


def _parse_cpu_energy(raw: str) -> int | None:
    """Sum of every top-level RAPL *package* domain (`package-0`,
    `package-1` on a dual-socket board) — sub-domains (core, uncore, dram)
    are already part of a package's own total, so they're not added in.
    Falls back to the first domain of any name when none is called
    `package-*` (some AMD kernels name it differently)."""
    packages: list[int] = []
    first: int | None = None
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 2 or not fields[1].isdecimal():
            continue
        value = int(fields[1])
        if first is None:
            first = value
        if fields[0].startswith("package"):
            packages.append(value)
    return sum(packages) if packages else first


_GPU_VENDORS = {"0x1002": "amd", "0x8086": "intel", "0x10de": "nvidia"}
_GPU_VENDOR_PREFIX = {"amd": "AMD", "intel": "Intel", "nvidia": "NVIDIA"}
_BRACKETED_RE = re.compile(r"\[([^\]]+)\]")


def _gpu_display_name(raw_name: str, vendor: str, card_id: str) -> str:
    """`product_name`'s own text is used as-is. An `lspci -mm` line
    (`slot "class" "vendor" "device" ...`) is reduced to its device field —
    and to the marketing name in brackets when there is one (`Lexa PRO
    [Radeon RX 550]` → `Radeon RX 550`) — prefixed with the vendor."""
    name = raw_name.strip()
    if not name:
        return card_id
    if name.count('"') >= 6:
        try:
            tokens = shlex.split(name)
        except ValueError:
            tokens = []
        if len(tokens) >= 4:
            name = tokens[3]
            bracketed = _BRACKETED_RE.search(name)
            if bracketed:
                name = bracketed.group(1)
    prefix = _GPU_VENDOR_PREFIX.get(vendor)
    if prefix and not name.lower().startswith(prefix.lower()):
        name = f"{prefix} {name}"
    return name


def _int_or_none(value: str) -> int | None:
    value = value.strip()
    return int(value) if value.isdecimal() else None


def _parse_gpu_counters(raw: str) -> dict[str, dict[str, float]]:
    """GPU_COUNTERS: the `dc_gc` readings from before the sample (above
    `@@`) and after it (below) → `{"card1": {"power_watts": ...,
    "util_percent": ...}, "uncore": {"power_watts": ...}}`. Power is the
    energy counter's growth over the elapsed `/proc/uptime` seconds; busy
    is the share of that time the render GT was *not* in RC6/idle. A
    counter that went backwards (wrapped, driver reloaded) or a missing
    reading yields nothing for that metric rather than a wrong number."""
    before_text, sep, after_text = raw.partition("@@")
    if not sep:
        return {}

    def read(text: str) -> tuple[float | None, dict[str, list[str]]]:
        uptime: float | None = None
        rows: dict[str, list[str]] = {}
        for line in text.splitlines():
            fields = line.split(" ")
            if not fields[0]:
                continue
            if fields[0] == "T" and len(fields) >= 2:
                uptime = _parse_float(fields[1])
            else:
                rows[fields[0]] = fields[1:]
        return uptime, rows

    t0, rows0 = read(before_text)
    t1, rows1 = read(after_text)
    if t0 is None or t1 is None or t1 - t0 < 0.2:
        return {}
    elapsed = t1 - t0
    result: dict[str, dict[str, float]] = {}
    for name, fields1 in rows1.items():
        fields0 = rows0.get(name)
        if fields0 is None:
            continue
        metrics: dict[str, float] = {}
        energy0 = _int_or_none(fields0[0]) if fields0 else None
        energy1 = _int_or_none(fields1[0]) if fields1 else None
        if energy0 is not None and energy1 is not None and energy1 >= energy0:
            metrics["power_watts"] = round((energy1 - energy0) / 1_000_000 / elapsed, 2)
        idle0 = _int_or_none(fields0[1]) if len(fields0) > 1 else None
        idle1 = _int_or_none(fields1[1]) if len(fields1) > 1 else None
        if idle0 is not None and idle1 is not None and idle1 >= idle0:
            busy = 100.0 * (1.0 - (idle1 - idle0) / 1000.0 / elapsed)
            metrics["util_percent"] = round(min(100.0, max(0.0, busy)), 1)
        if metrics:
            result[name] = metrics
    return result


# `drm_buddy_print`'s summary line, which i915's `i915_gem_objects` (under
# `local0`) and xe's `vram0_mm` both print:
# `chunk_size: 4KiB, total: 6064MiB, free: 5980MiB, clear_free: 0MiB`.
_BUDDY_RE = re.compile(r"total:\s*(\d+)\s*([KMG]i?B)?,\s*free:\s*(\d+)\s*([KMG]i?B)?")
_BUDDY_UNITS = {"": 1, "B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}


def _parse_vram_debug(text: str) -> tuple[int | None, int | None]:
    """(used, total) bytes from a debugfs buddy-allocator summary."""
    match = _BUDDY_RE.search(text)
    if match is None:
        return None, None
    total = int(match.group(1)) * _BUDDY_UNITS.get(match.group(2) or "", 1)
    free = int(match.group(3)) * _BUDDY_UNITS.get(match.group(4) or "", 1)
    if total <= 0 or free > total:
        return None, None
    return total - free, total


def _pci_slot(value: str) -> str | None:
    """`0000:03:00.0` (sysfs) or `00000000:03:00.0` (nvidia-smi) → the
    canonical 4-digit-domain form; None for anything else."""
    match = _PCI_SLOT_RE.search(value.strip().lower())
    return f"{match.group(1)[-4:]}:{match.group(2)}" if match else None


_PCI_SLOT_RE = re.compile(r"([0-9a-f]{4,8}):([0-9a-f]{2}:[0-9a-f]{2}\.[0-7])$")


def _gpu_key(card_id: str, vendor_id: str, device_id: str, slot: str) -> str:
    """The id a GPU's history is kept under: vendor and device id at a PCI
    address (`8086:56a5@0000:03:00.0`), so a card swapped for another — in
    the same slot or not — starts a series of its own, and the kernel
    numbering cards differently after a reboot (`card0` ↔ `card1`) does
    not mix two cards up. Older output without the address keeps the card
    id."""
    pci = _pci_slot(slot)
    vendor = vendor_id.strip().lower().removeprefix("0x")[-4:]
    device = device_id.strip().lower().removeprefix("0x")
    if pci is None or not vendor or not device:
        return card_id
    return f"{vendor}:{device[:4]}@{pci}"


def _parse_gpus(
    raw: str, counters: dict[str, dict[str, float]] | None = None
) -> list[dict[str, Any]]:
    """GPUS → one dict per GPU. `counters` (`_parse_gpu_counters`) fill in
    what an Intel card reports only as counters: power from `energy1_input`
    (a discrete Arc) or RAPL's `uncore` domain (an integrated GPU, at PCI
    slot 00:02.0), and busy-percent from RC6 residency."""
    counters = counters or {}
    gpus: list[dict[str, Any]] = []
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) < 8:
            continue
        fields += [""] * (12 - len(fields))
        kind, card_id, vendor_id, busy, used, total, power, name = fields[:8]
        slot, device_id, temp, mem_debug = fields[8:12]
        if kind == "nvidia":
            used_mib, total_mib = _parse_float(used), _parse_float(total)
            # nvidia-smi's `pci.device_id` is `0x250410DE`: device, then vendor.
            nv_device = device_id.strip().lower().removeprefix("0x")[:4]
            gpu = {
                "id": (
                    _gpu_key("", "10de", nv_device, slot) or f"nvidia{card_id.strip()}"
                ),
                "vendor": "nvidia",
                "util_percent": _parse_float(busy),
                "vram_used_bytes": int(used_mib * 1048576) if used_mib is not None else None,
                "vram_total_bytes": int(total_mib * 1048576) if total_mib is not None else None,
                "power_watts": _parse_float(power),
                "temp_celsius": _parse_float(temp),
            }
            raw_name = name
        elif kind == "drm":
            vendor = _GPU_VENDORS.get(vendor_id.strip().lower())
            if vendor is None:
                continue  # an emulated/virtual display adapter, not a GPU
            card = card_id.strip()
            power_uw = _int_or_none(power)
            vram_used, vram_total = _int_or_none(used), _int_or_none(total)
            debug_used, debug_total = _parse_vram_debug(mem_debug)
            if vram_used is None and debug_used is not None:
                vram_used = debug_used
                vram_total = vram_total or debug_total
            counted = counters.get(card, {})
            power_watts = round(power_uw / 1_000_000, 2) if power_uw is not None else None
            if power_watts is None:
                power_watts = counted.get("power_watts")
            pci = _pci_slot(slot)
            if power_watts is None and vendor == "intel" and pci and pci.endswith("00:02.0"):
                power_watts = counters.get("uncore", {}).get("power_watts")
            util = _parse_float(busy)
            gpu = {
                "id": _gpu_key(card, vendor_id, device_id, slot),
                "vendor": vendor,
                "util_percent": util if util is not None else counted.get("util_percent"),
                "vram_used_bytes": vram_used,
                "vram_total_bytes": vram_total,
                "power_watts": power_watts,
            }
            raw_name = name
        else:
            continue
        if all(
            gpu[k] is None
            for k in ("util_percent", "vram_used_bytes", "vram_total_bytes", "power_watts")
        ):
            continue  # nothing measurable — e.g. an Intel iGPU on an older kernel
        if pci_slot := _pci_slot(slot):
            gpu["pci_slot"] = pci_slot
        gpu["name"] = _gpu_display_name(raw_name, str(gpu["vendor"]), str(card_id).strip())
        gpus.append(gpu)
    return gpus


_SIZE_RE = re.compile(r"^\s*([\d.]+)\s*([A-Za-z]*)\s*$")
_SIZE_UNITS = {
    "": 1,
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
}


def _parse_size(value: str) -> int | None:
    """Docker's human-readable sizes: `172MiB` (binary) or `66kB` (decimal)."""
    match = _SIZE_RE.match(value or "")
    if not match:
        return None
    multiplier = _SIZE_UNITS.get(match.group(2).lower())
    if multiplier is None:
        return None
    try:
        return int(float(match.group(1)) * multiplier)
    except ValueError:
        return None


def parse_docker_size(value: str) -> int | None:
    """Public name for Docker's human-readable sizes (`_parse_size`)."""
    return _parse_size(value)


def _parse_percent(value: str | None) -> float | None:
    if not value:
        return None
    return _parse_float(value.strip().rstrip("%"))


def _container_health(status: str) -> str | None:
    lowered = status.lower()
    if "(unhealthy)" in lowered:
        return "unhealthy"
    if "(healthy)" in lowered:
        return "healthy"
    if "health: starting" in lowered:
        return "starting"
    return None


COMPOSE_PROJECT_LABEL = "com.docker.compose.project"
COMPOSE_SERVICE_LABEL = "com.docker.compose.service"
_LABEL_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


def parse_label_string(raw: Any) -> dict[str, str]:
    """`docker ps --format json`'s `Labels` — `key=value,key=value` in one
    string. A value may itself contain commas (Compose's `config_files`
    lists several files), so a piece that does not start with a label key
    belongs to the value before it."""
    labels: dict[str, str] = {}
    if not isinstance(raw, str) or not raw:
        return labels
    last: str | None = None
    for piece in raw.split(","):
        key, sep, value = piece.partition("=")
        if sep and _LABEL_KEY_RE.match(key):
            labels[key] = value
            last = key
        elif last is not None:
            labels[last] += "," + piece
    return labels


# The labels the Docker tab turns into links (app.services.container_links):
# Traefik routers, caddy-docker-proxy, debcontrol's own and the OCI image
# source. Everything else stays out of the stored sample.
_LINK_LABEL_PREFIXES = ("traefik.http.routers.", "caddy", "debcontrol.")
_LINK_LABEL_KEYS = frozenset(
    {
        "traefik.enable",
        "org.opencontainers.image.source",
        "org.opencontainers.image.url",
        "org.opencontainers.image.documentation",
    }
)
_MAX_LINK_LABELS = 40
_MAX_LINK_LABEL_VALUE = 512


def link_labels_of(labels: dict[str, str]) -> dict[str, str]:
    """The link-related subset of a container's labels, capped in number
    and length (a label is whatever the image or compose file says)."""
    kept: dict[str, str] = {}
    for key in sorted(labels):
        if len(kept) >= _MAX_LINK_LABELS:
            break
        if key in _LINK_LABEL_KEYS or key.startswith(_LINK_LABEL_PREFIXES):
            if key.startswith("traefik.http.routers.") and not key.endswith(
                (".rule", ".tls", ".entrypoints", ".tls.certresolver")
            ):
                continue
            kept[key] = labels[key][:_MAX_LINK_LABEL_VALUE]
    return kept


def _restart_policies(lines: list[str]) -> dict[str, dict[str, str]]:
    """`{name: {"restart_policy": ...}}` from the `@@STOPPED` block."""
    policies: dict[str, dict[str, str]] = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 2:
            policies[fields[0].lstrip("/")] = {"restart_policy": fields[1][:32]}
    return policies


def _parse_docker(raw: str | None) -> tuple[str | None, list[dict[str, Any]]]:
    """`(status, containers)` — see `MonitoringSample.docker_status`."""
    if raw is None or not raw.strip():
        return None, []
    if "@@NOACCESS" in raw:
        return "no_access", []

    blocks: dict[str, list[str]] = {
        "@@PS": [], "@@STATS": [], "@@NET": [], "@@STOPPED": [], "@@EVENTS": []
    }
    current: list[str] | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped in blocks:
            current = blocks[stripped]
        elif current is not None and stripped:
            current.append(stripped)

    def json_rows(lines: list[str]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for line in lines:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
                continue
            if isinstance(row, dict):
                rows.append(row)
        return rows

    stats_by_name = {
        str(row.get("Name", "")).lstrip("/"): row for row in json_rows(blocks["@@STATS"])
    }
    net_by_name: dict[str, tuple[int, int]] = {}
    for line in blocks["@@NET"]:
        fields = line.split()
        if len(fields) == 3 and fields[1].isdecimal() and fields[2].isdecimal():
            net_by_name[fields[0]] = (int(fields[1]), int(fields[2]))

    restart_by_name = _restart_policies(blocks["@@STOPPED"])

    containers: list[dict[str, Any]] = []
    for row in json_rows(blocks["@@PS"]):
        name = str(row.get("Names", "")).split(",")[0].lstrip("/")
        if not name:
            continue
        status = str(row.get("Status", ""))
        stats = stats_by_name.get(name)
        cpu_percent = mem_bytes = mem_limit = net_rx = net_tx = None
        block_read = block_write = None
        if stats is not None:
            cpu_percent = _parse_percent(stats.get("CPUPerc"))
            mem_parts = str(stats.get("MemUsage", "")).split("/")
            if len(mem_parts) == 2:
                mem_bytes, mem_limit = _parse_size(mem_parts[0]), _parse_size(mem_parts[1])
            if name in net_by_name:
                net_rx, net_tx = net_by_name[name]
            else:
                net_parts = str(stats.get("NetIO", "")).split("/")
                if len(net_parts) == 2:
                    net_rx, net_tx = _parse_size(net_parts[0]), _parse_size(net_parts[1])
            block_parts = str(stats.get("BlockIO", "")).split("/")
            if len(block_parts) == 2:
                block_read = _parse_size(block_parts[0].strip())
                block_write = _parse_size(block_parts[1].strip())
        labels = parse_label_string(row.get("Labels"))
        containers.append(
            {
                "name": name,
                "id": str(row.get("ID", ""))[:64],
                "compose_project": labels.get(COMPOSE_PROJECT_LABEL, "")[:255],
                "compose_service": labels.get(COMPOSE_SERVICE_LABEL, "")[:255],
                "image": str(row.get("Image", "")),
                "state": str(row.get("State", "")),
                "status": status,
                "health": _container_health(status),
                "ports": str(row.get("Ports", "")),
                "cpu_percent": cpu_percent,
                "mem_bytes": mem_bytes,
                "mem_limit_bytes": mem_limit,
                "net_rx_bytes": net_rx,
                "net_tx_bytes": net_tx,
                "block_read_bytes": block_read,
                "block_write_bytes": block_write,
                "link_labels": link_labels_of(labels),
            }
        )
        containers[-1].update(restart_by_name.get(name, {}))
    containers.sort(key=lambda c: c["name"])
    return "ok", containers


# What `docker events` reports (`_parse_docker_events` keeps these keys).
_EVENT_ACTIONS = ("die", "oom", "health_status: unhealthy", "health_status: healthy")


def _parse_docker_events(raw: str | None) -> tuple[int | None, list[dict[str, Any]]]:
    """`(machine clock, events)` from the `@@EVENTS` block: each event
    `{"action": "die" | "oom" | "unhealthy" | "healthy", "name",
    "exit_code" (die only, None if not given), "image", "time"}`, oldest
    first."""
    if raw is None or "@@EVENTS" not in raw:
        return None, []
    lines = [line.strip() for line in raw.split("@@EVENTS", 1)[1].splitlines() if line.strip()]
    if not lines or not lines[0].isdecimal():
        return None, []
    clock = int(lines[0])
    events: list[dict[str, Any]] = []
    for line in lines[1:]:
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(row, dict):
            continue
        action = str(row.get("Action") or row.get("status") or "")
        if action not in _EVENT_ACTIONS:
            continue
        actor_raw = row.get("Actor")
        actor: dict[str, Any] = actor_raw if isinstance(actor_raw, dict) else {}
        attributes_raw = actor.get("Attributes")
        attributes: dict[str, Any] = attributes_raw if isinstance(attributes_raw, dict) else {}
        name = str(attributes.get("name") or "").lstrip("/")[:255]
        if not name:
            continue
        exit_code = str(attributes.get("exitCode") or "")
        when = row.get("time")
        events.append(
            {
                "action": action.removeprefix("health_status: "),
                "name": name,
                "exit_code": int(exit_code) if exit_code.isdecimal() else None,
                "image": str(attributes.get("image") or row.get("from") or "")[:512],
                "time": int(when) if isinstance(when, int | float) else None,
            }
        )
    return clock, events


def connectivity_wrapped(command: str, internet_target: str, dns_name: str) -> str:
    """`command` with the connectivity probe running in the background
    alongside it (it mostly waits on the network, as the CPU probe waits on
    its `sleep`), its output collected at the end as the CONNECTIVITY
    section."""
    probe = connectivity_probe.command(internet_target, dns_name)
    # The whole probe is capped (`timeout`, where there is one) and only
    # its own job is waited for: a stuck step leaves a shorter reading,
    # never a sample that runs out of time.
    capped = (
        f"if command -v timeout >/dev/null 2>&1; then "
        f"timeout {PROBE_LIMIT_SECONDS} sh -c {shlex.quote(probe)}; else {probe}; fi"
    )
    return (
        'DC_CT="$(mktemp 2>/dev/null)"; '
        f'if [ -n "$DC_CT" ]; then ( {capped} ) > "$DC_CT" 2>/dev/null & DC_CT_PID=$!; fi; '
        f"{command}; "
        'echo ===CONNECTIVITY===; '
        'if [ -n "$DC_CT" ]; then wait "$DC_CT_PID"; cat "$DC_CT"; rm -f "$DC_CT"; fi'
    )


# The longest the connectivity probe may take (it starts with the sample
# and mostly overlaps it); well under the sample's own time limit.
PROBE_LIMIT_SECONDS = 14


async def gather_monitoring_sample(
    machine: Machine,
    secret: str | None,
    timeout_seconds: int,
    *,
    connectivity: tuple[str, str] | None = None,
) -> MonitoringSample:
    """Connect to a machine and take one monitoring sample — plus, only
    when `machine.is_physical`, hardware sensors/fans/S.M.A.R.T./power/GPUs
    (see _HARDWARE_COMMAND). Requires a pinned host key. Container events
    are read from where the previous sample's left off
    (`Machine.docker_events_since`). `connectivity` is the internet target
    and DNS name for the connectivity probe (None = probe off)."""
    is_physical = bool(machine.is_physical)
    command = (
        f"{_GPU_COUNTERS_PRELUDE}; {MONITORING_COMMAND}; {_HARDWARE_COMMAND}"
        if is_physical
        else MONITORING_COMMAND
    )
    if connectivity is not None:
        command = connectivity_wrapped(command, *connectivity)
    if machine.docker_events_since is not None:
        command = f"DC_EVENTS_SINCE={int(machine.docker_events_since)}; {command}"
    timed_out: CommandTimeoutError | None = None
    async with machine_connection(machine, secret, timeout_seconds) as conn:
        # `docker stats --no-stream` alone takes a couple of seconds (it
        # waits for two cgroup readings; it overlaps the CPU probe's own
        # `sleep 1`) — give the command itself more room than a bare connect.
        try:
            result = await conn.run(
                with_root_shim(command), check=False, timeout=timeout_seconds + 15
            )
            stdout: Any = result.stdout or ""
        except asyncssh.TimeoutError as exc:
            # What came back before the limit is usually most of the
            # sample (a hung `docker` or a slow network probe is near the
            # end): keep it rather than lose the whole minute.
            timed_out = describe_command_timeout(exc)
            stdout = exc.stdout or ""

    raw = stdout if isinstance(stdout, str) else stdout.decode(errors="replace")
    sample = parse_monitoring_output(raw, is_physical=is_physical)
    if timed_out is not None:
        # Only once the main command is through (everything the charts,
        # Docker and Proxmox pages read has arrived): an earlier stop would
        # store a sample that looks like containers or guests went away.
        if timed_out.section not in _AFTER_MAIN_MARKERS:
            raise timed_out
        sample["timed_out_at"] = timed_out.section or "?"
    return sample
