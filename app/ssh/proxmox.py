"""Proxmox VE and ZFS: guests, pools, storage and backups.

Two command fragments, each appended to an existing round trip rather than
opening one of its own (see `app.ssh.pool` for why fewer logins matter):

- `LIVE_COMMAND`, with every monitoring sample (`app.ssh.monitoring`):
  ZFS pool capacity/health (`zpool list`/`zpool status`, any host with
  ZFS — not only Proxmox) and, on Proxmox VE, everything the cluster
  reports in one call (`pvesh get /cluster/resources`): every VM/container
  with its state and I/O counters, every node's CPU and memory, and every
  storage. Things that change minute to minute.
- `INVENTORY_COMMAND`, with every facts refresh (`app.ssh.facts`): the
  Proxmox VE version (`pveversion`), storages (including Proxmox Backup
  Server ones) with their usage, backup jobs, the last backup tasks and
  their result, guests no backup job covers, and each local guest's
  configuration (notes, disks, mount points, network cards) with its IP
  addresses (`/etc/pve`, `lxc-info`, the QEMU guest agent).

`pvesh` talks to the local API as root — run through `sudo -n` like every
other privileged read here (a no-op for a root account, see
`app.ssh.shell`); an unprivileged account without a grant simply gets
empty sections. Each part is guarded with `command -v`, so a machine
without ZFS or Proxmox costs nothing but an `echo`.

Every parser here is pure (no I/O) and never raises on malformed input —
an optional reading must never fail a whole sample.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from typing import Any
from urllib.parse import unquote

LIVE_MARKERS = ("ZFS_POOLS", "ZFS_STATUS", "PVE_GUESTS", "PVE_CLUSTER")
INVENTORY_MARKERS = (
    "PVE_VERSION",
    "PVE_STORAGE",
    "PVE_BACKUP_TASKS",
    "PVE_BACKUP_JOBS",
    "PVE_NOT_BACKED_UP",
    "PVE_FAILED_TASKS",
    "PVE_GUEST_BACKUPS",
    "PVE_GUEST_DETAILS",
    "PBS_VERSION",
    "PBS_USAGE",
    "PBS_GC",
    "PBS_VERIFY",
    "PBS_SYNC",
    "PBS_PRUNE",
    "PBS_TASKS",
    "PBS_GROUPS",
    "PMG_VERSION",
    "PMG_STATS",
    "PMG_QUEUE",
    "PMG_CLAMAV",
)

_PVESH = "sudo -n pvesh get"
_JSON = "--output-format json 2>/dev/null"

LIVE_COMMAND = (
    "echo ===ZFS_POOLS===; "
    "if command -v zpool >/dev/null 2>&1; then "
    "zpool list -H -p -o name,size,alloc,free,frag,cap,health 2>/dev/null; fi; "
    "echo ===ZFS_STATUS===; "
    "if command -v zpool >/dev/null 2>&1; then zpool status 2>/dev/null; fi; "
    # Every resource type at once (guests, nodes, storages): one pvesh call
    # instead of one per type. parse_guests / parse_resources pick theirs.
    "echo ===PVE_GUESTS===; "
    f"if command -v pvesh >/dev/null 2>&1; then {_PVESH} /cluster/resources {_JSON}; fi; "
    "echo ===PVE_CLUSTER===; "
    f"if command -v pvesh >/dev/null 2>&1; then {_PVESH} /cluster/status {_JSON}; fi"
)

# Proxmox Backup Server: its local API through `proxmox-backup-debug api`
# (root), the same data its web UI shows. Datastore names are PBS
# identifiers ([A-Za-z0-9_.-]) — anything else is skipped rather than
# passed to the shell.
_PBSAPI = "sudo -n proxmox-backup-debug api get"
_PBS_COMMAND = (
    "if command -v proxmox-backup-manager >/dev/null 2>&1; then "
    "echo ===PBS_VERSION===; "
    "dpkg-query -W -f='${Version}\\n' proxmox-backup-server 2>/dev/null; "
    f"echo ===PBS_USAGE===; {_PBSAPI} /status/datastore-usage {_JSON}; "
    f"echo ===PBS_GC===; {_PBSAPI} /admin/gc {_JSON}; "
    f"echo ===PBS_VERIFY===; {_PBSAPI} /admin/verify {_JSON}; "
    f"echo ===PBS_SYNC===; {_PBSAPI} /admin/sync {_JSON}; "
    f"echo ===PBS_PRUNE===; {_PBSAPI} /admin/prune {_JSON}; "
    f"echo ===PBS_TASKS===; {_PBSAPI} /nodes/localhost/tasks --limit 25 {_JSON}; "
    "echo ===PBS_GROUPS===; "
    "for s in $(sudo -n proxmox-backup-manager datastore list --output-format json-pretty "
    "2>/dev/null | sed -n 's/.*\"name\": *\"\\([^\"]*\\)\".*/\\1/p'); do "
    'case "$s" in *[!A-Za-z0-9_.-]*) continue;; esac; '
    'echo "@@STORE $s"; '
    f'{_PBSAPI} "/admin/datastore/$s/groups" {_JSON}; echo; '
    "done; "
    "fi"
)

# Proxmox Mail Gateway: `pmgsh` (its API shell, root; prints JSON) and the
# Postfix queue (`postqueue -j`, one JSON object per queued message).
_PMGSH = "sudo -n pmgsh get"
_PMG_COMMAND = (
    "if command -v pmgversion >/dev/null 2>&1; then "
    "echo ===PMG_VERSION===; pmgversion 2>/dev/null; "
    "echo ===PMG_STATS===; "
    'now="$(date +%s)"; '
    f'{_PMGSH} /statistics/mail --starttime "$((now - 86400))" --endtime "$now" 2>/dev/null; '
    # `@@OK` only when postqueue itself ran — an empty queue then reads as
    # zero messages, not as "couldn't tell".
    "echo ===PMG_QUEUE===; "
    'if q="$(sudo -n postqueue -j 2>/dev/null)"; then echo @@OK; echo "$q"; fi; '
    f"echo ===PMG_CLAMAV===; {_PMGSH} /nodes/localhost/clamav/database 2>/dev/null; "
    "fi"
)

# The backups each guest has, on every storage of this node that holds
# backups (a Proxmox Backup Server storage included): one line per guest,
# `<vmid> <time of the newest> <how many>`. A storage can list thousands of
# backups, so they are reduced on the host instead of being sent over.
# pvesh prints keys in sorted order, so "ctime" comes before "vmid" in
# every object; storage names are limited to what Proxmox allows.
_GUEST_BACKUPS_COMMAND = (
    "echo ===PVE_GUEST_BACKUPS===; "
    "echo listed; "
    f"for s in $({_PVESH} /nodes/localhost/storage --content backup --enabled 1 {_JSON} "
    "| grep -Eo '\"storage\": *\"[A-Za-z0-9_.-]+\"' | cut -d'\"' -f4); do "
    f'{_PVESH} "/nodes/localhost/storage/$s/content" --content backup {_JSON}; echo; '
    "done "
    "| grep -Eo '\"(ctime|vmid)\": *\"?[0-9]+' "
    "| awk -F'[^0-9]+' '"
    "/ctime/{c=$NF} "
    "/vmid/{v=$NF; n[v]++; if (c+0 > m[v]+0) m[v]=c} "
    'END{for (v in m) print v, m[v], n[v]}\'; '
)

# Each guest of this node: its configuration file as Proxmox keeps it
# (`/etc/pve/{qemu-server,lxc}/<vmid>.conf`, up to its first snapshot
# section) and its IP addresses — `lxc-info` for a container (or, when
# that answers nothing for a running one, Proxmox's own
# `/lxc/<vmid>/interfaces`), the QEMU guest agent for a VM whose agent
# socket exists (so a VM without the agent costs nothing). A container
# that reports no address at all falls back to the static `ip=` of its
# network cards. One `sudo` for all of them, at most MAX_GUEST_DETAILS
# guests, 16 KiB of configuration and 5 seconds of agent per guest.
MAX_GUEST_DETAILS = 300
_GUEST_DETAILS_SCRIPT = (
    "n=0; "
    "for f in /etc/pve/qemu-server/*.conf /etc/pve/lxc/*.conf; do "
    '[ -e "$f" ] || continue; '
    f'n=$((n + 1)); [ "$n" -gt {MAX_GUEST_DETAILS} ] && break; '
    'v="${f##*/}"; v="${v%.conf}"; '
    'case "$v" in ""|*[!0-9]*) continue;; esac; '
    'case "$f" in */lxc/*) t=lxc;; *) t=qemu;; esac; '
    'echo "@@GUEST $t $v"; '
    "sed '/^\\[/q' \"$f\" 2>/dev/null | head -c 16384; echo; "
    "echo @@IPS; "
    'if [ "$t" = lxc ]; then i=$(lxc-info -n "$v" -iH 2>/dev/null); '
    'if [ -n "$i" ]; then echo "$i"; '
    'elif [ -d "/sys/fs/cgroup/lxc/$v" ]; then '
    'timeout 5 pvesh get "/nodes/localhost/lxc/$v/interfaces" '
    "--output-format json 2>/dev/null; fi; "
    'elif [ -S "/var/run/qemu-server/$v.qga" ]; then '
    'timeout 5 qm guest cmd "$v" network-get-interfaces 2>/dev/null; fi; '
    "echo; "
    "done"
)
_GUEST_DETAILS_COMMAND = (
    "echo ===PVE_GUEST_DETAILS===; "
    f"if [ -d /etc/pve ]; then sudo -n sh -c {shlex.quote(_GUEST_DETAILS_SCRIPT)} 2>/dev/null; fi; "
)

INVENTORY_COMMAND = (
    "echo ===PVE_VERSION===; "
    "if command -v pveversion >/dev/null 2>&1; then pveversion 2>/dev/null; fi; "
    "if command -v pvesh >/dev/null 2>&1; then "
    f"echo ===PVE_STORAGE===; {_PVESH} /nodes/localhost/storage {_JSON}; "
    "echo ===PVE_BACKUP_TASKS===; "
    f"{_PVESH} /nodes/localhost/tasks --typefilter vzdump --limit 10 {_JSON}; "
    f"echo ===PVE_BACKUP_JOBS===; {_PVESH} /cluster/backup {_JSON}; "
    f"echo ===PVE_NOT_BACKED_UP===; {_PVESH} /cluster/backup-info/not-backed-up {_JSON}; "
    "echo ===PVE_FAILED_TASKS===; "
    f"{_PVESH} /nodes/localhost/tasks --errors 1 --limit 15 {_JSON}; "
    f"{_GUEST_BACKUPS_COMMAND}"
    f"{_GUEST_DETAILS_COMMAND}"
    "fi; "
    f"{_PBS_COMMAND}; "
    f"{_PMG_COMMAND}"
)

_PVE_VERSION_RE = re.compile(r"pve-manager/(\d+(?:\.\d+)+)")


def parse_pve_version(section: str) -> str | None:
    """`pve-manager/8.2.4/faa8… (running kernel: …)` -> "8.2.4"."""
    match = _PVE_VERSION_RE.search(section)
    return match.group(1) if match else None


def _json_list(section: str) -> list[dict[str, Any]] | None:
    """A `pvesh … --output-format json` array, or None when the section is
    empty or not JSON (no `pvesh`, no permission)."""
    text = section.strip()
    if not text:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
        return None
    if not isinstance(data, list):
        return None
    return [item for item in data if isinstance(item, dict)]


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.isascii() and value.strip().lstrip("-").isdecimal():
        return int(value.strip())
    return None


def _float(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def parse_guests(section: str) -> list[dict[str, Any]] | None:
    """VMs and containers from `/cluster/resources`, sorted by VMID:
    `{"vmid", "name", "type" ("qemu"/"lxc"), "node", "status",
    "cpu_percent", "cores", "mem_bytes", "maxmem_bytes", "maxdisk_bytes",
    "uptime_seconds", "template", "tags"}` and the I/O counters since the
    guest started (`disk_read_bytes`, `disk_write_bytes`, `net_in_bytes`,
    `net_out_bytes`). None = not a Proxmox VE host (or no access)."""
    rows = _json_list(section)
    if rows is None:
        return None
    guests: list[dict[str, Any]] = []
    for row in rows:
        vmid = _int(row.get("vmid"))
        guest_type = str(row.get("type") or "")
        if vmid is None or guest_type not in ("qemu", "lxc"):
            continue
        cpu = _float(row.get("cpu"))
        tags = str(row.get("tags") or "")
        guests.append(
            {
                "vmid": vmid,
                "name": str(row.get("name") or ""),
                "type": guest_type,
                "node": str(row.get("node") or ""),
                "status": str(row.get("status") or "unknown"),
                "cpu_percent": round(cpu * 100, 1) if cpu is not None else None,
                "cores": _int(row.get("maxcpu")),
                "mem_bytes": _int(row.get("mem")),
                "maxmem_bytes": _int(row.get("maxmem")),
                "maxdisk_bytes": _int(row.get("maxdisk")),
                "uptime_seconds": _int(row.get("uptime")),
                "disk_read_bytes": _int(row.get("diskread")),
                "disk_write_bytes": _int(row.get("diskwrite")),
                "net_in_bytes": _int(row.get("netin")),
                "net_out_bytes": _int(row.get("netout")),
                "template": bool(_int(row.get("template")) or 0),
                "tags": [t for t in re.split(r"[;, ]+", tags) if t],
            }
        )
    guests.sort(key=lambda g: g["vmid"])
    return guests


def parse_resources(section: str) -> dict[str, list[dict[str, Any]]] | None:
    """The nodes and storages in the same `/cluster/resources` answer as
    the guests: `{"nodes": [{"node", "status", "cpu_percent", "cores",
    "mem_bytes", "maxmem_bytes", "disk_bytes", "maxdisk_bytes",
    "uptime_seconds"}], "storages": [{"storage", "node", "type",
    "content", "shared", "status", "used_bytes", "total_bytes"}]}`, sorted.
    None = not a Proxmox VE host (or no access)."""
    rows = _json_list(section)
    if rows is None:
        return None
    nodes: list[dict[str, Any]] = []
    storages: list[dict[str, Any]] = []
    for row in rows:
        kind = row.get("type")
        node = str(row.get("node") or "")
        if not node:
            continue
        if kind == "node":
            cpu = _float(row.get("cpu"))
            nodes.append(
                {
                    "node": node,
                    "status": str(row.get("status") or "unknown"),
                    "cpu_percent": round(cpu * 100, 1) if cpu is not None else None,
                    "cores": _int(row.get("maxcpu")),
                    "mem_bytes": _int(row.get("mem")),
                    "maxmem_bytes": _int(row.get("maxmem")),
                    "disk_bytes": _int(row.get("disk")),
                    "maxdisk_bytes": _int(row.get("maxdisk")),
                    "uptime_seconds": _int(row.get("uptime")),
                }
            )
        elif kind == "storage":
            name = str(row.get("storage") or "")
            if not name:
                continue
            storages.append(
                {
                    "storage": name,
                    "node": node,
                    "type": str(row.get("plugintype") or ""),
                    "content": [c for c in str(row.get("content") or "").split(",") if c],
                    "shared": bool(_int(row.get("shared")) or 0),
                    "status": str(row.get("status") or "unknown"),
                    "used_bytes": _int(row.get("disk")),
                    "total_bytes": _int(row.get("maxdisk")),
                }
            )
    nodes.sort(key=lambda n: n["node"])
    storages.sort(key=lambda s: (s["node"], s["storage"]))
    return {"nodes": nodes, "storages": storages}


_GUEST_COUNTERS = (
    ("disk_read_bytes", "disk_read_bps"),
    ("disk_write_bytes", "disk_write_bps"),
    ("net_in_bytes", "net_in_bps"),
    ("net_out_bytes", "net_out_bps"),
)


def with_guest_rates(
    previous: list[dict[str, Any]] | None,
    current: list[dict[str, Any]] | None,
    seconds: float | None,
) -> list[dict[str, Any]] | None:
    """`current` with each running guest's disk and network rates in bytes
    per second since `previous` (`disk_read_bps`, `disk_write_bps`,
    `net_in_bps`, `net_out_bps`). A counter that went down (the guest
    restarted) or a guest new since then gets None."""
    if current is None:
        return None
    before = {
        (g.get("vmid"), g.get("node")): g for g in previous or [] if isinstance(g, dict)
    }
    for guest in current:
        old = before.get((guest.get("vmid"), guest.get("node")))
        for counter, rate in _GUEST_COUNTERS:
            value = guest.get(counter)
            old_value = old.get(counter) if old else None
            guest[rate] = (
                round((value - old_value) / seconds, 1)
                if guest.get("status") == "running"
                and seconds
                and seconds > 0
                and isinstance(value, int)
                and isinstance(old_value, int)
                and value >= old_value
                else None
            )
    return current


def local_node(
    cluster: dict[str, Any] | None, resources: dict[str, Any] | None
) -> str | None:
    """The name of the node this machine is: the cluster's `local` node, or
    the only node of a standalone host."""
    for node in (cluster or {}).get("nodes") or []:
        if node.get("local") and node.get("name"):
            return str(node["name"])
    nodes = [n for n in (resources or {}).get("nodes") or [] if n.get("node")]
    return str(nodes[0]["node"]) if len(nodes) == 1 else None


# --- Guest configuration (facts refresh) ------------------------------------------

_DISK_KEY_RE = re.compile(r"^(?:scsi|virtio|sata|ide|efidisk|tpmstate)\d+$")
_MOUNT_KEY_RE = re.compile(r"^(?:rootfs|mp\d+)$")
_NET_KEY_RE = re.compile(r"^net\d+$")
_CONF_LINE_RE = re.compile(r"^([a-z][a-z0-9_-]{0,31}):\s?(.*)$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
_MAX_NOTES = 8192


def _conf_options(value: str) -> tuple[str, dict[str, str]]:
    """`local-lvm:vm-101-disk-0,size=32G,ssd=1` -> ("local-lvm:vm-101-disk-0",
    {"size": "32G", "ssd": "1"}). The first part without `=` is the volume."""
    volume = ""
    options: dict[str, str] = {}
    for part in value.split(","):
        key, sep, rest = part.partition("=")
        if not sep:
            if not volume:
                volume = key.strip()
            continue
        options[key.strip()] = rest.strip()
    return volume, options


def _net_card(key: str, value: str, guest_type: str) -> dict[str, Any]:
    """A `netN` line. A VM's starts with `<model>=<mac>`; a container's
    has `name=eth0,hwaddr=...,ip=...`."""
    _volume, options = _conf_options(value)
    model = ""
    mac = options.get("hwaddr") or options.get("macaddr") or ""
    if guest_type == "qemu":
        for name, option in options.items():
            if _MAC_RE.fullmatch(option):
                model, mac = name, option
                break
    return {
        "key": key,
        "name": options.get("name") or "",
        "model": model,
        "mac": mac.lower() if _MAC_RE.fullmatch(mac) else "",
        "bridge": options.get("bridge") or "",
        "vlan": options.get("tag") or "",
        "firewall": options.get("firewall") == "1",
        "ip": options.get("ip") or "",
        "ip6": options.get("ip6") or "",
        "link_down": options.get("link_down") == "1",
    }


def _parse_conf(text: str, guest_type: str) -> dict[str, Any]:
    notes: list[str] = []
    values: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("["):
            break
        if line.startswith("#"):
            notes.append(unquote(line[1:]))
            continue
        match = _CONF_LINE_RE.match(line)
        if match:
            values[match.group(1)] = match.group(2).strip()
    disks: list[dict[str, Any]] = []
    mounts: list[dict[str, Any]] = []
    nets: list[dict[str, Any]] = []
    for key in sorted(values):
        value = values[key]
        if guest_type == "qemu" and _DISK_KEY_RE.fullmatch(key):
            volume, options = _conf_options(value)
            if options.get("media") == "cdrom":
                continue
            disks.append({"key": key, "volume": volume, "size": options.get("size") or ""})
        elif guest_type == "lxc" and _MOUNT_KEY_RE.fullmatch(key):
            volume, options = _conf_options(value)
            mounts.append(
                {
                    "key": key,
                    "volume": volume,
                    "path": "/" if key == "rootfs" else options.get("mp") or "",
                    "size": options.get("size") or "",
                    "backup": options.get("backup", "1" if key == "rootfs" else "0") == "1",
                    "read_only": options.get("ro") == "1",
                }
            )
        elif _NET_KEY_RE.match(key):
            nets.append(_net_card(key, value, guest_type))
    mounts.sort(key=lambda m: (m["key"] != "rootfs", m["key"]))
    memory = _int(values.get("memory"))
    cores = _int(values.get("cores"))
    sockets = _int(values.get("sockets")) or 1
    agent = values.get("agent", "")
    return {
        "type": guest_type,
        "name": values.get("name") or values.get("hostname") or "",
        "notes": "\n".join(notes).strip()[:_MAX_NOTES],
        "memory_mb": memory,
        "cores": (cores or 1) * sockets if guest_type == "qemu" else cores,
        "onboot": values.get("onboot") == "1",
        "ostype": values.get("ostype") or "",
        "agent": agent.split(",", 1)[0] in ("1", "enabled=1"),
        "unprivileged": values.get("unprivileged") == "1" if guest_type == "lxc" else None,
        "disks": disks,
        "mounts": mounts,
        "nets": nets,
        "ips": [],
    }


def _usable_ip(value: str) -> str | None:
    """An address worth showing: not loopback or link-local."""
    try:
        address = ipaddress.ip_address(value.strip().split("%", 1)[0])
    except ValueError:
        return None
    if address.is_loopback or address.is_link_local or address.is_unspecified:
        return None
    return str(address)


def _agent_ips(text: str) -> list[str]:
    """IPs from `qm guest cmd <vmid> network-get-interfaces` or `pvesh get
    /nodes/<node>/lxc/<vmid>/interfaces` (JSON): `ip-addresses` entries,
    and a container's `inet`/`inet6` (`192.168.1.5/24`)."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if isinstance(data, dict):
        data = data.get("result", [])
    found: list[str] = []
    for interface in data if isinstance(data, list) else []:
        if not isinstance(interface, dict) or interface.get("name") == "lo":
            continue
        values = [
            str(entry.get("ip-address") or "")
            for entry in interface.get("ip-addresses") or []
            if isinstance(entry, dict)
        ]
        values.extend(str(interface.get(key) or "") for key in ("inet", "inet6"))
        for value in values:
            address = _usable_ip(value.split("/", 1)[0])
            if address and address not in found:
                found.append(address)
    return found


def _static_ips(nets: list[dict[str, Any]]) -> list[str]:
    """A container's configured addresses (`ip=192.168.1.5/24`, `ip6=`),
    for when it reports none itself (stopped, or `lxc-info` silent);
    `dhcp`, `manual` and `auto` name no address."""
    found: list[str] = []
    for net in nets:
        for value in (net.get("ip"), net.get("ip6")):
            address = _usable_ip(str(value or "").split("/", 1)[0])
            if address and address not in found:
                found.append(address)
    return found


def _ips(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if text.startswith(("[", "{")):
        return _agent_ips(text)
    found: list[str] = []
    for line in text.splitlines():
        address = _usable_ip(line)
        if address and address not in found:
            found.append(address)
    return found


def _ip_sort_key(address: str) -> tuple[int, str]:
    return (1 if ":" in address else 0, address)


def parse_guest_details(section: str) -> dict[str, dict[str, Any]] | None:
    """Each local guest's configuration, by VMID (as a string, since it is
    stored as JSON): `{"type", "name", "notes", "memory_mb", "cores",
    "onboot", "ostype", "agent", "unprivileged", "disks": [{"key",
    "volume", "size"}], "mounts": [{"key", "volume", "path", "size",
    "backup", "read_only"}], "nets": [{"key", "name", "model", "mac",
    "bridge", "vlan", "firewall", "ip", "ip6", "link_down"}], "ips": [...]}`
    (IPv4 first). None = not read (no Proxmox VE, or no root)."""
    if "@@GUEST " not in section:
        return None if not section.strip() else {}
    details: dict[str, dict[str, Any]] = {}
    for block in section.split("@@GUEST ")[1:]:
        head, _sep, body = block.partition("\n")
        parts = head.split()
        if len(parts) != 2 or parts[0] not in ("qemu", "lxc") or not parts[1].isdecimal():
            continue
        conf, _sep, ips = body.partition("@@IPS")
        guest = _parse_conf(conf, parts[0])
        found = _ips(ips)
        if not found and parts[0] == "lxc":
            found = _static_ips(guest["nets"])
        guest["ips"] = sorted(found, key=_ip_sort_key)
        details[str(int(parts[1]))] = guest
    return details


def _zfs_number(value: str) -> int | None:
    # `isdecimal()` is exactly what `int()` accepts; `isdigit()` would also let
    # "²" or "④" through and crash it. Kept ASCII-only here on purpose.
    return int(value) if value.isascii() and value.isdecimal() else None


def parse_zfs_pools(list_section: str, status_section: str) -> list[dict[str, Any]] | None:
    """`zpool list -H -p` rows merged with `zpool status` details:
    `{"name", "size_bytes", "alloc_bytes", "free_bytes", "frag_percent",
    "cap_percent", "health", "status", "scan", "errors", "devices"}`. `status` is
    zpool's own explanation of a problem (empty when healthy), `scan` the
    last scrub/resilver line, `errors` its data-error summary. None = no
    ZFS on this machine."""
    if not list_section.strip():
        return None
    details = _parse_zpool_status(status_section)
    pools: list[dict[str, Any]] = []
    for line in list_section.splitlines():
        fields = line.split("\t") if "\t" in line else line.split()
        if len(fields) < 7:
            continue
        name, size, alloc, free, frag, cap, health = (f.strip() for f in fields[:7])
        extra = details.get(name, {})
        pools.append(
            {
                "name": name,
                "size_bytes": _zfs_number(size),
                "alloc_bytes": _zfs_number(alloc),
                "free_bytes": _zfs_number(free),
                "frag_percent": _zfs_number(frag.rstrip("%")),
                "cap_percent": _zfs_number(cap.rstrip("%")),
                "health": health,
                "status": extra.get("status", ""),
                "scan": extra.get("scan", ""),
                "errors": extra.get("errors", ""),
                "devices": extra.get("devices", []),
            }
        )
    return pools


# `zpool status` header lines: a right-aligned key, a colon, the value.
_STATUS_KEY_RE = re.compile(r"^ {0,6}([a-z]+):(?: (.*))?$")
_KEPT_KEYS = ("status", "scan", "errors")


# Rows of the device tree that group disks rather than being one.
_VDEV_GROUPS = ("mirror", "raidz", "draid", "replacing", "spare", "logs", "cache",
                "spares", "special", "dedup")


_ZPOOL_COUNT_RE = re.compile(r"[0-9]{1,15}(?:\.[0-9]{1,6})?")


def _zpool_count(text: str) -> int | None:
    """A READ/WRITE/CKSUM column ("0", "12", "1.2K", "3M") as a number."""
    text = text.strip().upper()
    multiplier = 1
    if text[-1:] in ("K", "M", "G"):
        multiplier = {"K": 1_000, "M": 1_000_000, "G": 1_000_000_000}[text[-1]]
        text = text[:-1]
    # Digits with an optional fraction only: float() would also take "inf",
    # "nan", "1e999" or "1_0" (the weekly fuzz run found "inf" overflowing
    # int()).
    if not _ZPOOL_COUNT_RE.fullmatch(text):
        return None
    return int(float(text) * multiplier)


def _zpool_device(line: str, pool: str) -> dict[str, Any] | None:
    """One disk of the `config:` tree: `{"name", "state", "read", "write",
    "cksum"}`; None for the header, the pool itself and a vdev group."""
    fields = line.split()
    if len(fields) < 5 or fields[0] in ("NAME", pool):
        return None
    name = fields[0]
    if name.split("-", 1)[0] in _VDEV_GROUPS:
        return None
    counts = [_zpool_count(f) for f in fields[2:5]]
    if any(c is None for c in counts):
        return None
    return {"name": name, "state": fields[1], "read": counts[0],
            "write": counts[1], "cksum": counts[2]}


def _parse_zpool_status(raw: str) -> dict[str, dict[str, Any]]:
    """{pool: {"status", "scan", "errors", "devices"}} from `zpool status`'s
    `key: value` header lines and its `config:` device tree. A value
    continues on following lines that start with a tab — the device tree
    does too, which is why only `status`/`scan` ever take continuations.
    `devices` lists each disk with its state and error counts (the name is
    whatever the pool was built with: often `/dev/disk/by-id`, which holds
    the serial number)."""
    pools: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    pool_name = ""
    key: str | None = None
    for line in raw.splitlines():
        match = None if line.startswith("\t") else _STATUS_KEY_RE.match(line)
        if match:
            key = match.group(1)
            value = (match.group(2) or "").strip()
            if key == "pool":
                pool_name = value
                current = pools.setdefault(
                    value, {**dict.fromkeys(_KEPT_KEYS, ""), "devices": []}
                )
            elif current is not None and key in _KEPT_KEYS:
                current[key] = value
            continue
        if current is not None and key in ("status", "scan") and line.startswith("\t"):
            current[key] = f"{current[key]} {line.strip()}".strip()
        elif current is not None and key == "config" and line.startswith("\t"):
            device = _zpool_device(line, pool_name)
            if device is not None:
                current["devices"].append(device)
    return pools


def parse_storage(section: str) -> list[dict[str, Any]] | None:
    """Storages from `/nodes/localhost/storage`: `{"name", "type",
    "active", "enabled", "shared", "content", "total_bytes", "used_bytes",
    "avail_bytes", "used_percent"}` — a Proxmox Backup Server storage is
    `type == "pbs"`."""
    rows = _json_list(section)
    if rows is None:
        return None
    storages: list[dict[str, Any]] = []
    for row in rows:
        name = str(row.get("storage") or "")
        if not name:
            continue
        total = _int(row.get("total"))
        used = _int(row.get("used"))
        fraction = _float(row.get("used_fraction"))
        if fraction is None and total and used is not None:
            fraction = used / total
        storages.append(
            {
                "name": name,
                "type": str(row.get("type") or ""),
                "active": bool(_int(row.get("active")) or 0),
                "enabled": bool(_int(row.get("enabled", 1)) or 0),
                "shared": bool(_int(row.get("shared")) or 0),
                "content": str(row.get("content") or ""),
                "total_bytes": total,
                "used_bytes": used,
                "avail_bytes": _int(row.get("avail")),
                "used_percent": round(fraction * 100, 1) if fraction is not None else None,
            }
        )
    storages.sort(key=lambda s: s["name"])
    return storages


def _task_ok(status: str) -> bool | None:
    """vzdump task status: "OK" (and "WARNINGS: n", which still produced
    every backup) is success; anything else is a failure; still running
    ("") is unknown."""
    if not status:
        return None
    return status == "OK" or status.startswith("WARNINGS")


def parse_backups(
    tasks_section: str, jobs_section: str, not_backed_up_section: str
) -> dict[str, Any] | None:
    """`{"tasks": [...], "jobs": [...], "not_backed_up": [...]}`, or None
    when none of the three could be read (not Proxmox VE).

    - tasks: the last vzdump runs, newest first — `{"id", "started_at",
      "ended_at", "status", "ok"}` (epoch seconds; `id` is the guest for a
      single-guest run, empty for a whole job);
    - jobs: configured backup jobs — `{"id", "schedule", "storage",
      "enabled", "selection", "next_run", "comment"}`;
    - not_backed_up: guests no job covers — `{"vmid", "name", "type"}`."""
    tasks_rows = _json_list(tasks_section)
    jobs_rows = _json_list(jobs_section)
    missing_rows = _json_list(not_backed_up_section)
    if tasks_rows is None and jobs_rows is None and missing_rows is None:
        return None
    tasks = []
    for row in tasks_rows or []:
        status = str(row.get("status") or "")
        tasks.append(
            {
                "id": str(row.get("id") or ""),
                "started_at": _int(row.get("starttime")),
                "ended_at": _int(row.get("endtime")),
                "status": status,
                "ok": _task_ok(status),
            }
        )
    tasks.sort(key=lambda t: t["started_at"] or 0, reverse=True)
    jobs = []
    for row in jobs_rows or []:
        selection = "all" if row.get("all") else str(row.get("vmid") or row.get("pool") or "")
        jobs.append(
            {
                "id": str(row.get("id") or ""),
                "schedule": str(row.get("schedule") or row.get("starttime") or ""),
                "storage": str(row.get("storage") or ""),
                "enabled": bool(_int(row.get("enabled", 1)) or 0),
                "selection": selection,
                "next_run": _int(row.get("next-run")),
                "comment": str(row.get("comment") or ""),
            }
        )
    not_backed_up = [
        {
            "vmid": _int(row.get("vmid")),
            "name": str(row.get("name") or ""),
            "type": str(row.get("type") or ""),
        }
        for row in missing_rows or []
        if _int(row.get("vmid")) is not None
    ]
    return {"tasks": tasks, "jobs": jobs, "not_backed_up": not_backed_up}


def parse_guest_backups(section: str) -> dict[str, dict[str, int]] | None:
    """`{vmid: {"last": epoch seconds of the newest backup, "count": how
    many}}` for every guest that has a backup on a storage of this node.
    None when the storages were not listed at all (not Proxmox VE, or an
    older debcontrol's facts); `{}` when they were and hold no backup."""
    lines = [line.strip() for line in section.splitlines() if line.strip()]
    if not lines or lines[0] != "listed":
        return None
    found: dict[str, dict[str, int]] = {}
    for line in lines[1:]:
        parts = line.split()
        if len(parts) != 3 or not all(part.isascii() and part.isdecimal() for part in parts):
            continue
        vmid, last, count = (int(part) for part in parts)
        found[str(vmid)] = {"last": last, "count": count}
    return found


def guest_backup_rows(
    guests: list[dict[str, Any]] | None,
    guest_backups: dict[str, dict[str, int]] | None,
    exempt: list[int] | None,
    now_epoch: int,
) -> dict[int, dict[str, Any]]:
    """Per guest, for the Proxmox tab: `{"last", "count", "age_days",
    "expected"}`. `expected` is false for a template and for a guest marked
    as deliberately not backed up — no backup there is not a finding.
    Empty when the backups were not listed."""
    if guest_backups is None:
        return {}
    exempt_ids = set(exempt or [])
    rows: dict[int, dict[str, Any]] = {}
    for guest in guests or []:
        vmid = guest.get("vmid")
        if not isinstance(vmid, int):
            continue
        entry = guest_backups.get(str(vmid)) or {}
        last = entry.get("last")
        rows[vmid] = {
            "last": last,
            "count": entry.get("count") or 0,
            "age_days": max(now_epoch - last, 0) // 86400 if isinstance(last, int) else None,
            "expected": not guest.get("template") and vmid not in exempt_ids,
        }
    return rows


def oldest_guest_backup_days(
    guests: list[dict[str, Any]] | None,
    guest_backups: dict[str, dict[str, int]] | None,
    exempt: list[int] | None,
    now_epoch: int,
) -> int | None:
    """How old the stalest "newest backup" is, in days, among the guests
    that are expected to have one and do. None when there is none."""
    ages = [
        row["age_days"]
        for row in guest_backup_rows(guests, guest_backups, exempt, now_epoch).values()
        if row["expected"] and row["age_days"] is not None
    ]
    return max(ages) if ages else None


def guests_without_backup(
    guests: list[dict[str, Any]] | None,
    guest_backups: dict[str, dict[str, int]] | None,
    exempt: list[int] | None,
) -> int | None:
    """How many guests that are expected to have a backup have none on
    any storage. None when the backups were not listed."""
    if guest_backups is None or guests is None:
        return None
    return sum(
        1
        for row in guest_backup_rows(guests, guest_backups, exempt, 0).values()
        if row["expected"] and row["last"] is None
    )


def guest_counts(guests: list[dict[str, Any]] | None) -> tuple[int, int]:
    """(running, total) guests, templates not counted."""
    real = [g for g in guests or [] if not g.get("template")]
    return sum(1 for g in real if g.get("status") == "running"), len(real)


def unhealthy_pools(pools: list[dict[str, Any]] | None) -> list[str]:
    """Names of pools whose health isn't ONLINE."""
    return [p["name"] for p in pools or [] if str(p.get("health")) != "ONLINE"]


def last_backup(backups: dict[str, Any] | None) -> dict[str, Any] | None:
    """The newest finished backup task, or None."""
    for task in (backups or {}).get("tasks", []):
        if task.get("ok") is not None:
            return dict(task)
    return None


# --- Proxmox VE cluster and failed tasks -----------------------------------


def parse_cluster(section: str) -> dict[str, Any] | None:
    """`/cluster/status`: `{"name", "quorate", "nodes": [{"name", "online",
    "local", "ip"}]}` — `name`/`quorate` None on a standalone node (no
    cluster entry). None when not Proxmox VE."""
    rows = _json_list(section)
    if rows is None:
        return None
    cluster: dict[str, Any] = {"name": None, "quorate": None, "nodes": []}
    for row in rows:
        if row.get("type") == "cluster":
            cluster["name"] = str(row.get("name") or "") or None
            quorate = _int(row.get("quorate"))
            cluster["quorate"] = None if quorate is None else bool(quorate)
        elif row.get("type") == "node":
            cluster["nodes"].append(
                {
                    "name": str(row.get("name") or ""),
                    "online": bool(_int(row.get("online")) or 0),
                    "local": bool(_int(row.get("local")) or 0),
                    "ip": str(row.get("ip") or ""),
                }
            )
    cluster["nodes"].sort(key=lambda n: n["name"])
    return cluster


def _task_rows(section: str, *, type_key: str, id_key: str) -> list[dict[str, Any]] | None:
    rows = _json_list(section)
    if rows is None:
        return None
    tasks = []
    for row in rows:
        status = str(row.get("status") or "")
        tasks.append(
            {
                "type": str(row.get(type_key) or ""),
                "id": str(row.get(id_key) or ""),
                "started_at": _int(row.get("starttime")),
                "ended_at": _int(row.get("endtime")),
                "status": status,
                "ok": _task_ok(status),
            }
        )
    tasks.sort(key=lambda t: t["started_at"] or 0, reverse=True)
    return tasks


def parse_failed_tasks(section: str) -> list[dict[str, Any]] | None:
    """Proxmox VE's recent failed tasks of any kind (`--errors 1`)."""
    return _task_rows(section, type_key="type", id_key="id")


# --- Proxmox Backup Server ---------------------------------------------------------


def _job_rows(section: str) -> list[dict[str, Any]] | None:
    """GC / verify / sync / prune job lists: `{"id", "store", "schedule",
    "last_state", "ok", "last_run", "next_run", "remote"}`."""
    rows = _json_list(section)
    if rows is None:
        return None
    jobs = []
    for row in rows:
        state = str(row.get("last-run-state") or "")
        jobs.append(
            {
                "id": str(row.get("id") or row.get("store") or ""),
                "store": str(row.get("store") or ""),
                "schedule": str(row.get("schedule") or row.get("gc-schedule") or ""),
                "last_state": state,
                "ok": None if not state else state.upper() == "OK",
                "last_run": _int(row.get("last-run-endtime")),
                "next_run": _int(row.get("next-run")),
                "remote": str(row.get("remote") or ""),
                "removed_bytes": _int(row.get("removed-bytes")),
                "pending_bytes": _int(row.get("pending-bytes")),
            }
        )
    jobs.sort(key=lambda j: (j["store"], j["id"]))
    return jobs


def _parse_groups(section: str) -> dict[str, list[dict[str, Any]]]:
    """`@@STORE name` then that store's `/groups` JSON, per datastore."""
    stores: dict[str, list[dict[str, Any]]] = {}
    current: str | None = None
    buffer: list[str] = []

    def flush() -> None:
        if current is None:
            return
        rows = _json_list("\n".join(buffer)) or []
        stores[current] = sorted(
            (
                {
                    "type": str(r.get("backup-type") or ""),
                    "id": str(r.get("backup-id") or ""),
                    "last_backup": _int(r.get("last-backup")),
                    "count": _int(r.get("backup-count")),
                    "comment": str(r.get("comment") or ""),
                }
                for r in rows
            ),
            key=lambda g: (g["type"], g["id"]),
        )

    for line in section.splitlines():
        if line.startswith("@@STORE "):
            flush()
            current = line[len("@@STORE ") :].strip()
            buffer = []
        else:
            buffer.append(line)
    flush()
    return stores


def parse_pbs(sections: dict[str, str]) -> tuple[str | None, dict[str, Any] | None]:
    """(version, data) of a Proxmox Backup Server from the `PBS_*`
    sections; (None, None) when it isn't one. data: `datastores` (usage,
    estimated full date), `gc`/`verify`/`sync`/`prune` jobs, recent
    `tasks` and backup `groups` per datastore."""
    version_text = sections.get("PBS_VERSION", "").strip()
    if not version_text:
        return None, None
    version = version_text.split("-", 1)[0] or version_text
    datastores = []
    for row in _json_list(sections.get("PBS_USAGE", "")) or []:
        total = _int(row.get("total"))
        used = _int(row.get("used"))
        datastores.append(
            {
                "name": str(row.get("store") or ""),
                "total_bytes": total,
                "used_bytes": used,
                "avail_bytes": _int(row.get("avail")),
                "used_percent": round(used / total * 100, 1)
                if total and used is not None
                else None,
                "full_at": _int(row.get("estimated-full-date")),
                "error": str(row.get("error") or ""),
            }
        )
    datastores.sort(key=lambda d: str(d["name"]))
    data = {
        "datastores": datastores,
        "gc": _job_rows(sections.get("PBS_GC", "")) or [],
        "verify": _job_rows(sections.get("PBS_VERIFY", "")) or [],
        "sync": _job_rows(sections.get("PBS_SYNC", "")) or [],
        "prune": _job_rows(sections.get("PBS_PRUNE", "")) or [],
        "tasks": _task_rows(
            sections.get("PBS_TASKS", ""), type_key="worker_type", id_key="worker_id"
        )
        or [],
        "groups": _parse_groups(sections.get("PBS_GROUPS", "")),
    }
    return version, data


def pbs_failures(data: dict[str, Any] | None) -> list[str]:
    """One line per PBS job whose last run failed and per failed task."""
    if not data:
        return []
    lines = [
        f"{kind} {job['id']}: {job['last_state']}"
        for kind in ("gc", "verify", "sync", "prune")
        for job in data.get(kind) or []
        if job.get("ok") is False
    ]
    lines += [
        f"{task['type']} {task['id']}: {task['status']}"
        for task in data.get("tasks") or []
        if task.get("ok") is False
    ]
    return lines


# Backup groups whose newest snapshot is older than this are flagged.
STALE_BACKUP_SECONDS = 2 * 86400


# --- Proxmox Mail Gateway -----------------------------------------------------------

_PMG_VERSION_RE = re.compile(r"pmg/(\d+(?:\.\d+)+)")

_STAT_KEYS = (
    "count",
    "count_in",
    "count_out",
    "spamcount_in",
    "spamcount_out",
    "viruscount_in",
    "viruscount_out",
    "bounces_in",
    "bounces_out",
    "rbl_rejects",
    "pregreet_rejects",
    "junk_in",
    "bytes_in",
    "bytes_out",
)


def _json_value(section: str) -> Any:
    text = section.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
        return None


def parse_pmg(sections: dict[str, str]) -> tuple[str | None, dict[str, Any] | None]:
    """(version, data) of a Proxmox Mail Gateway; (None, None) otherwise.
    data: `stats` (the last 24 h: mail in/out, spam, viruses, bounces, RBL
    and pregreet rejects), `queue` (Postfix message counts per queue) and
    `clamav` (signature databases with version and build time)."""
    match = _PMG_VERSION_RE.search(sections.get("PMG_VERSION", ""))
    if not match:
        return None, None
    stats_raw = _json_value(sections.get("PMG_STATS", ""))
    if isinstance(stats_raw, list):
        stats_raw = stats_raw[0] if stats_raw and isinstance(stats_raw[0], dict) else None
    stats = (
        {key: _int(stats_raw.get(key)) for key in _STAT_KEYS}
        if isinstance(stats_raw, dict)
        else None
    )
    queue: dict[str, int] | None = None
    queue_lines = sections.get("PMG_QUEUE", "").splitlines()
    if queue_lines and queue_lines[0].strip() == "@@OK":
        queue = {"active": 0, "deferred": 0, "hold": 0, "incoming": 0}
        for line in queue_lines[1:]:
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
                continue
            if isinstance(entry, dict) and entry.get("queue_name"):
                name = str(entry["queue_name"])
                queue[name] = queue.get(name, 0) + 1
    clamav_raw = _json_value(sections.get("PMG_CLAMAV", ""))
    clamav = [
        {
            "type": str(row.get("type") or ""),
            "version": str(row.get("version") or ""),
            "signatures": _int(row.get("nsigs")),
            "build_time": str(row.get("build_time") or ""),
        }
        for row in (clamav_raw if isinstance(clamav_raw, list) else [])
        if isinstance(row, dict)
    ]
    return match.group(1), {"stats": stats, "queue": queue, "clamav": clamav}


# The mail queue counts as backed up at this many deferred/held messages.
MAIL_QUEUE_WARN = 50


def mail_queue_backlog(data: dict[str, Any] | None) -> int:
    queue = (data or {}).get("queue") or {}
    return int(queue.get("deferred", 0)) + int(queue.get("hold", 0))


# --- Starting and stopping guests ------------------------------------------------

# `shutdown` asks the guest OS to power off (ACPI / the container's init);
# `stop` pulls the plug.
GUEST_ACTIONS = ("start", "shutdown", "reboot", "stop")
_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")


def find_guest(guests: list[dict[str, Any]] | None, vmid: int) -> dict[str, Any] | None:
    return next((g for g in guests or [] if g.get("vmid") == vmid), None)


def build_guest_action_command(guest: dict[str, Any], action: str) -> str:
    """`pvesh create /nodes/<node>/<qemu|lxc>/<vmid>/status/<action>` for a
    guest from the latest sample. Every part is checked against a strict
    pattern before it reaches the shell."""
    if action not in GUEST_ACTIONS:
        raise ValueError(f'"{action}" is not a guest action.')
    guest_type = str(guest.get("type") or "")
    node = str(guest.get("node") or "")
    vmid = guest.get("vmid")
    known_type = guest_type in ("qemu", "lxc") and isinstance(vmid, int)
    if not known_type or not _NODE_RE.fullmatch(node):
        raise ValueError("Unknown guest.")
    return f"sudo -n pvesh create /nodes/{node}/{guest_type}/{vmid}/status/{action} 2>&1"


def build_guest_notes_command(guest: dict[str, Any], notes: str) -> str:
    """`pvesh set /nodes/<node>/<type>/<vmid>/config --description <notes>`
    (an empty text deletes it). The notes are passed as one quoted word."""
    guest_type = str(guest.get("type") or "")
    node = str(guest.get("node") or "")
    vmid = guest.get("vmid")
    known_type = guest_type in ("qemu", "lxc") and isinstance(vmid, int)
    if not known_type or not _NODE_RE.fullmatch(node):
        raise ValueError("Unknown guest.")
    path = f"/nodes/{node}/{guest_type}/{vmid}/config"
    if not notes.strip():
        return f"sudo -n pvesh set {path} --delete description 2>&1"
    return f"sudo -n pvesh set {path} --description {shlex.quote(notes)} 2>&1"


def clean_notes(text: str) -> str:
    """Notes as Proxmox keeps them: Unix line ends, no NUL or other control
    characters but tab and newline, at most 8 KiB."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch in "\t\n" or ch.isprintable())
    return text.strip()[:_MAX_NOTES]


def build_guest_console_command(guest: dict[str, Any]) -> str:
    """The guest's console in the terminal: `pct enter` for a container (a
    root shell inside it), `qm terminal` for a VM (its serial console —
    the VM needs a `serial0: socket` port; Ctrl+O leaves)."""
    guest_type = str(guest.get("type") or "")
    vmid = guest.get("vmid")
    if guest_type not in ("qemu", "lxc") or not isinstance(vmid, int):
        raise ValueError("Unknown guest.")
    if guest_type == "lxc":
        return f"sudo -n pct enter {vmid}"
    return f"sudo -n qm terminal {vmid}"


# --- Guests deliberately left out of backups ---


def split_not_backed_up(
    backups: dict[str, Any] | None,
    exempt: list[int] | None,
    guests: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(guests no backup job covers that nobody signed off, the ones marked
    as deliberately not backed up). Only guests Proxmox still reports as
    uncovered appear in either list — an exempt VMID that has since been
    added to a job, or deleted, is in neither. Nor is a template (per
    `guests`): it holds no data of its own and is recreated, not restored."""
    exempt_ids = set(exempt or [])
    templates = {g.get("vmid") for g in guests or [] if g.get("template")}
    uncovered: list[dict[str, Any]] = []
    signed_off: list[dict[str, Any]] = []
    for guest in (backups or {}).get("not_backed_up") or []:
        if guest.get("vmid") in templates:
            continue
        (signed_off if guest.get("vmid") in exempt_ids else uncovered).append(guest)
    return uncovered, signed_off


# A failed task stays in Proxmox's own task log for weeks. Past this it is
# history, not something to act on.
FAILED_TASK_DAYS = 14


def recent_failed_tasks(
    tasks: list[dict[str, Any]] | None, now_epoch: int, days: int = FAILED_TASK_DAYS
) -> list[dict[str, Any]]:
    """The failed tasks that started within the last `days` days. A task
    with no start time is kept: better shown than silently dropped."""
    cutoff = now_epoch - days * 86400
    return [
        task
        for task in tasks or []
        if not isinstance(task.get("started_at"), int) or task["started_at"] >= cutoff
    ]


def with_backup_exempt(current: list[int] | None, vmids: list[int], *, exempt: bool) -> list[int]:
    """`current` with `vmids` added (or removed), sorted, no duplicates."""
    result = set(current or [])
    if exempt:
        result.update(vmids)
    else:
        result.difference_update(vmids)
    return sorted(result)
