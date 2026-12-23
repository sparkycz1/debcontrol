"""Live log viewing for a managed machine — the Logs tab. No persistence:
every view is a fresh, read-only SSH round trip (like the interactive
terminal, just non-interactive and scoped to one command), never stored
anywhere in this app's own DB.

Gated behind `Permission.ACTION_TERMINAL` (see `app.web.routes.machines`'s
`_machine_tabs`/the Logs routes), not the plain `machine.view` every other
read-only tab uses — reading journal/log-file content is a materially
different trust level than "here's the CPU count," even though it needs no
root: journal output routinely includes auth attempts, cron output, and
application errors that can carry secrets. Same tier as the interactive
terminal, which could already read any of this directly — see that
permission's own docstring in `app.db.models.role`.

The "view an arbitrary file" half is restricted to `LOG_FILE_ALLOWED_PATHS`
(`Settings.log_file_allowed_path_list`) — a UX/scope guardrail for an
admin who already has `action.terminal` (who could read the same file
directly in the terminal anyway), not a hard security boundary against
that account itself; see that setting's own docstring in
`app.core.config`.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from typing import Any

from app.core.config import get_settings
from app.db.models.machine import Machine
from app.ssh.client import open_connection
from app.ssh.shell import with_root_shim

DEFAULT_LINE_LIMIT = 200
MAX_LINE_LIMIT = 5000


# Docker's own rule for container names (`[a-zA-Z0-9][a-zA-Z0-9_.-]+`) —
# checked before a name ever reaches the machine, on top of quoting it.
_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}\Z")
DOCKER_NO_ACCESS_MARKER = "@@NOACCESS"
# Sets `$D` to a working docker invocation — plain `docker` for an account
# in the `docker` group, else `sudo -n <docker path>` when a sudoers rule
# allows exactly that binary (onboarding adds one when Docker is present) —
# or prints DOCKER_NO_ACCESS_MARKER and stops. Shared by every Docker
# command this app runs outside the monitoring sample (logs, container
# actions, image update checks).
DOCKER_ACCESS_PROBE = (
    "D=docker; "
    "if ! docker ps -q >/dev/null 2>&1; then "
    'DP="$(command -v docker)"; '
    'if [ -n "$DP" ] && sudo -n -l "$DP" >/dev/null 2>&1; then D="sudo -n $DP"; '
    f"else echo {DOCKER_NO_ACCESS_MARKER}; exit 0; fi; "
    "fi; "
)


class LogAccessError(Exception):
    """A requested file path isn't inside an allowed prefix — never sent to
    the machine at all."""


def is_path_allowed(path: str, allowed_prefixes: list[str]) -> bool:
    """True if `path` is an absolute path under one of `allowed_prefixes`
    (each already normalized with no trailing slash — see
    `Settings.log_file_allowed_path_list`). A `..` segment anywhere in the
    path is rejected outright, before the prefix check even runs — without
    that, a textually-prefixed-but-escaping path like
    "/var/log/../../etc/shadow" would pass a naive `startswith` check."""
    if not path.startswith("/"):
        return False
    if ".." in path.split("/") or "\0" in path:
        return False
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in allowed_prefixes)


# A download may ask for more than a page shows (`MAX_LINE_LIMIT`); the
# routes clamp what they show, the commands only this.
MAX_DOWNLOAD_LINES = 20_000


def _clamp_lines(lines: int) -> int:
    return max(1, min(lines, MAX_DOWNLOAD_LINES))


# The "level" filter of a file or a container's log: the same words the
# Logs tab colours lines by (`app.web.log_lines`), as whole words, any
# case. "warn" keeps warnings and errors.
LOG_LEVELS = ("error", "warn")
_ERROR_WORDS = (
    "error|err|fail|failed|failure|fatal|crit|critical|panic|emerg|alert|"
    "exception|traceback|denied|segfault"
)
_LEVEL_WORDS = {"error": _ERROR_WORDS, "warn": _ERROR_WORDS + "|warn|warning|deprecated"}


def normalize_level(level: str) -> str:
    value = level.strip().lower()
    return value if value in LOG_LEVELS else ""


def _level_filter(level: str, *, follow: bool = False) -> str:
    words = _LEVEL_WORDS.get(normalize_level(level))
    if not words:
        return ""
    buffered = "--line-buffered " if follow else ""
    return f" | grep {buffered}-iwE -- {shlex.quote(words)}"


# journalctl's own priority names, most to least severe; `-p <name>` shows
# that level and everything more severe.
JOURNAL_PRIORITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def normalize_priority(priority: str) -> str:
    """A known `JOURNAL_PRIORITIES` name, or "" (no priority filter)."""
    value = priority.strip().lower()
    return value if value in JOURNAL_PRIORITIES else ""


# A systemd unit name as `-u` accepts it (`nginx`, `nginx.service`,
# `getty@tty1.service`, `user@0.service`, `-.mount`, a glob like `ssh*`) —
# checked before it ever reaches the machine, on top of quoting it.
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:*\\-]{1,200}$")
# How many boots back the boot selector reaches (`-b 0` = this boot,
# `-b -1` = the one before, i.e. "what happened before the crash").
MAX_BOOT_OFFSET = 20


def normalize_unit(unit: str) -> str:
    """A plausible systemd unit name/glob, or "" (no unit filter)."""
    value = unit.strip()
    return value if _UNIT_RE.fullmatch(value) else ""


def normalize_boot(boot: str) -> str:
    """"0" (this boot) or "-1".."-20" (earlier boots), or "" (every boot the
    journal still has)."""
    value = boot.strip()
    try:
        offset = int(value)
    except ValueError:
        return ""
    return str(offset) if -MAX_BOOT_OFFSET <= offset <= 0 else ""


# Only the fields the Logs tab shows or the "hide debcontrol's own
# sessions" filter needs — a full `-o json` entry is several times larger.
JOURNAL_FIELDS = (
    "MESSAGE",
    "PRIORITY",
    "SYSLOG_IDENTIFIER",
    "_COMM",
    "_PID",
    "_HOSTNAME",
    "SESSION_ID",
    "LEADER",
    "UNIT",
    "USER_UNIT",
    "_SYSTEMD_UNIT",
    "_SYSTEMD_USER_UNIT",
    "_UID",
)
# First line of a structured journal read: this account's uid and the
# address it connected from (`$SSH_CONNECTION`'s first field), as the
# machine itself sees them — what `filter_own_sessions` matches against.
SELF_MARKER = "@@SELF"


def build_journal_command(
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    structured: bool = False,
) -> str:
    """`journalctl` — no root needed to read the system journal on a
    default Debian/Ubuntu install (the invoking user just needs to be in
    the `systemd-journal`/`adm` group, or the journal to be world-readable,
    both the common case). `-g`/`--since`/`--until` are journalctl's own
    filters, applied server-side rather than piping through `grep`
    ourselves — journalctl's `--since`/`--until` understand a much richer
    set of time expressions ("yesterday", "-1h", ...) than this app would
    otherwise have to parse. `unit` is `-u` (one service), `boot` is `-b`
    (0 = this boot, -1 = the previous one).

    `structured` asks for `-o json` (just `JOURNAL_FIELDS`) behind a
    `SELF_MARKER` line — parsed by `parse_journal_json` — so the Logs tab
    can color each entry by its real priority and hide debcontrol's own
    logins."""
    parts = ["journalctl", "--no-pager", "-n", str(_clamp_lines(lines))]
    if normalize_priority(priority):
        parts += ["-p", normalize_priority(priority)]
    if normalize_unit(unit):
        parts += ["-u", shlex.quote(normalize_unit(unit))]
    if normalize_boot(boot):
        parts += ["-b", normalize_boot(boot)]
    if search.strip():
        parts += ["-g", shlex.quote(search.strip())]
    if since.strip():
        parts += ["--since", shlex.quote(since.strip())]
    if until.strip():
        parts += ["--until", shlex.quote(until.strip())]
    if not structured:
        return " ".join(parts)
    # Said out loud: together with `--since`, older systemd versions count the
    # lines from the start of the period. `parse_journal_json` turns them back.
    parts += ["--reverse", "-o", "json", f"--output-fields={','.join(JOURNAL_FIELDS)}"]
    return f'echo "{SELF_MARKER} $(id -u) ${{SSH_CONNECTION%% *}}"; ' + " ".join(parts)


@dataclass(frozen=True)
class JournalEntry:
    """One journal entry, trimmed to what the Logs tab needs."""

    timestamp_us: int | None
    hostname: str
    identifier: str
    pid: str
    message: str
    # 0 (emerg) .. 7 (debug); None when the entry carries none.
    priority: int | None
    fields: dict[str, str]


def _field_text(value: Any) -> str:
    """journald's JSON: a string, a list of byte values (non-UTF-8 data) or
    a list of those (a field repeated in one entry)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        if all(isinstance(v, int) for v in value):
            return bytes(v & 0xFF for v in value).decode(errors="replace")
        return " ".join(_field_text(v) for v in value)
    return str(value)


def parse_journal_json(raw: str) -> tuple[list[JournalEntry], str | None, str | None]:
    """`(entries, own_uid, own_address)` from `build_journal_command(...,
    structured=True)`'s output, the oldest entry first. A line that isn't
    valid JSON is skipped — never fails the whole view."""
    entries: list[JournalEntry] = []
    own_uid: str | None = None
    own_address: str | None = None
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(SELF_MARKER):
            fields = line.split()
            own_uid = fields[1] if len(fields) > 1 else None
            own_address = fields[2] if len(fields) > 2 else None
            continue
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
            continue
        if not isinstance(data, dict):
            continue
        texts = {str(key): _field_text(value) for key, value in data.items()}
        priority_text = texts.get("PRIORITY", "")
        timestamp_text = texts.get("__REALTIME_TIMESTAMP", "")
        entries.append(
            JournalEntry(
                timestamp_us=int(timestamp_text) if timestamp_text.isdecimal() else None,
                hostname=texts.get("_HOSTNAME", ""),
                identifier=texts.get("SYSLOG_IDENTIFIER") or texts.get("_COMM", ""),
                pid=texts.get("_PID", ""),
                message=texts.get("MESSAGE", ""),
                priority=int(priority_text) if priority_text.isdecimal() else None,
                fields=texts,
            )
        )
    # They come newest first; entries of the same microsecond keep their order.
    entries.reverse()
    entries.sort(key=lambda entry: entry.timestamp_us or 0)
    return entries, own_uid, own_address


_SSHD_IDENTIFIERS = frozenset({"sshd", "sshd-session"})


def filter_own_sessions(
    entries: list[JournalEntry],
    *,
    own_uid: str | None,
    own_address: str | None,
    username: str,
) -> tuple[list[JournalEntry], int]:
    """Drop the journal lines debcontrol's own SSH logins cause —
    `(kept, hidden_count)`.

    Matched on journald's own structured fields, not on message text alone:

    - sshd lines of a connection *from debcontrol's own address* (as the
      machine sees it, `$SSH_CONNECTION`), and every other line of the same
      sshd process (its PAM "session opened/closed", the disconnect);
    - logind's "New session N" whose session leader (`LEADER`) is one of
      those sshd processes, then every line about that session
      (`SESSION_ID`) — logind's "Session N logged out", systemd's
      `session-N.scope`;
    - the SSH account's own user manager (`user@UID.service`,
      `user-runtime-dir@UID.service` and what runs inside it) starting and
      stopping — debcontrol's doing whenever it was that account's only
      session;
    - `sudo` run *by* a non-root SSH account (its scoped grants).

    Needs `own_address`; without it (no `$SSH_CONNECTION`) nothing is
    hidden rather than guessing."""
    if not own_address:
        return entries, 0
    own_pids: set[str] = set()
    for entry in entries:
        if entry.identifier in _SSHD_IDENTIFIERS and (
            f"from {own_address} " in f"{entry.message} "
            or f" {own_address} port " in entry.message
        ):
            own_pids.add(entry.pid)
    own_sessions = {
        entry.fields["SESSION_ID"]
        for entry in entries
        if entry.fields.get("SESSION_ID") and entry.fields.get("LEADER") in own_pids
    }
    scope_units = {f"session-{s}.scope" for s in own_sessions}
    own_units = (
        {f"user@{own_uid}.service", f"user-runtime-dir@{own_uid}.service"} if own_uid else set()
    )

    def is_own(entry: JournalEntry) -> bool:
        fields = entry.fields
        if entry.identifier in _SSHD_IDENTIFIERS and entry.pid in own_pids:
            return True
        if fields.get("SESSION_ID") and fields["SESSION_ID"] in own_sessions:
            return True
        units = {fields.get("UNIT", ""), fields.get("_SYSTEMD_UNIT", "")}
        if units & scope_units or units & own_units:
            return True
        if own_uid and fields.get("_SYSTEMD_USER_UNIT") and fields.get("_UID") == own_uid:
            return True
        if entry.identifier == "sudo" and username and username != "root":
            text = entry.message.strip()
            return text.startswith(f"{username} :") or f" by {username}(uid=" in text
        return False

    kept = [e for e in entries if not is_own(e)]
    return kept, len(entries) - len(kept)


def format_journal_entry(entry: JournalEntry, zone: tzinfo) -> str:
    """One entry the way `journalctl`'s default output prints it, with a
    full date: `2026-09-27 10:15:02 host ident[pid]: message`."""
    stamp = ""
    if entry.timestamp_us is not None:
        stamp = (
            datetime.fromtimestamp(entry.timestamp_us / 1_000_000, UTC)
            .astimezone(zone)
            .strftime("%Y-%m-%d %H:%M:%S")
        )
    source = f"{entry.identifier}[{entry.pid}]" if entry.pid else entry.identifier
    head = " ".join(part for part in (stamp, entry.hostname, f"{source}:") if part)
    return f"{head} {entry.message}"


def build_list_directory_command(path: str) -> str:
    """`ls -1p` — one name per line, with a trailing `/` on directories (and
    nothing appended to files) — enough for the Logs tab's "browse" picker to
    tell the two apart and build the next link, without an operator needing
    to already know a file's exact path. Restricted to
    `LOG_FILE_ALLOWED_PATHS` the same way `build_file_command` is — see
    `list_directory` below."""
    return f"ls -1p -- {shlex.quote(path)} 2>/dev/null"


def parse_directory_listing(raw: str) -> list[tuple[str, bool]]:
    """`(name, is_dir)` pairs from `build_list_directory_command`'s output,
    hidden (dotfile) entries dropped — a log directory's own hidden files
    are never useful to browse to."""
    entries: list[tuple[str, bool]] = []
    for line in raw.splitlines():
        name = line.strip()
        if not name or name.startswith("."):
            continue
        is_dir = name.endswith("/")
        entries.append((name[:-1] if is_dir else name, is_dir))
    return entries


def build_file_command(*, path: str, lines: int, search: str, level: str = "") -> str:
    """`tail`, or `grep | tail` when searching or filtering by level — the
    *last* N matches within an allowed file, not the first N, so a search
    against a huge log still returns its most recent hits rather than
    possibly nothing from years ago."""
    quoted_path = shlex.quote(path)
    clamped = _clamp_lines(lines)
    levels = _level_filter(level)
    if search.strip():
        quoted_search = shlex.quote(search.strip())
        return f"grep -F -- {quoted_search} {quoted_path} 2>/dev/null{levels} | tail -n {clamped}"
    if levels:
        return f"cat -- {quoted_path} 2>/dev/null{levels} | tail -n {clamped}"
    return f"tail -n {clamped} -- {quoted_path} 2>/dev/null"


async def view_journal(
    machine: Machine,
    secret: str | None,
    timeout_seconds: int,
    *,
    lines: int = DEFAULT_LINE_LIMIT,
    search: str = "",
    since: str = "",
    until: str = "",
    priority: str = "",
    unit: str = "",
    boot: str = "",
) -> tuple[list[JournalEntry], str | None, str | None]:
    """Connect to a machine and return the requested slice of its systemd
    journal the way `parse_journal_json` does — entries plus debcontrol's
    own uid/address on the machine. Requires a pinned host key."""
    command = build_journal_command(
        lines=lines,
        search=search,
        since=since,
        until=until,
        priority=priority,
        unit=unit,
        boot=boot,
        structured=True,
    )
    async with await open_connection(machine, secret, timeout_seconds) as conn:
        result = await conn.run(
            with_root_shim(command), check=False, timeout=timeout_seconds + 30
        )
    stdout = result.stdout or ""
    return parse_journal_json(stdout if isinstance(stdout, str) else stdout.decode())


async def view_file(
    machine: Machine,
    secret: str | None,
    timeout_seconds: int,
    *,
    path: str,
    lines: int = DEFAULT_LINE_LIMIT,
    search: str = "",
    level: str = "",
) -> str:
    """Connect to a machine and return the last N (optionally
    search-matching) lines of one allowed file. Requires a pinned host key.
    Raises `LogAccessError` — never reaching the machine at all — if `path`
    isn't inside `LOG_FILE_ALLOWED_PATHS`."""
    settings = get_settings()
    if not is_path_allowed(path, settings.log_file_allowed_path_list):
        raise LogAccessError(f'"{path}" is outside the allowed log paths.')

    command = build_file_command(path=path, lines=lines, search=search, level=level)
    async with await open_connection(machine, secret, timeout_seconds) as conn:
        result = await conn.run(
            with_root_shim(command), check=False, timeout=timeout_seconds + 30
        )
    stdout = result.stdout or ""
    return stdout if isinstance(stdout, str) else stdout.decode()


async def list_directory(
    machine: Machine,
    secret: str | None,
    timeout_seconds: int,
    *,
    path: str,
) -> list[tuple[str, bool]]:
    """Connect to a machine and return `(name, is_dir)` for each entry
    directly inside `path` — the Logs tab's "browse" picker, so an operator
    doesn't have to already know a file's exact name/path to view it. Same
    `LOG_FILE_ALLOWED_PATHS` restriction and `LogAccessError` as `view_file`.
    Requires a pinned host key."""
    settings = get_settings()
    if not is_path_allowed(path, settings.log_file_allowed_path_list):
        raise LogAccessError(f'"{path}" is outside the allowed log paths.')

    command = build_list_directory_command(path)
    async with await open_connection(machine, secret, timeout_seconds) as conn:
        result = await conn.run(
            with_root_shim(command), check=False, timeout=timeout_seconds + 30
        )
    stdout = result.stdout or ""
    return parse_directory_listing(stdout if isinstance(stdout, str) else stdout.decode())


def is_container_name_valid(name: str) -> bool:
    return bool(_CONTAINER_NAME_RE.match(name))


# A whole Compose project's logs are asked for as container "@<project>" —
# "@" is never part of a container name. Compose's own project-name rule.
STACK_PREFIX = "@"
_PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}\Z")


def stack_of(container: str) -> str | None:
    """The project of a "@<project>" log source, or None for a container."""
    if not container.startswith(STACK_PREFIX):
        return None
    project = container[len(STACK_PREFIX) :]
    if not _PROJECT_RE.match(project):
        raise LogAccessError(f'"{project}" is not a valid Compose project name.')
    return project


def _stack_containers(project: str, *, running: bool) -> str:
    """The names of the project's containers, one per line."""
    all_flag = "" if running else "-a "
    label = shlex.quote(f"label=com.docker.compose.project={project}")
    return f"$D ps {all_flag}--filter {label} --format '{{{{.Names}}}}'"


# `docker logs --timestamps` starts each line with a fixed-width RFC 3339
# time: put the container's name after it, so the merged lines sort by time
# and still say where they came from.
_NAME_AFTER_TIME = (
    'awk -v n="$c" \'{ t = $1; sub(/^[^ ]* ?/, ""); print t " " n " | " $0; fflush() }\''
)


def build_docker_logs_command(
    *, container: str, lines: int, search: str, since: str, until: str, level: str = ""
) -> str:
    """`docker logs --timestamps` for one container, stdout and stderr
    merged (a container's errors usually go to stderr). Same Docker access
    probe as the monitoring sample (`app.ssh.monitoring`): plain `docker`
    for an account in the `docker` group, else `sudo -n docker` when a
    sudoers rule allows exactly that binary, else `DOCKER_NO_ACCESS_MARKER`.
    Searching (or a level filter) reads the *whole* log and keeps the last
    N matches, same as `build_file_command`, rather than searching only the
    last N lines.

    "@<project>" merges the logs of every container of that Compose
    project (running or not), each line as "<time> <container> | <text>",
    sorted by time."""
    project = stack_of(container)
    if project is None and not is_container_name_valid(container):
        raise LogAccessError(f'"{container}" is not a valid container name.')
    clamped = _clamp_lines(lines)
    levels = _level_filter(level)
    filtered = bool(search.strip() or levels)
    options = ["--timestamps"]
    if since.strip():
        options += ["--since", shlex.quote(since.strip())]
    if until.strip():
        options += ["--until", shlex.quote(until.strip())]
    if not filtered:
        options += ["--tail", str(clamped)]
    if project is None:
        logs = f"$D logs {' '.join(options)} {shlex.quote(container)} 2>&1"
    else:
        logs = (
            f"{_stack_containers(project, running=False)} | while read -r c; do "
            f'$D logs {" ".join(options)} "$c" 2>&1 </dev/null | {_NAME_AFTER_TIME}; '
            "done | sort -s -k1,1"
        )
    if search.strip():
        logs += f" | grep -F -- {shlex.quote(search.strip())}"
    logs += levels
    if filtered or project is not None:
        logs += f" | tail -n {clamped}"
    return f"{DOCKER_ACCESS_PROBE}{logs}"


async def view_docker_logs(
    machine: Machine,
    secret: str | None,
    timeout_seconds: int,
    *,
    container: str,
    lines: int = DEFAULT_LINE_LIMIT,
    search: str = "",
    since: str = "",
    until: str = "",
    level: str = "",
) -> str:
    """Connect to a machine and return one container's recent log lines.
    Requires a pinned host key. Raises `LogAccessError` for an invalid
    container name (never sent to the machine) or when this account can't
    reach the Docker daemon."""
    command = build_docker_logs_command(
        container=container, lines=lines, search=search, since=since, until=until, level=level
    )
    async with await open_connection(machine, secret, timeout_seconds) as conn:
        result = await conn.run(
            with_root_shim(command), check=False, timeout=timeout_seconds + 30
        )
    stdout = result.stdout or ""
    output = stdout if isinstance(stdout, str) else stdout.decode()
    if output.strip() == DOCKER_NO_ACCESS_MARKER:
        raise LogAccessError(
            "This account can't reach the Docker daemon (add it to the docker group, "
            "or allow `sudo -n docker`)."
        )
    return output


# How much history a live-follow session starts with before streaming.
FOLLOW_INITIAL_LINES = 50


def build_follow_command(
    *,
    source: str,
    path: str,
    container: str,
    search: str,
    priority: str = "",
    unit: str = "",
    level: str = "",
) -> str:
    """The streaming (`-f`) variant of each Logs source, for the live-follow
    WebSocket (`app/web/routes/logs_ws.py`): `journalctl -f`, `tail -F`
    on an allowed file (follows rotation), or `docker logs -f`. A search
    term filters with `grep --line-buffered` so matches stream immediately
    rather than waiting for a pipe buffer to fill. Same validation as the
    one-shot commands: the path allowlist, Docker's container-name rule."""
    term = search.strip()
    grep = f" | grep --line-buffered -F -- {shlex.quote(term)}" if term else ""
    grep += _level_filter(level, follow=True)
    n = FOLLOW_INITIAL_LINES
    if source == "journal":
        options = f" -g {shlex.quote(term)}" if term else ""
        if normalize_priority(priority):
            options += f" -p {normalize_priority(priority)}"
        if normalize_unit(unit):
            options += f" -u {shlex.quote(normalize_unit(unit))}"
        return f"journalctl --no-pager -f -n {n}{options}"
    if source == "file":
        if not is_path_allowed(path, get_settings().log_file_allowed_path_list):
            raise LogAccessError(f'"{path}" is outside the allowed log paths.')
        return f"tail -n {n} -F -- {shlex.quote(path)} 2>&1{grep}"
    if source == "docker":
        project = stack_of(container)
        if project is not None:
            # One `docker logs -f` per running container, side by side.
            return (
                f"{DOCKER_ACCESS_PROBE}"
                f"{_stack_containers(project, running=True)} | {{ while read -r c; do "
                f'( $D logs -f --tail {n} --timestamps "$c" 2>&1 </dev/null '
                f"| {_NAME_AFTER_TIME} ) & "
                f"done; wait; }}{grep}"
            )
        if not is_container_name_valid(container):
            raise LogAccessError(f'"{container}" is not a valid container name.')
        return (
            f"{DOCKER_ACCESS_PROBE}"
            f"$D logs -f --tail {n} --timestamps {shlex.quote(container)} 2>&1{grep}"
        )
    raise LogAccessError(f'Unknown log source "{source}".')
