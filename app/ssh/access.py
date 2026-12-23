"""Who gets onto a machine and what runs there on a schedule, read in one
SSH round trip (`app.tasks.access`):

- `LOGINS` — sshd's own lines from the journal (`app.ssh.logins`),
- `USERS`, `GROUP`, `STATUS`, `KEYS`, `SUDOERS` — accounts, their SSH
  keys and who may use sudo (`app.ssh.accounts`),
- `TIMERS`, `CRON`, `CRONTABS`, `CRONLOG` — systemd timers and cron jobs
  (`app.ssh.timers`).

Everything is read-only. As root (or an account that may read it all) the
plain commands are enough. The scoped `debcontrol` account needs the grants
from `sudo_grants`: each one is a full command line without a wildcard, so
sudo allows exactly these reads and nothing else of `find`, `journalctl` or
`passwd`. A machine set up before 0.167.0 lacks them; the sections then say
so (`@@NOACCESS@@`) instead of passing for "nothing there".

The journal is read over a fixed window (the grant's arguments can't
change), and only what is newer than the last reading leaves the machine.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

from app.ssh.shell import with_root_shim

NO_ACCESS = "@@NOACCESS@@"
READ_OK = "@@OK@@"

# How far back each journal reading goes; what is older than the last
# reading is dropped on the machine.
LOGIN_WINDOW = timedelta(days=1)
CRON_WINDOW = timedelta(days=2)
# Enough for a guessing spree not to push a real login out of a reading.
MAX_LINES = 20000

# `_UID=0`: only lines root wrote. Any local account can write to the
# journal under the name "sshd".
SSHD_JOURNAL_ARGS = (
    "--no-pager -q -o short-unix -t sshd -t sshd-session -t sshd-auth _UID=0 --since -1d -n 20000"
)
CRON_JOURNAL_ARGS = (
    "--no-pager -q -o short-unix -t CRON -t cron -t crond --since -2d -n 20000"
)
KEYS_FIND_ARGS = (
    "/root /home /srv /opt /etc/pve/priv/authorized_keys -maxdepth 3 "
    "-name authorized_keys -type f -size -256k -exec grep -H . {} +"
)
SUDOERS_FIND_ARGS = "/etc/sudoers /etc/sudoers.d -type f -exec grep -h . {} +"
CRONTABS_FIND_ARGS = "/var/spool/cron -type f -size -256k -exec grep -H . {} +"
STATUS_ARGS = "-S -a"  # Arguments of the `passwd` command.


def _escaped(args: str) -> str:
    """`args` as sudoers wants them: `,`, `:`, `=` and `\\` escaped."""
    return re.sub(r"([,:=\\])", r"\\\1", args)


def sudo_grants() -> tuple[str, ...]:
    """The lines a scoped account's sudoers entry needs."""
    return tuple(
        f"/usr/bin/{command} {_escaped(args)}"
        for command, args in (
            ("journalctl", SSHD_JOURNAL_ARGS),
            ("journalctl", CRON_JOURNAL_ARGS),
            ("find", KEYS_FIND_ARGS),
            ("find", SUDOERS_FIND_ARGS),
            ("find", CRONTABS_FIND_ARGS),
            ("passwd", STATUS_ARGS),
        )
    )


# `_dc_priv <command line>`: with sudo where that exact line is allowed
# (as root the shim makes sudo a no-op), else not at all — status 97.
_PRIV = (
    '_dc_priv() { if [ "$(id -u)" = 0 ]; then "$@"; '
    'elif sudo -n -l "$@" >/dev/null 2>&1; then sudo -n "$@"; else return 97; fi; }; '
)
# Members of these groups read the whole journal without root.
_JOURNAL_GROUPS = "id -nG 2>/dev/null | tr ' ' '\\n' | grep -qxE 'adm|systemd-journal|wheel'"


def _journal(args: str, since: float, keep: str) -> str:
    """A shell snippet: the journal lines newer than `since` (Unix time)
    that match `keep`, then `READ_OK` — or `NO_ACCESS`."""
    return (
        "if ! command -v journalctl >/dev/null 2>&1; then :; "
        f'elif [ "$(id -u)" = 0 ] || sudo -n -l journalctl {args} >/dev/null 2>&1; then '
        f"_dc_priv journalctl {args} 2>/dev/null | _dc_new {since:.6f} {keep}; echo {READ_OK}; "
        f"elif {_JOURNAL_GROUPS}; then "
        f"journalctl {args} 2>/dev/null | _dc_new {since:.6f} {keep}; echo {READ_OK}; "
        f"else echo {NO_ACCESS}; fi; "
    )


def build_command(*, logins_since: float = 0.0, cron_since: float = 0.0) -> str:
    sshd = (
        "'\\]: (Accepted|Failed|Invalid user"
        "|Connection (closed|reset) by (authenticating|invalid))'"
    )
    cron = "'\\]: \\('"
    return with_root_shim(
        "export LC_ALL=C; set -f; "
        + _PRIV
        + '_dc_new() { awk -v s="$1" \'$1 + 0 > s + 0\' | grep -E "$2" '
        + f"| cut -c1-600 | tail -n {MAX_LINES}; }}; "
        "echo ===CLOCK===; "
        'echo "now $(date +%s)"; '
        "echo \"boot $(awk '/^btime/{print $2}' /proc/stat 2>/dev/null)\"; "
        'echo "zone $(readlink /etc/localtime 2>/dev/null)"; '
        'echo "offset $(date +%z)"; '
        'echo "self ${SSH_CONNECTION%% *}"; '
        "echo ===LOGINS===; "
        + _journal(SSHD_JOURNAL_ARGS, logins_since, sshd)
        + "echo ===USERS===; cat /etc/passwd 2>/dev/null; "
        "echo ===GROUP===; cat /etc/group 2>/dev/null; "
        f"echo ===STATUS===; _dc_priv passwd {STATUS_ARGS} 2>/dev/null; "
        "echo ===KEYS===; "
        # What the account itself can read (as root: every account's own
        # file, wherever its home is, following links as sshd does).
        "cut -d: -f6 /etc/passwd | sort -u | while IFS= read -r h; do "
        'f="$h/.ssh/authorized_keys"; '
        '[ -f "$f" ] && [ -r "$f" ] && grep -H . "$f" 2>/dev/null | head -n 1000; done; '
        f'if [ "$(id -u)" = 0 ]; then echo {READ_OK}; '
        f"elif sudo -n -l find {KEYS_FIND_ARGS} >/dev/null 2>&1; then "
        f"sudo -n find {KEYS_FIND_ARGS} 2>/dev/null; echo {READ_OK}; "
        f"else echo {NO_ACCESS}; fi; "
        "echo ===SUDOERS===; "
        f"_dc_priv find {SUDOERS_FIND_ARGS} 2>/dev/null; "
        f"[ $? = 97 ] && echo {NO_ACCESS} || echo {READ_OK}; "
        "echo ===TIMERS===; "
        "if command -v systemctl >/dev/null 2>&1; then "
        "TZ=UTC systemctl show '*.timer' -p Id,Description,Unit,ActiveState,UnitFileState,"
        "ConditionResult,NextElapseUSecRealtime,LastTriggerUSec,TimersCalendar,TimersMonotonic "
        "2>/dev/null; "
        "echo ===TIMERUNITS===; "
        "U=$(systemctl show '*.timer' -p Unit 2>/dev/null | sed -n 's/^Unit=//p' | sort -u); "
        '[ -n "$U" ] && TZ=UTC systemctl show -p Id,Result,ActiveState,ExecMainStatus,'
        "ExecMainStartTimestamp,ExecMainExitTimestamp -- $U 2>/dev/null; "
        "fi; "
        "echo ===CRON===; set +f; "
        "for f in /etc/crontab /etc/cron.d/*; do "
        '[ -f "$f" ] && [ -r "$f" ] && grep -H . "$f" 2>/dev/null | head -n 500; done; '
        "for p in hourly daily weekly monthly; do for f in /etc/cron.$p/*; do "
        '[ -x "$f" ] && [ -f "$f" ] && echo "@@SCRIPT@@ $p $f"; done; done; set -f; '
        "echo ===CRONTABS===; "
        "if [ ! -d /var/spool/cron ]; then "
        f"echo {READ_OK}; else _dc_priv find {CRONTABS_FIND_ARGS} 2>/dev/null; "
        f"if [ $? = 97 ]; then crontab -l 2>/dev/null | sed \"s|^|@@OWN@@$(id -un):|\"; "
        f"echo {NO_ACCESS}; else echo {READ_OK}; fi; fi; "
        "echo ===CRONLOG===; "
        + _journal(CRON_JOURNAL_ARGS, cron_since, cron)
        + "true"
    )


SECTIONS = (
    "CLOCK", "LOGINS", "USERS", "GROUP", "STATUS", "KEYS", "SUDOERS",
    "TIMERS", "TIMERUNITS", "CRON", "CRONTABS", "CRONLOG",
)
_HEADERS = {f"==={name}===": name for name in SECTIONS}


def split_sections(output: str) -> dict[str, list[str]]:
    """The output's lines by section. A header counts only in its order, so
    a line of some file that looks like one can't open a section again."""
    found: dict[str, list[str]] = {name: [] for name in SECTIONS}
    current: str | None = None
    position = -1
    for line in output.splitlines():
        name = _HEADERS.get(line)
        if name is not None and SECTIONS.index(name) > position:
            current, position = name, SECTIONS.index(name)
        elif current is not None:
            found[current].append(line)
    return found


def readable(lines: list[str]) -> bool | None:
    """True: read. False: not allowed to. None: it isn't there (no
    journal), or the output was cut off."""
    if NO_ACCESS in lines:
        return False
    return True if READ_OK in lines else None


class Clock:
    """The machine's own time, its zone, when it booted, and the address
    debcontrol connects to it from."""

    def __init__(self, lines: list[str]) -> None:
        values = dict(line.partition(" ")[::2] for line in lines)
        self.now = _unix(values.get("now")) or datetime.now(UTC)
        self.boot = _unix(values.get("boot"))
        self.own_address = values.get("self") or None
        self.zone: tzinfo = _zone(values.get("zone") or "", values.get("offset") or "")


def _unix(text: str | None) -> datetime | None:
    return datetime.fromtimestamp(int(text), UTC) if text and text.isdecimal() else None


def _zone(link: str, offset: str) -> tzinfo:
    _before, found, name = link.partition("zoneinfo/")
    if found and name:
        try:
            return ZoneInfo(name)
        except (KeyError, ValueError, OSError):
            pass  # A zone this server doesn't know: its offset has to do.
    match = re.fullmatch(r"([+-])(\d\d)(\d\d)", offset)
    if match is None:
        return UTC
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    try:
        return timezone(-delta if match[1] == "-" else delta)
    except ValueError:
        return UTC
