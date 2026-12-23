"""sshd's journal lines into logins and failed attempts (pure; the lines
come from `app.ssh.access`).

A login is an `Accepted ...` line. Failed attempts are counted per source
address: every `Failed ...` line, and one for a connection that named an
account and went away without any (`Invalid user ...`, `Connection closed
by authenticating user ...` — all a server without password logins writes
about a guess). The address is taken from the end of the line: the account
name before it is the caller's own text.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

_LINE = re.compile(r"(\d{9,11}\.\d{1,6}) \S+ sshd[a-z-]*\[(\d+)\]: (.*)")
_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: (.*))?")
_FAILED = re.compile(
    r"Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2)?(?::.*)?"
)
_INVALID = re.compile(r"Invalid user (.*) from (\S+)(?: port \d+)?")
_CLOSED = re.compile(
    r"Connection (?:closed|reset) by (?:authenticating|invalid) user (.*) (\S+) port \d+"
    r"(?: \[preauth\])?"
)
_FINGERPRINT = re.compile(r"\bSHA256:[A-Za-z0-9+/]{43}")

MAX_NAME = 64
_NEVER = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Login:
    at: datetime
    username: str
    address: str
    method: str
    key_fingerprint: str | None


@dataclass
class Failures:
    """The failed attempts from one address."""

    address: str
    count: int = 0
    last_at: datetime = _NEVER
    usernames: Counter[str] = field(default_factory=Counter)


@dataclass(frozen=True)
class SshdLog:
    logins: list[Login]
    failures: list[Failures]
    # The newest line's time (Unix), None without any.
    until: float | None


def _address(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.partition("%")[0]))
    except ValueError:
        return None


def network_of(address: str) -> str:
    """What counts as "the same address": an IPv4 address itself, an IPv6
    address's /64 (a device changes the rest by itself every day)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address[:64]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def parse(lines: list[str], after: float = 0.0) -> SshdLog:
    """The lines newer than `after` (Unix time)."""
    logins: list[Login] = []
    failures: dict[str, Failures] = {}
    until: float | None = None
    failed_pids: set[str] = set()
    # pid -> what it said without a "Failed" line of its own.
    guesses: dict[str, tuple[datetime, str, str]] = {}

    def add(when: datetime, user: str, address: str) -> None:
        entry = failures.setdefault(address, Failures(address))
        entry.count += 1
        entry.last_at = max(entry.last_at, when)
        entry.usernames[user[:MAX_NAME]] += 1

    for line in lines:
        match = _LINE.fullmatch(line)
        if match is None:
            continue
        stamp = float(match[1])
        if stamp <= after:
            continue
        until = stamp if until is None else max(until, stamp)
        when, pid, text = datetime.fromtimestamp(stamp, UTC), match[2], match[3]
        if found := _ACCEPTED.fullmatch(text):
            address = _address(found[3])
            if address is not None:
                key = _FINGERPRINT.search(found[4] or "")
                logins.append(
                    Login(when, found[2][:MAX_NAME], address, found[1][:32], key and key[0])
                )
        elif found := _FAILED.fullmatch(text):
            address = _address(found[3])
            # "none" is the client asking which methods there are.
            if address is not None and found[1] != "none":
                failed_pids.add(pid)
                add(when, found[2], address)
        elif found := (_INVALID.fullmatch(text) or _CLOSED.fullmatch(text)):
            address = _address(found[2])
            if address is not None:
                guesses.setdefault(pid, (when, found[1], address))
    for pid, (when, user, address) in guesses.items():
        if pid not in failed_pids:
            add(when, user, address)
    return SshdLog(
        logins=logins,
        failures=sorted(failures.values(), key=lambda f: -f.count),
        until=until,
    )
