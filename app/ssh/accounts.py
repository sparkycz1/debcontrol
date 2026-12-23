"""Accounts of a machine, the SSH keys that open them and who may use sudo
(pure parsing of what `app.ssh.access` read), and the script that takes
one key out of `authorized_keys`.

An account is listed when a person can sign in to it (uid 0 or 1000 and
up, with a real shell) or when it has an SSH key. sudo is "full" for root,
members of sudo/wheel/admin and a sudoers line that allows ALL, "limited"
for any other sudoers line.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import shlex
from dataclasses import dataclass
from typing import Any

from app.ssh.access import NO_ACCESS, READ_OK, readable

_KEY_TYPE = re.compile(
    r"(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)"
)
_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_NO_LOGIN_SHELLS = ("nologin", "false", "sync")
_ADMIN_GROUPS = ("sudo", "wheel", "admin")
_USERNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?")
_PVE_KEYS = "/etc/pve/priv/authorized_keys"
MAX_KEYS = 2000
MAX_ACCOUNTS = 1000


@dataclass(frozen=True)
class Key:
    kind: str
    blob: str
    fingerprint: str
    comment: str
    options: bool
    authority: bool


def _split_options(line: str) -> list[str]:
    """`line` at blanks outside double quotes, three times at most: the
    options field may hold blanks inside quotes."""
    parts: list[str] = []
    current = ""
    quoted = False
    for index, char in enumerate(line):
        if char == '"' and (index == 0 or line[index - 1] != "\\"):
            quoted = not quoted
        if char in " \t" and not quoted:
            if current:
                parts.append(current)
                current = ""
                if len(parts) == 3:
                    return [*parts, line[index:].strip()]
        else:
            current += char
    if current:
        parts.append(current)
    return parts


def parse_key(line: str) -> Key | None:
    """One line of `authorized_keys`, None for anything that isn't a key."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = _split_options(line)
    options = ""
    if not _KEY_TYPE.fullmatch(parts[0]):
        options = parts[0]
        parts = parts[1:]
    if len(parts) < 2 or not _KEY_TYPE.fullmatch(parts[0]) or not _BLOB.fullmatch(parts[1]):
        return None
    try:
        raw = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        return None
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return Key(
        kind=parts[0],
        blob=parts[1],
        fingerprint=f"SHA256:{digest}",
        comment=" ".join(parts[2:])[:200],
        options=bool(options),
        authority="cert-authority" in options.lower().split(","),
    )


def _passwd(lines: list[str]) -> list[tuple[str, int, str, str]]:
    rows = []
    for line in lines:
        fields = line.split(":")
        if len(fields) == 7 and fields[2].isdecimal():
            rows.append((fields[0], int(fields[2]), fields[5].rstrip("/") or "/", fields[6]))
    return rows


def _groups(lines: list[str]) -> dict[str, tuple[str, set[str]]]:
    groups = {}
    for line in lines:
        fields = line.split(":")
        if len(fields) == 4:
            groups[fields[0]] = (fields[2], {m for m in fields[3].split(",") if m})
    return groups


def _sudo_rules(lines: list[str]) -> dict[str, str]:
    """`{"name" or "%group": "full" | "limited"}` from sudoers lines."""
    rules: dict[str, str] = {}
    joined = "\n".join(lines).replace("\\\n", " ")
    for line in joined.splitlines():
        line = line.strip()
        if not line or line[0] in "#@" or "=" not in line:
            continue
        who, _blank, rest = line.partition(" ")
        if who.startswith("Defaults") or who.endswith("_Alias"):
            continue
        # "ALL=(ALL:ALL) NOPASSWD: ALL": what comes after the run-as and
        # the tags is the list of commands.
        commands = re.sub(r"^[^=]*=\s*(?:\([^)]*\)\s*)?(?:[A-Z_]+:\s*)*", "", rest)
        full = any(part.strip() == "ALL" for part in commands.split(","))
        for name in who.split(","):
            if full or name not in rules:
                rules[name] = "full" if full else "limited"
    return rules


_PASSWORD_STATES = {"P": "set", "PS": "set", "L": "locked", "LK": "locked", "NP": "none"}


def parse(sections: dict[str, list[str]]) -> tuple[list[dict[str, Any]], bool]:
    """`(accounts, complete)`: `complete` is False when other accounts'
    keys or the sudoers files could not be read."""
    users = _passwd(sections["PASSWD"])
    groups = _groups(sections["GROUP"])
    rules = _sudo_rules(
        [line for line in sections["SUDOERS"] if line not in (NO_ACCESS, READ_OK)]
    )
    passwords = {}
    for line in sections["PASSWORDS"]:
        fields = line.split()
        if len(fields) >= 2 and fields[1] in _PASSWORD_STATES:
            passwords[fields[0]] = _PASSWORD_STATES[fields[1]]

    by_file: dict[str, dict[str, Key]] = {}
    for line in sections["KEYS"][: MAX_KEYS * 4]:
        path, found, text = line.partition("/authorized_keys:")
        key = parse_key(text) if found else None
        if key is not None:
            by_file.setdefault(f"{path}/authorized_keys", {})[key.blob] = key

    accounts: list[dict[str, Any]] = []
    for name, uid, home, shell in users:
        keys = dict(by_file.get(f"{home.rstrip('/')}/.ssh/authorized_keys", {}))
        if uid == 0:
            keys |= by_file.get(_PVE_KEYS, {})
        person = (uid == 0 or 1000 <= uid <= 65533) and not shell.endswith(_NO_LOGIN_SHELLS)
        if not person and not keys:
            continue
        if not _USERNAME.fullmatch(name) or len(accounts) >= MAX_ACCOUNTS:
            continue
        member_of = {g for g, (_gid, members) in groups.items() if name in members}
        levels = {rules[f"%{g}"] for g in member_of if f"%{g}" in rules}
        levels |= {rules[who] for who in (name, "ALL") if who in rules}
        by_group = bool(member_of & set(_ADMIN_GROUPS))
        full = uid == 0 or by_group or "full" in levels
        accounts.append(
            {
                "name": name,
                "uid": uid,
                "home": home,
                "login": person,
                "sudo": "full" if full else ("limited" if levels else None),
                # The admin group gives it, not a line of its own.
                "sudo_group": by_group,
                "password": passwords.get(name),
                "keys": [
                    {
                        "type": key.kind,
                        "blob": key.blob,
                        "fingerprint": key.fingerprint,
                        "comment": key.comment,
                        "options": key.options,
                        "authority": key.authority,
                    }
                    for key in list(keys.values())[:MAX_KEYS]
                ],
            }
        )
    complete = readable(sections["KEYS"]) is True and readable(sections["SUDOERS"]) is True
    return accounts, complete


# --- Taking a key out --------------------------------------------------------

REMOVED = "removed"
_RESULTS = {
    "0": REMOVED,
    "3": "not_there",
    "4": "no_access",
    "5": "write_failed",
}
_RESULT_PREFIX = "@@KEY@@"

# Runs as the account whose file it is, so a home directory full of links
# can lead it only to what that account may write anyway. The new content
# is complete before it takes the file's place; a linked file (Proxmox VE's
# /root/.ssh/authorized_keys) is written through the link.
_EDIT = r"""
f=$1; k=$2
[ -f "$f" ] || exit 3
[ -r "$f" ] || exit 4
has() { awk -v k="$k" '{ for (i = 1; i <= NF; i++) if ($i == k) h = 1 } END { exit !h }' "$f"; }
has || exit 3
umask 077
n=$(mktemp "$f.XXXXXX") || exit 5
awk -v k="$k" '{ for (i = 1; i <= NF; i++) if ($i == k) next; print }' "$f" > "$n" \
  || { rm -f "$n"; exit 5; }
if [ -L "$f" ]; then
  cat "$n" > "$f"; r=$?; rm -f "$n"; [ $r = 0 ] || exit 5
else
  chmod --reference="$f" "$n" 2>/dev/null
  chown --reference="$f" "$n" 2>/dev/null
  mv -f "$n" "$f" || { rm -f "$n"; exit 5; }
fi
has && exit 5
exit 0
"""


def build_remove_command(blob: str, places: list[tuple[str, str]]) -> str:
    """Take the key `blob` out of the `authorized_keys` of every
    `(account, home)` in `places`. Prints one `@@KEY@@ <account> <status>`
    line for each. Raises ValueError for anything that isn't a key, an
    account name or an absolute path."""
    if not _BLOB.fullmatch(blob):
        raise ValueError("not an SSH public key")
    steps = []
    for user, home in places:
        if not _USERNAME.fullmatch(user) or not home.startswith("/") or "\n" in home:
            raise ValueError("not an account")
        path = f"{home.rstrip('/')}/.ssh/authorized_keys"
        who, edit = shlex.quote(user), shlex.quote(_EDIT)
        args = f"sh -c {edit} sh {shlex.quote(path)} {blob}"
        steps.append(
            f'if [ "$(id -un)" = {who} ]; then {args}; '
            f'elif [ "$(id -u)" = 0 ]; then runuser -u {who} -- {args}; '
            f'else (exit 4); fi; echo "{_RESULT_PREFIX} {user} $?"; '
        )
    script = shlex.quote("cd /; " + "".join(steps))
    return (
        'if [ "$(id -u)" != 0 ] && sudo -n -l /bin/sh >/dev/null 2>&1; '
        f"then sudo -n /bin/sh -c {script}; else /bin/sh -c {script}; fi"
    )


def parse_remove_output(output: str) -> dict[str, str]:
    """`{account: "removed" | "not_there" | "no_access" | "write_failed"}`."""
    results = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == _RESULT_PREFIX:
            results[fields[1]] = _RESULTS.get(fields[2], "write_failed")
    return results
