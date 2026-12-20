"""debcontrol as an SSH certificate authority (optional, 0.158.0+).

Instead of trusting debcontrol's public key in `authorized_keys`, a machine
can trust debcontrol's CA (`TrustedUserCAKeys`). debcontrol then signs a
user certificate for its own identity key on every connection
(`issue`): valid for a few minutes, for exactly the machine's account
(the principal), with port, agent and X11 forwarding and `~/.ssh/rc` off.
A new machine needs the CA's public key once instead of a key per
account, and the key ID names debcontrol and the machine in the machine's
own `sshd` log.

The CA key pair lives next to the identity (`SSHIdentity.ca_*`), the
private half encrypted like every other secret. A worker loads it into
memory when it resolves a certificate machine's credential
(`app.ssh.credentials`, `remember`); `app.ssh.client` signs from there.
Host keys stay pinned as before — this is about how debcontrol signs in,
not about how it recognises the machine.

`setup_script` is what "Switch to certificates" runs on a machine
(through `sudo`): it writes the CA key to `CA_PATH`, makes `sshd` trust it
(a drop-in when `sshd_config` includes `sshd_config.d`, otherwise a line at
the top of `sshd_config`), validates with `sshd -t` and puts everything
back if that fails, then reloads `sshd`. A machine whose `sshd` already
trusts another CA file is left alone (`@@OTHER_CA`).
"""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import asyncssh
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decrypt_secret, encrypt_secret
from app.db.models.ssh_identity import SSHIdentity
from app.ssh.exceptions import SSHConnectionError

_KEY_ALGORITHM = "ssh-ed25519"
CA_PATH = "/etc/ssh/debcontrol_user_ca.pub"
DROPIN_PATH = "/etc/ssh/sshd_config.d/50-debcontrol-user-ca.conf"
# Generous both ways: a machine's clock may be a few minutes off, and the
# certificate only has to be valid while signing in.
VALID_BEFORE_SECONDS = 5 * 60
VALID_AFTER_SKEW_SECONDS = 5 * 60


@dataclass
class _Loaded:
    fingerprint: str
    key: asyncssh.SSHKey


# The CA's private key, decrypted, in this process only (see `remember`).
_loaded: _Loaded | None = None


def _generate() -> tuple[str, bytes, str]:
    key = asyncssh.generate_private_key(_KEY_ALGORITHM, comment="debcontrol user CA")
    public_line = key.export_public_key().decode("ascii").strip()
    private_pem = key.export_private_key().decode("ascii")
    return public_line, encrypt_secret(private_pem), key.get_fingerprint("sha256")


def create(identity: SSHIdentity) -> None:
    """Give `identity` a CA (the caller commits). Refused when one exists:
    replacing it would lock out every machine that trusts the old one."""
    if identity.ca_public_key:
        raise ValueError("A certificate authority already exists.")
    public_line, private_encrypted, fingerprint = _generate()
    identity.ca_public_key = public_line
    identity.ca_private_key_encrypted = private_encrypted
    identity.ca_fingerprint = fingerprint
    identity.ca_created_at = datetime.now(UTC)


def remove(identity: SSHIdentity) -> None:
    """Forget the CA (the caller commits, and checks no machine uses it)."""
    global _loaded
    identity.ca_public_key = None
    identity.ca_private_key_encrypted = None
    identity.ca_fingerprint = None
    identity.ca_created_at = None
    _loaded = None


def remember(identity: SSHIdentity) -> bool:
    """Load the CA's private key into this process for `issue`; False when
    there is no CA. Decrypts again only when the CA changed."""
    global _loaded
    if not identity.ca_private_key_encrypted or not identity.ca_fingerprint:
        _loaded = None
        return False
    if _loaded is None or _loaded.fingerprint != identity.ca_fingerprint:
        pem = decrypt_secret(identity.ca_private_key_encrypted)
        _loaded = _Loaded(identity.ca_fingerprint, asyncssh.import_private_key(pem))
    return True


def forget() -> None:
    """Drop the loaded CA key (tests, and after the CA is removed)."""
    global _loaded
    _loaded = None


def issue(
    user_key: asyncssh.SSHKey, principal: str, key_id: str, *, now: float | None = None
) -> asyncssh.SSHCertificate:
    """A user certificate for `user_key`, signed by the loaded CA."""
    if _loaded is None:
        raise SSHConnectionError(
            "This machine signs in with a certificate, but debcontrol's certificate "
            "authority is not available."
        )
    moment = int(now if now is not None else time.time())
    return _loaded.key.generate_user_certificate(
        user_key,
        key_id[:200],
        principals=[principal],
        valid_after=moment - VALID_AFTER_SKEW_SECONDS,
        valid_before=moment + VALID_BEFORE_SECONDS,
        permit_x11_forwarding=False,
        permit_agent_forwarding=False,
        permit_port_forwarding=False,
        permit_pty=True,
        permit_user_rc=False,
    )


async def identity_with_ca(db: AsyncSession) -> SSHIdentity | None:
    """The identity row, when it has a CA."""
    from app.ssh.identity import get_or_create_identity

    identity = await get_or_create_identity(db)
    return identity if identity.ca_public_key else None


def setup_script(ca_public_key: str) -> str:
    """The shell script that makes a machine's `sshd` trust the CA (module
    docstring), to run as root. Prints `@@OK`, `@@OTHER_CA <file>` or
    `@@INVALID`. Shown as is for setting a machine up by hand."""
    return f"""set -e
CA={shlex.quote(CA_PATH)}
DROPIN={shlex.quote(DROPIN_PATH)}
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
current="$("$SSHD" -T 2>/dev/null | awk 'tolower($1)=="trustedusercakeys" {{print $2}}')"
if [ -n "$current" ] && [ "$current" != none ] && [ "$current" != "$CA" ]; then
  echo "@@OTHER_CA $current"; exit 3
fi
printf '%s\\n' {shlex.quote(ca_public_key)} > "$CA.tmp"
chmod 644 "$CA.tmp"
mv "$CA.tmp" "$CA"
if [ "$current" != "$CA" ]; then
  if [ -d /etc/ssh/sshd_config.d ] && \
grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config; then
    printf 'TrustedUserCAKeys %s\\n' "$CA" > "$DROPIN"
    chmod 644 "$DROPIN"
    added=dropin
  else
    cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.debcontrol-bak
    {{ printf '# Added by debcontrol\\nTrustedUserCAKeys %s\\n' "$CA"; \
cat /etc/ssh/sshd_config.debcontrol-bak; }} > /etc/ssh/sshd_config.debcontrol-new
    cat /etc/ssh/sshd_config.debcontrol-new > /etc/ssh/sshd_config
    rm -f /etc/ssh/sshd_config.debcontrol-new
    added=main
  fi
  if ! "$SSHD" -t; then
    if [ "$added" = dropin ]; then rm -f "$DROPIN"; else
      cat /etc/ssh/sshd_config.debcontrol-bak > /etc/ssh/sshd_config; fi
    echo @@INVALID; exit 4
  fi
fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || \
service ssh reload 2>/dev/null || service sshd reload
echo @@OK
"""


def setup_command(ca_public_key: str) -> str:
    """`setup_script` through `sudo`, for running it over SSH."""
    return "sudo -n sh -c " + shlex.quote(setup_script(ca_public_key))
