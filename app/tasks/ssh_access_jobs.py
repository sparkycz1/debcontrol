"""How debcontrol signs in: rolling out its new SSH key, SSH certificates and
the machines' host certificates."""

from __future__ import annotations

import asyncio
import logging
import shlex
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncssh
from sqlalchemy import select

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import AuthMethod, Machine
from app.ssh import certificates
from app.ssh.client import open_connection
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.identity import get_or_create_identity
from app.ssh.shell import with_root_shim
from app.tasks.celery_app import celery_app
from app.tasks.common import SSH_COMMAND_EXTRA_SECONDS, SSH_TASK_TIME_LIMIT_SECONDS

logger = logging.getLogger(__name__)


async def _push_pending_ssh_key(machine_id: str) -> dict[str, Any]:
    """Append the app's *pending* (not yet activated) SSH public key to one
    machine's `~/.ssh/authorized_keys`, alongside the current one — the
    assisted alternative to copying it there by hand during key rotation
    (`app.ssh.identity`, `app/web/routes/settings.py`'s `/ssh-key/*`
    routes).

    Connects using the *currently active* credential
    (`resolve_machine_credential`) — that is what is already authorized on
    the machine; the point of this task is to add the new key next to it,
    not to switch to it. Only ever called for `AuthMethod.SSH_KEY`
    machines: a `PASSWORD`-auth machine doesn't use the app's shared
    identity at all, so there is nothing to push there.

    Idempotent: `grep -qxF` first, so running this again (e.g. retrying a
    partially-failed push) never duplicates the line.
    """
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if machine.auth_method != AuthMethod.SSH_KEY:
            return {"ok": False, "error": "Machine does not use the app's shared SSH key."}

        identity = await get_or_create_identity(session)
        pending_key = identity.pending_public_key
        if pending_key is None:
            return {"ok": False, "error": "No pending SSH key to push."}

        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        quoted_key = shlex.quote(pending_key)
        command = (
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"(grep -qxF {quoted_key} ~/.ssh/authorized_keys 2>/dev/null || "
            f"echo {quoted_key} >> ~/.ssh/authorized_keys) && "
            "chmod 600 ~/.ssh/authorized_keys"
        )

        try:
            result = await run_command(
                machine,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("push_pending_ssh_key failed for %s: %s", machine.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"Command exited {result.exit_status}: {result.output or '(no output)'}",
            }
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.push_pending_ssh_key",
    # Same reasoning as run_remote_ssh_command above — a short, fixed
    # sequence of commands, not an apt run.
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def push_pending_ssh_key(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_push_pending_ssh_key(machine_id))


async def _set_up_ssh_ca(
    machine: Machine, secret: str | None, ca_public_key: str, app_settings: Any
) -> dict[str, Any] | None:
    """Run `certificates.setup_command` on `machine`; None when it worked,
    else the failure to return."""
    try:
        result = await run_command(
            machine,
            secret,
            with_root_shim(certificates.setup_command(ca_public_key)),
            app_settings.ssh_connect_timeout,
            app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
        )
    except SSHConnectionError as exc:
        return {"ok": False, "error": str(exc)}
    output = result.output or ""
    if "@@OTHER_CA" in output:
        other = output.split("@@OTHER_CA", 1)[1].split()[:1]
        return {"ok": False, "error": "other_ca", "path": other[0] if other else ""}
    if result.exit_status != 0 or "@@OK" not in output:
        return {
            "ok": False,
            "error": f"Setup exited {result.exit_status}: {output[-500:] or '(no output)'}",
        }
    return None


async def _enable_ssh_certificate(machine_id: str, setup: bool = True) -> dict[str, Any]:
    """Make one machine trust debcontrol's SSH certificate authority and
    switch it to signing in with certificates (`app.ssh.certificates`).

    Connects with the credential it uses today, runs `setup_command`
    through `sudo` (root, or an account allowed every command), then signs
    in once with **only** a certificate. Only when that works is
    `Machine.ssh_certificate` turned on — a machine never ends up switched
    to something it doesn't accept. `setup=False` skips the script (someone
    ran it by hand, e.g. for an account with only debcontrol's own sudo
    grants) and only checks and switches. Returns `{"ok": ...}`; `error`
    says why not (`other_ca` = its sshd already trusts another CA file)."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if machine.auth_method != AuthMethod.SSH_KEY:
            return {"ok": False, "error": "Only a machine that uses debcontrol's SSH key can."}
        identity = await certificates.identity_with_ca(session)
        if identity is None or not identity.ca_public_key:
            return {"ok": False, "error": "Create the certificate authority first."}
        certificates.remember(identity)
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        if setup:
            failure = await _set_up_ssh_ca(machine, secret, identity.ca_public_key, app_settings)
            if failure is not None:
                return failure
        try:
            async with await open_connection(
                machine, secret, app_settings.ssh_connect_timeout, certificate_only=True
            ) as conn:
                await conn.run("true", check=False, timeout=app_settings.ssh_connect_timeout)
        except (SSHConnectionError, TimeoutError, OSError, asyncssh.Error) as exc:
            return {"ok": False, "error": f"Signing in with a certificate failed: {exc}"}
        machine.ssh_certificate = True
        await session.commit()
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.enable_ssh_certificate",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def enable_ssh_certificate(machine_id: str, setup: bool = True) -> dict[str, Any]:
    return asyncio.run(_enable_ssh_certificate(machine_id, setup))


async def _run_host_certificate_script(
    machine: Machine, secret: str | None, script: str, app_settings: Any
) -> str | None:
    """Run a host certificate script through `sudo`; None when it printed
    `@@OK`, else why not."""
    try:
        result = await run_command(
            machine,
            secret,
            with_root_shim(certificates.sudo_script(script)),
            app_settings.ssh_connect_timeout,
            app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
        )
    except SSHConnectionError as exc:
        return str(exc)
    output = result.output or ""
    if "@@INVALID" in output:
        return "sshd rejected the new configuration (sshd -t); nothing was changed."
    if result.exit_status != 0 or "@@OK" not in output:
        return f"Exited {result.exit_status}: {output[-500:] or '(no output)'}"
    return None


async def _install_host_certificate(machine_id: str) -> dict[str, Any]:
    """Sign the machine's pinned host key with debcontrol's CA and install
    the certificate as `HostCertificate` (`app.ssh.certificates`), or renew
    it. Finds the key file whose fingerprint is the pinned one, so the
    certificate is only ever for the key an operator confirmed. Returns
    `{"ok": ...}` with `error` saying why not."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        identity = await certificates.identity_with_ca(session)
        if identity is None or not identity.ca_public_key:
            return {"ok": False, "error": "Create the certificate authority first."}
        certificates.remember(identity)
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        try:
            listing = await run_command(
                machine,
                secret,
                certificates.HOST_KEYS_COMMAND,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            return {"ok": False, "error": str(exc)}
        found = certificates.pick_host_key(listing.output or "", machine.host_key_fingerprint)
        if found is None:
            return {
                "ok": False,
                "error": "None of the machine's /etc/ssh/ssh_host_*_key.pub files has "
                "the pinned fingerprint.",
            }
        key_path, host_key = found
        principals = certificates.host_principals(
            machine.discovered_hostname, machine.ip_address, machine.name
        )
        if not principals:
            return {"ok": False, "error": "No host name or address to put in the certificate."}
        now = datetime.now(UTC)
        certificate = certificates.issue_host(
            host_key,
            principals,
            f"debcontrol host {machine.name} ({machine.id})",
            now=now.timestamp(),
        )
        cert_path = certificates.host_certificate_path(key_path)
        line = certificate.export_certificate().decode("ascii").strip()
        failure = await _run_host_certificate_script(
            machine, secret, certificates.host_certificate_script(cert_path, line), app_settings
        )
        if failure is not None:
            return {"ok": False, "error": failure}
        expires_at = now + timedelta(days=certificates.HOST_VALID_DAYS)
        machine.host_certificate_path = cert_path
        machine.host_certificate_expires_at = expires_at
        await session.commit()
        return {
            "ok": True,
            "machine": machine.name,
            "path": cert_path,
            "principals": principals,
            "expires_at": expires_at.isoformat(),
        }


@celery_app.task(
    name="app.tasks.jobs.install_host_certificate",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def install_host_certificate(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_install_host_certificate(machine_id))


async def _remove_host_certificate(machine_id: str) -> dict[str, Any]:
    """Take the host certificate off the machine again (the `sshd` setting
    and the file) and forget it."""
    async with db_session.AsyncSessionLocal() as session:
        machine = await session.get(Machine, uuid.UUID(machine_id))
        if machine is None:
            return {"ok": False, "error": "Machine not found."}
        if not machine.host_certificate_path:
            return {"ok": True, "machine": machine.name}
        secret = await resolve_machine_credential(machine, session)
        app_settings = await get_or_create_app_settings(session)
        failure = await _run_host_certificate_script(
            machine,
            secret,
            certificates.remove_host_certificate_script(machine.host_certificate_path),
            app_settings,
        )
        if failure is not None:
            return {"ok": False, "error": failure}
        machine.host_certificate_path = None
        machine.host_certificate_expires_at = None
        await session.commit()
        return {"ok": True, "machine": machine.name}


@celery_app.task(
    name="app.tasks.jobs.remove_host_certificate",
    time_limit=SSH_TASK_TIME_LIMIT_SECONDS,
)
def remove_host_certificate(machine_id: str) -> dict[str, Any]:
    return asyncio.run(_remove_host_certificate(machine_id))


async def _renew_host_certificates() -> int:
    """Daily: enqueue a renewal (`install_host_certificate`) for every
    active machine whose host certificate runs out within
    `certificates.HOST_RENEW_DAYS`. One task per machine, never awaited
    here. Returns how many were queued."""
    cutoff = datetime.now(UTC) + timedelta(days=certificates.HOST_RENEW_DAYS)
    async with db_session.AsyncSessionLocal() as session:
        ids = (
            (
                await session.execute(
                    select(Machine.id).where(
                        Machine.host_certificate_expires_at.is_not(None),
                        Machine.host_certificate_expires_at < cutoff,
                        Machine.is_active.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
    for machine_id in ids:
        install_host_certificate.delay(str(machine_id))
    return len(ids)


@celery_app.task(name="app.tasks.jobs.renew_host_certificates")
def renew_host_certificates() -> int:
    return asyncio.run(_renew_host_certificates())
