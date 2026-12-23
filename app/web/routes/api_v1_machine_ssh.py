"""REST API for how debcontrol signs in to a machine: connection test, host key,
onboarding, readiness and SSH certificates.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import contextlib
import re
import uuid

# NOT the builtin `TimeoutError` — `celery.exceptions.TimeoutError` does not
# subclass it, so catching the builtin around `AsyncResult.get(timeout=...)`
# would silently never match.
from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.user import User
from app.db.session import get_db, release_request_connection
from app.services import ssh_ca
from app.ssh.client import discover_host_key_fingerprint
from app.ssh.exceptions import SSHConnectionError
from app.tasks import command_jobs, inventory_jobs, onboarding_jobs, ssh_access_jobs
from app.tasks.wait import task_answer
from app.web.routes.api_v1_common import get_machine_or_404, manage_machines

router = APIRouter(prefix="/api/v1")
# Fingerprint shaped like "SHA256:<base64...>", as returned by AsyncSSH/OpenSSH
# — same pattern the web UI's trust-host-key form validates against.
_FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9]+:[A-Za-z0-9+/=_-]+$")


@router.post("/machines/{machine_id}/test-connection", dependencies=[manage_machines])
async def test_connection_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = command_jobs.test_machine_connection.delay(str(machine.id))
    result: dict[str, object] | None = None
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 5)
    except CeleryTimeoutError:
        error = "The background job did not respond in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.test_connection",
        summary=f'Tested connection to "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return result or {"ok": True}


@router.post("/machines/{machine_id}/discover-host-key", dependencies=[manage_machines])
async def discover_host_key_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    fingerprint: str | None = None
    error: str | None = None
    await release_request_connection()
    try:
        fingerprint = await discover_host_key_fingerprint(
            machine.ip_address, machine.port, app_settings.ssh_connect_timeout
        )
    except SSHConnectionError as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.host_key.discover",
        summary=f'Discovered host key fingerprint for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"fingerprint": fingerprint}


class _TrustHostKey(BaseModel):
    fingerprint: str = Field(min_length=1)


@router.post("/machines/{machine_id}/trust-host-key", dependencies=[manage_machines])
async def trust_host_key_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _TrustHostKey,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    fingerprint = payload.fingerprint.strip()
    if not _FINGERPRINT_RE.match(fingerprint):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid fingerprint format."
        )
    previous_fingerprint = machine.host_key_fingerprint
    machine.host_key_fingerprint = fingerprint
    machine.host_key_changed_fingerprint = None
    machine.host_key_changed_at = None
    await db.commit()

    await log_event(
        db,
        request=request,
        action="machine.host_key.trust",
        summary=f'Trusted host key fingerprint for "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={
            "fingerprint": fingerprint,
            **(
                {"previous_fingerprint": previous_fingerprint}
                if previous_fingerprint and previous_fingerprint != fingerprint
                else {}
            ),
        },
    )
    # Same follow-up the web UI's equivalent kicks off: an initial facts pass
    # and a readiness check, both fire-and-forget.
    inventory_jobs.refresh_machine_facts.delay(str(machine.id))
    onboarding_jobs.check_machine_readiness.delay(str(machine.id))
    return {"ok": True}


@router.post("/machines/{machine_id}/run-onboarding", dependencies=[manage_machines])
async def run_onboarding_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Runs initial setup using the credential already stored on the
    machine record. See this module's docstring for why the "Fix it"
    variant that submits a fresh one-time credential is not exposed here."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.run_machine_onboarding.delay(str(machine.id))
    error: str | None = None
    output: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 120)
        if isinstance(result, dict):
            if result.get("ok"):
                output = str(result.get("output") or "")
            else:
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "The setup script did not finish in time."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.onboarding.run",
        summary=f'Ran initial setup on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is None:
        onboarding_jobs.check_machine_readiness.delay(str(machine.id))
    else:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True, "output": output}


class _SshCertificateEnable(BaseModel):
    # False: the machine was set up by hand (the command on its Settings
    # tab), only check that a certificate gets in and switch over.
    setup: bool = True


@router.post("/machines/{machine_id}/ssh-certificate", dependencies=[manage_machines])
async def enable_ssh_certificate_api(
    request: Request,
    machine_id: uuid.UUID,
    body: _SshCertificateEnable | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Switch an SSH-key machine to short-lived certificates from
    debcontrol's CA — the "Switch to certificates" / "Check and switch"
    buttons on its Settings tab (`app.tasks.ssh_access_jobs._enable_ssh_certificate`).
    502 with the reason when setting up or the certificate check fails;
    the machine then stays on the plain key."""
    machine = await get_machine_or_404(machine_id, db, user)
    setup = body.setup if body is not None else True
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    try:
        result = await task_answer(
            ssh_access_jobs.enable_ssh_certificate.delay(str(machine.id), setup),
            timeout=app_settings.ssh_connect_timeout * 2 + 90,
        )
        if not (isinstance(result, dict) and result.get("ok")):
            raw = result.get("error") if isinstance(result, dict) else None
            if raw == "other_ca":
                error = (
                    "The machine already trusts another certificate authority "
                    f"({result.get('path')})."
                )
            else:
                error = str(raw or "Unknown error.")
    except CeleryTimeoutError:
        error = "Timed out."
    except Exception as exc:
        error = str(exc)
    await log_event(
        db,
        request=request,
        action="machine.ssh_certificate.enable",
        summary=f'Switched "{machine.name}" to SSH certificates'
        if error is None
        else f'Could not switch "{machine.name}" to SSH certificates',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"setup": setup, **({"error": error} if error else {})},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True, "ssh_certificate": True}


@router.delete("/machines/{machine_id}/ssh-certificate", dependencies=[manage_machines])
async def disable_ssh_certificate_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Back to the plain SSH key (it must still be in the machine's
    `authorized_keys`)."""
    machine = await get_machine_or_404(machine_id, db, user)
    await ssh_ca.stop_using(db, machine)
    await log_event(
        db,
        request=request,
        action="machine.ssh_certificate.disable",
        summary=f'"{machine.name}" signs in with the plain SSH key again',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    return {"ok": True, "ssh_certificate": False}


async def _host_certificate_task(
    machine: Machine, install: bool, wait_seconds: int
) -> dict[str, object]:
    task = (
        ssh_access_jobs.install_host_certificate
        if install
        else ssh_access_jobs.remove_host_certificate
    )
    try:
        result = await task_answer(task.delay(str(machine.id)), timeout=wait_seconds)
    except CeleryTimeoutError:
        return {"ok": False, "error": "Timed out."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if not isinstance(result, dict):
        return {"ok": False, "error": "Unknown error."}
    return result


@router.post("/machines/{machine_id}/host-certificate", dependencies=[manage_machines])
async def install_host_certificate_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Sign the machine's pinned host key with debcontrol's CA and install
    it as `HostCertificate`, or renew it — "Install host certificate" on
    its Settings tab (`app.tasks.ssh_access_jobs._install_host_certificate`). 502 with
    the reason when it fails. debcontrol itself keeps checking the pinned
    fingerprint; the certificate is for other SSH clients."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    wait = app_settings.ssh_connect_timeout * 2 + 90
    result = await _host_certificate_task(machine, True, wait)
    error = None if result.get("ok") else str(result.get("error") or "Unknown error.")
    await log_event(
        db,
        request=request,
        action="machine.host_certificate.install",
        summary=f'Installed a host certificate on "{machine.name}"'
        if error is None
        else f'Could not install a host certificate on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else {"principals": result.get("principals")},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {
        "ok": True,
        "path": result.get("path"),
        "principals": result.get("principals"),
        "expires_at": result.get("expires_at"),
    }


@router.delete("/machines/{machine_id}/host-certificate", dependencies=[manage_machines])
async def remove_host_certificate_api(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Take the host certificate off the machine (the sshd setting and the
    file). 502 with the reason when that fails; it is then kept."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)
    wait = app_settings.ssh_connect_timeout * 2 + 90
    result = await _host_certificate_task(machine, False, wait)
    error = None if result.get("ok") else str(result.get("error") or "Unknown error.")
    await log_event(
        db,
        request=request,
        action="machine.host_certificate.remove",
        summary=f'Removed the host certificate from "{machine.name}"'
        if error is None
        else f'Could not remove the host certificate from "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else {},
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True}


@router.post("/machines/{machine_id}/fix-readiness-directly", dependencies=[manage_machines])
async def fix_readiness_directly_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Installs `ncurses-term` using the credential already stored on the
    machine record — the readiness banner's "Install now" button for a
    machine connected as root, where there is no sudo gap left to fix (see
    `app.ssh.readiness`'s module docstring). Uses only the credential
    already on file, same as `run_onboarding_api` above, so it's exposed
    here for the same reason that one is."""
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.fix_root_readiness.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 60)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = "Timed out."
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.readiness.fix_directly",
        summary=f'Installed missing readiness packages directly on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    if error is not None:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=error)
    return {"ok": True}


@router.post("/machines/{machine_id}/recheck-readiness", dependencies=[manage_machines])
async def recheck_readiness_api(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    machine = await get_machine_or_404(machine_id, db, user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.check_machine_readiness.delay(str(machine.id))
    with contextlib.suppress(Exception):
        await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
    return {"ok": True}
