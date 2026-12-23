"""One machine: the Overview and its self-refreshing panels, editing,
onboarding and readiness, host key pinning, connection test, facts/packages/
services refresh, History and notes, Proxmox, Docker, power actions, delete,
and acknowledging a problem."""

from __future__ import annotations

import contextlib
import re
import uuid
from datetime import UTC, datetime
from urllib.parse import urlencode

# NOT the builtin `TimeoutError` — `celery.exceptions.TimeoutError` does not
# subclass it, so catching the builtin around `AsyncResult.get(timeout=...)`
# would silently never match and the timeout branches below would be dead code.
from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_current_user
from app.core.app_settings import get_or_create_app_settings
from app.core.config import get_settings
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.core.security import encrypt_secret
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_note import MAX_NOTE_LENGTH
from app.db.models.machine_package import MachinePackage
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db, release_request_connection
from app.schemas.machine import MachineUpdate
from app.services import (
    acknowledgements,
    background_problems,
    docker_jobs,
    hardware_inventory,
    live_overview,
    machine_health,
    machine_timeline,
    network_topology,
    proxmox_capacity,
    proxmox_guest_links,
    self_host,
    ssh_ca,
    update_snapshots,
    wake_on_lan,
)
from app.services import proxmox_backup_exempt as proxmox_backup_exempt_service
from app.services.access_scope import (
    can_see_group_id,
)
from app.services.machine_notes import EmptyNoteError, add_note, delete_note
from app.services.machine_tags import (
    parse_tag_names_from_text,
    set_machine_tags,
)
from app.services.maintenance_windows import active_window_for
from app.ssh import certificates, proxmox
from app.ssh.client import discover_host_key_fingerprint
from app.ssh.containers import CONTAINER_ACTIONS
from app.ssh.exceptions import SSHConnectionError
from app.ssh.logs import is_container_name_valid
from app.ssh.packages import PackageSource
from app.ssh.power import PowerAction
from app.tasks import command_jobs, container_jobs, inventory_jobs, onboarding_jobs, ssh_access_jobs
from app.tasks.wait import task_answer
from app.web.flash import read_flash, sign_flash
from app.web.messages import LocalizedText
from app.web.routes.machines_common import (
    _get_all_tags,
    _get_groups,
    _get_machine_or_404,
    _get_service_counts,
    _get_services,
    _machine_tabs,
    machines_router,
    need_manage,
    need_power,
)
from app.web.routes.machines_docker_common import redirect as flash_redirect
from app.web.templating import t, templates

router = machines_router()


# Fingerprint shaped like "SHA256:<base64...>", as returned by AsyncSSH/OpenSSH.
_FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9]+:[A-Za-z0-9+/=_-]+$")


async def _get_package_counts(machine_id: uuid.UUID, db: AsyncSession) -> dict[str, int]:
    result = await db.execute(
        select(MachinePackage.source, func.count())
        .where(MachinePackage.machine_id == machine_id)
        .group_by(MachinePackage.source)
    )
    counts = {source.value: 0 for source in PackageSource}
    total = 0
    for source, count in result.all():
        counts[source.value] = count
        total += count
    counts["total"] = total
    return counts


async def _get_held_count(machine_id: uuid.UUID, db: AsyncSession) -> int:
    return (
        await db.scalar(
            select(func.count())
            .select_from(MachinePackage)
            .where(MachinePackage.machine_id == machine_id, MachinePackage.held.is_(True))
        )
    ) or 0


async def _get_packages(
    machine_id: uuid.UUID,
    db: AsyncSession,
    *,
    pkg_q: str,
    pkg_source: str,
    held_only: bool = False,
) -> list[MachinePackage]:
    query = select(MachinePackage).where(MachinePackage.machine_id == machine_id)
    if pkg_q.strip():
        query = query.where(MachinePackage.name.ilike(f"%{pkg_q.strip()}%"))
    if pkg_source in {source.value for source in PackageSource}:
        query = query.where(MachinePackage.source == PackageSource(pkg_source))
    if held_only:
        query = query.where(MachinePackage.held.is_(True))
    result = await db.execute(query.order_by(MachinePackage.source, MachinePackage.name))
    return list(result.scalars().all())


@router.get("/{machine_id}")
async def machine_detail(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "machines/detail.html",
        {
            "machine": machine,
            "maintenance_window": await active_window_for(db, machine),
            "csrf_token": csrf_token,
            "tabs": _machine_tabs(request, machine, current_user),
            "active_tab": "overview",
            "runs_on": await proxmox_guest_links.visible_host_of(db, current_user, machine),
            # Offered for a machine that is not answering, when there is a
            # way to send the packet.
            "wake_plan": (
                await wake_on_lan.plan_for(db, machine)
                if machine.is_reachable is False
                and current_user.has_permission(Permission.ACTION_POWER)
                else None
            ),
            "wake_notice": read_flash(request, "wake_notice"),
            "wake_error": read_flash(request, "wake_error"),
            "hardware_applies": hardware_inventory.applies(machine),
            "hardware_serial": hardware_inventory.serial_of(machine),
            "warranty_days_left": hardware_inventory.warranty_days_left(machine),
            "warranty_soon_days": hardware_inventory.WARRANTY_SOON_DAYS,
            "asset_error": read_flash(request, "asset_error"),
            "can_manage_machine": current_user.has_permission(Permission.MACHINE_MANAGE),
            "can_tune_up": current_user.has_permission(Permission.ACTION_UPDATES),
            "health": await machine_health.view_for(db, machine),
            "open_problems": await background_problems.open_count(db, machine.id),
            "usual": await machine_health.usual_now(db, machine),
            "self_host_role": await self_host.role_of(db, machine),
            # The package *rows* themselves are deliberately not fetched
            # here — a machine can easily have several hundred installed
            # packages, and rendering them inline made this page slow and
            # cluttered. Only the cheap aggregate counts are needed for the
            # summary line; the full listing loads lazily into a modal (see
            # the "Show installed packages" button and
            # GET /machines/{id}/packages below).
            "package_counts": await _get_package_counts(machine_id, db),
            "held_count": await _get_held_count(machine_id, db),
            # One-time notice after a power action redirect — not persisted
            # anywhere, just echoed back from the query string (see
            # `power_action`'s own redirect).
            "power_sent": request.query_params.get("power_sent"),
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


# --- Self-polling fragments -------------------------------------------------
#
# The Overview/Updates tabs poll these every 20-30s (see the `hx-trigger`
# attributes in detail.html/update_history.html and the templates below) so
# a periodic background sweep (reachability, facts, packages, update checks
# — all Celery Beat jobs the user never explicitly triggers) shows up on an
# already-open page without a manual reload. Each one is a plain DB read, no
# SSH round trip — cheap enough to poll on a timer, unlike the POST
# "refresh now" endpoints above/below, which do make one.
@router.get("/{machine_id}/status-panel")
async def machine_status_panel(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    return templates.TemplateResponse(request, "partials/machine_status.html", {"machine": machine})


@router.get("/{machine_id}/health-panel")
async def machine_health_panel(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    return templates.TemplateResponse(
        request,
        "partials/machine_health.html",
        {
            "machine": machine,
            "health": await machine_health.view_for(db, machine),
            "open_problems": await background_problems.open_count(db, machine.id),
            "usual": await machine_health.usual_now(db, machine),
            "can_manage": current_user.has_permission(Permission.MACHINE_MANAGE),
            "can_tune_up": current_user.has_permission(Permission.ACTION_UPDATES),
        },
    )


@router.get("/{machine_id}/facts-panel")
async def machine_facts_panel(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    csrf_token, _ = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "partials/machine_facts.html",
        {"machine": machine, "error": None, "csrf_token": csrf_token},
    )


@router.get("/{machine_id}/packages-summary-panel")
async def machine_packages_summary_panel(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    return templates.TemplateResponse(
        request,
        "partials/_packages_summary_inner.html",
        {
            "machine": machine,
            "package_counts": await _get_package_counts(machine_id, db),
            "held_count": await _get_held_count(machine_id, db),
        },
    )


@router.get("/{machine_id}/packages")
async def machine_packages_panel(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    pkg_q: str = "",
    pkg_source: str = "",
    held_only: bool = False,
    current_user: User = Depends(get_current_user),
) -> Response:
    """The modal body for "Show installed packages" on the machine detail
    page — loaded on demand via htmx rather than embedded in that page's
    initial render. Also serves the filter form's own requests, which target
    just `#packages-panel` (not the whole modal) to stay open while filtering.
    """
    machine = await _get_machine_or_404(machine_id, db, current_user)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "partials/machine_packages.html",
        {
            "machine": machine,
            "csrf_token": csrf_token,
            "packages": await _get_packages(
                machine_id, db, pkg_q=pkg_q, pkg_source=pkg_source, held_only=held_only
            ),
            "package_counts": await _get_package_counts(machine_id, db),
            "held_count": await _get_held_count(machine_id, db),
            "pkg_q": pkg_q,
            "pkg_source": pkg_source,
            "held_only": held_only,
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("/{machine_id}/services-summary-panel")
async def machine_services_summary_panel(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    return templates.TemplateResponse(
        request,
        "partials/_services_summary_inner.html",
        {"machine": machine, "service_counts": await _get_service_counts(machine_id, db)},
    )


@router.get("/{machine_id}/services")
async def machine_services_panel(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    svc_q: str = "",
    svc_state: str = "",
    current_user: User = Depends(get_current_user),
) -> Response:
    """The modal body for "Show services" on the Monitoring tab — same
    lazily-loaded-on-open pattern as `machine_packages_panel`."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "partials/machine_services.html",
        {
            "machine": machine,
            "csrf_token": csrf_token,
            "services": await _get_services(machine_id, db, svc_q=svc_q, svc_state=svc_state),
            "service_counts": await _get_service_counts(machine_id, db),
            "svc_q": svc_q,
            "svc_state": svc_state,
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


async def _render_edit(
    request: Request, machine: Machine, db: AsyncSession, current_user: User, **extra: object
) -> Response:
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    ca = await certificates.identity_with_ca(db)
    response = templates.TemplateResponse(
        request,
        "machines/edit.html",
        {
            "machine": machine,
            "tabs": _machine_tabs(request, machine, current_user),
            "active_tab": "settings",
            "auth_methods": list(AuthMethod),
            "groups": await _get_groups(db, current_user),
            "all_tags": await _get_all_tags(db),
            "errors": [],
            "csrf_token": csrf_token,
            "global_settings": get_settings(),
            "app_settings": await get_or_create_app_settings(db),
            "ssh_ca_exists": ca is not None,
            "ssh_ca_setup_command": (
                certificates.setup_script(ca.ca_public_key) if ca and ca.ca_public_key else ""
            ),
            "host_certificate_valid_days": certificates.HOST_VALID_DAYS,
            **extra,
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("/{machine_id}/edit")
async def edit_machine_form(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    return await _render_edit(request, machine, db, current_user)


@router.post(
    "/{machine_id}/ssh-certificate/enable", dependencies=[need_manage, Depends(verify_csrf)]
)
async def enable_ssh_certificate_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    setup: bool = Form(True),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Set the machine up to trust debcontrol's SSH CA (unless `setup` is
    off: someone did it by hand), check that a certificate gets in, and
    switch it over (`app.tasks.ssh_access_jobs._enable_ssh_certificate`). Waits for the
    result like "Run initial setup" does."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)
    error: str | LocalizedText | None = None
    try:
        result = await task_answer(
            ssh_access_jobs.enable_ssh_certificate.delay(str(machine.id), setup),
            timeout=app_settings.ssh_connect_timeout * 2 + 90,
        )
        if not (isinstance(result, dict) and result.get("ok")):
            raw = result.get("error") if isinstance(result, dict) else None
            if raw == "other_ca":
                error = LocalizedText(
                    request, "machine.ssh_certificate.other_ca", path=str(result.get("path"))
                )
            else:
                error = str(raw or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.timed_out")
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
        details={"setup": setup, **({"error": str(error)} if error else {})},
    )
    await db.refresh(machine)
    return await _render_edit(
        request,
        machine,
        db,
        current_user,
        ssh_certificate_error=error,
        ssh_certificate_done=error is None,
    )


@router.post(
    "/{machine_id}/host-certificate/{action}", dependencies=[need_manage, Depends(verify_csrf)]
)
async def host_certificate_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    action: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Install (or renew) or remove the machine's host certificate
    (`app.tasks.ssh_access_jobs._install_host_certificate` /
    `_remove_host_certificate`), waiting for the result."""
    if action not in ("install", "remove"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    install = action == "install"
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)
    task = (
        ssh_access_jobs.install_host_certificate
        if install
        else ssh_access_jobs.remove_host_certificate
    )
    error: str | LocalizedText | None = None
    try:
        result = await task_answer(
            task.delay(str(machine.id)),
            timeout=app_settings.ssh_connect_timeout * 2 + 90,
        )
        if not (isinstance(result, dict) and result.get("ok")):
            raw = result.get("error") if isinstance(result, dict) else None
            error = str(raw or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.timed_out")
    except Exception as exc:
        error = str(exc)
    if install:
        summary = (
            f'Installed a host certificate on "{machine.name}"'
            if error is None
            else f'Could not install a host certificate on "{machine.name}"'
        )
    else:
        summary = (
            f'Removed the host certificate from "{machine.name}"'
            if error is None
            else f'Could not remove the host certificate from "{machine.name}"'
        )
    await log_event(
        db,
        request=request,
        action=f"machine.host_certificate.{action}",
        summary=summary,
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": str(error)} if error else {},
    )
    await db.refresh(machine)
    return await _render_edit(
        request,
        machine,
        db,
        current_user,
        host_certificate_error=error,
        host_certificate_done=action if error is None else None,
    )


@router.post(
    "/{machine_id}/ssh-certificate/disable", dependencies=[need_manage, Depends(verify_csrf)]
)
async def disable_ssh_certificate_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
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
    return RedirectResponse(
        url=f"/machines/{machine.id}/edit#ssh-certificate", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/{machine_id}/run-onboarding", dependencies=[need_manage, Depends(verify_csrf)])
async def run_onboarding_endpoint(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """See `app.ssh.onboarding` and `app.tasks.onboarding_jobs._run_machine_onboarding`
    for what this actually runs. Blocks on the result (like "Test
    connection"/"Refresh facts" above) rather than polling: this is a
    single bounded SSH exec, not something a fleet-wide sweep repeats, and
    the machine's credential never leaves this process — the task resolves
    it itself from the DB, it is never passed as a task argument."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.run_machine_onboarding.delay(str(machine.id))
    error: str | None = None
    output: str | None = None
    try:
        # Comfortably above the task's own time_limit
        # (app.tasks.onboarding_jobs._ONBOARDING_EXTRA_SECONDS + 15) so a real failure
        # inside the task — a bad password, a network hiccup — is what
        # this wait reports, not this endpoint giving up first.
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 120)
        if isinstance(result, dict):
            if result.get("ok"):
                output = str(result.get("output") or "")
            else:
                error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "machine.error.setup_timeout")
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
        # Confirm the setup actually took (ncurses-term, the sudoers
        # scope) rather than assuming success — fire-and-forget, the
        # banner on the Overview tab picks up the result on next load.
        onboarding_jobs.check_machine_readiness.delay(str(machine.id))

    machine = await _get_machine_or_404(machine_id, db, current_user)
    return await _render_edit(
        request, machine, db, current_user, onboarding_error=error, onboarding_output=output
    )


@router.post("/{machine_id}/recheck-readiness", dependencies=[need_manage, Depends(verify_csrf)])
async def recheck_readiness_endpoint(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The readiness banner's "Re-check" button — blocks on one SSH round
    trip, same "Test connection"-style pattern as the other on-demand
    checks on this page."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.check_machine_readiness.delay(str(machine.id))
    with contextlib.suppress(Exception):
        await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)

    redirect_url = f"/machines/{machine.id}"
    if request.headers.get("HX-Request") == "true":
        return Response(status_code=status.HTTP_200_OK, headers={"HX-Redirect": redirect_url})
    return RedirectResponse(url=redirect_url, status_code=status.HTTP_303_SEE_OTHER)


@router.post(
    "/{machine_id}/run-onboarding-with-credential", dependencies=[need_manage, Depends(verify_csrf)]
)
async def run_onboarding_with_credential_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    username: str = Form(...),
    password: str = Form(...),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The readiness banner's "Fix it" flow for a machine that's *already*
    onboarded (SSH_KEY auth, as the app's own "debcontrol" identity) but
    missing something outside that identity's own sudo scope (e.g.
    `dmidecode`, added as a requirement after this machine was first
    onboarded) — `run_machine_onboarding` needs a root-equivalent login to
    (re-)grant that, and the app no longer has one stored for an
    already-onboarded machine.

    Reuses the exact same task a fresh, never-onboarded machine's "Run
    initial setup" button does (`run_machine_onboarding`), by temporarily
    putting this machine into the same shape a password-auth machine is
    already in — `auth_method=PASSWORD` + the submitted one-time
    credential — so the task's own existing logic (connect, run the
    script, and on success switch back to `debcontrol`/SSH_KEY/no stored
    secret) handles the rest unchanged. **On failure, this endpoint itself
    restores the machine's previous username/auth method** rather than
    leaving a real root password sitting in `secret_encrypted` on a
    machine this app otherwise treats as SSH_KEY-only — the task's own
    success-path revert never gets a chance to run when the script fails.
    """
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    previous_username = machine.username
    previous_auth_method = machine.auth_method
    machine.username = username.strip()
    machine.auth_method = AuthMethod.PASSWORD
    machine.secret_encrypted = encrypt_secret(password)
    await db.commit()

    async_result = onboarding_jobs.run_machine_onboarding.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 120)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "machine.error.setup_timeout")
    except Exception as exc:
        error = str(exc)

    if error is not None:
        # The task never reached its own success-path revert — restore
        # this machine to what it was before this one-time attempt rather
        # than leaving it on password auth with a real credential stored.
        machine = await _get_machine_or_404(machine_id, db, current_user)
        machine.username = previous_username
        machine.auth_method = previous_auth_method
        machine.secret_encrypted = None
        await db.commit()
    else:
        onboarding_jobs.check_machine_readiness.delay(str(machine.id))

    await log_event(
        db,
        request=request,
        action="machine.onboarding.run_with_credential",
        summary=f'Ran initial setup (one-time credential) on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )

    machine = await _get_machine_or_404(machine_id, db, current_user)
    redirect_url = f"/machines/{machine.id}"
    if request.headers.get("HX-Request") == "true":
        return Response(status_code=status.HTTP_200_OK, headers={"HX-Redirect": redirect_url})
    return RedirectResponse(url=redirect_url, status_code=status.HTTP_303_SEE_OTHER)


@router.post(
    "/{machine_id}/fix-readiness-directly", dependencies=[need_manage, Depends(verify_csrf)]
)
async def fix_readiness_directly_endpoint(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The readiness banner's "Install now" button for a machine connected
    as root — installs `ncurses-term` with the credential already on file,
    no one-time root login needed (there is nothing to grant sudo for: see
    `app.ssh.readiness`'s module docstring). Only ever shown for
    `username == "root"` (`app/web/templates/machines/detail.html`), but
    not re-checked here — a machine reconfigured to a different username
    between page load and this click just gets its own real error back
    from the SSH connection, same as any other stale-page race."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = onboarding_jobs.fix_root_readiness.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 60)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "machine.error.timeout_reload")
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

    redirect_url = f"/machines/{machine.id}"
    if request.headers.get("HX-Request") == "true":
        return Response(status_code=status.HTTP_200_OK, headers={"HX-Redirect": redirect_url})
    return RedirectResponse(url=redirect_url, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/edit", dependencies=[need_manage, Depends(verify_csrf)])
async def update_machine(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    name: str = Form(...),
    ip_address: str = Form(...),
    port: int = Form(22),
    username: str = Form(...),
    auth_method: AuthMethod = Form(...),
    secret: str = Form(""),
    group_id: str = Form(""),
    description: str = Form(""),
    runbook: str = Form(""),
    is_active: str = Form(""),
    reachability_check_interval_seconds: str = Form(""),
    facts_refresh_interval_seconds: str = Form(""),
    monitoring_interval_seconds: str = Form(""),
    monitoring_history_retention_days: str = Form(""),
    tags: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)

    try:
        payload = MachineUpdate(
            name=name,
            ip_address=ip_address,
            port=port,
            username=username,
            auth_method=auth_method,
            secret=secret or None,
            group_id=uuid.UUID(group_id) if group_id else None,
            description=description or None,
            runbook=runbook or None,
            # HTML only sends a checkbox field when it's checked.
            is_active=bool(is_active),
            reachability_check_interval_seconds=(
                int(reachability_check_interval_seconds)
                if reachability_check_interval_seconds.strip()
                else None
            ),
            facts_refresh_interval_seconds=(
                int(facts_refresh_interval_seconds)
                if facts_refresh_interval_seconds.strip()
                else None
            ),
            monitoring_interval_seconds=(
                int(monitoring_interval_seconds) if monitoring_interval_seconds.strip() else None
            ),
            monitoring_history_retention_days=(
                int(monitoring_history_retention_days)
                if monitoring_history_retention_days.strip()
                else None
            ),
        )
    except ValueError as exc:
        await log_event(
            db,
            request=request,
            action="machine.update",
            summary=f'Rejected update to "{machine.name}": {exc}',
            outcome=AuditOutcome.FAILURE,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
        )
        response = await _render_edit(request, machine, db, current_user, errors=[str(exc)])
        response.status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
        return response

    # Same scope rule as creation: a restricted account can't move a machine
    # into a group (or out of every group) it can't see.
    if not await can_see_group_id(db, current_user, payload.group_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Pick a machine group your account has access to.",
        )

    # Changing where/how we connect invalidates the trust and facts we
    # previously established for whatever was at the old address — force
    # host-key re-discovery/re-confirmation rather than silently keeping
    # trust that no longer applies to the same physical/logical machine.
    connection_target_changed = (
        payload.ip_address != machine.ip_address or payload.port != machine.port
    )

    machine.name = payload.name
    machine.ip_address = payload.ip_address
    machine.port = payload.port
    machine.username = payload.username
    machine.auth_method = payload.auth_method
    machine.group_id = payload.group_id
    machine.description = payload.description
    machine.runbook = payload.runbook
    machine.is_active = payload.is_active
    machine.reachability_check_interval_seconds = payload.reachability_check_interval_seconds
    machine.facts_refresh_interval_seconds = payload.facts_refresh_interval_seconds
    machine.monitoring_interval_seconds = payload.monitoring_interval_seconds
    machine.monitoring_history_retention_days = payload.monitoring_history_retention_days

    if payload.auth_method == AuthMethod.PASSWORD:
        if payload.secret:
            machine.secret_encrypted = encrypt_secret(payload.secret)
        # else: keep whatever password is already stored, unchanged.
    else:
        # SSH_KEY doesn't need a per-machine secret — don't leave a stale
        # password sitting around encrypted but unused.
        machine.secret_encrypted = None

    if connection_target_changed:
        machine.host_key_fingerprint = None
        machine.host_key_changed_fingerprint = None
        machine.host_key_changed_at = None
        machine.discovered_hostname = None
        machine.os_version = None
        machine.os_id = None
        machine.kernel_version = None
        machine.cpu_cores = None
        machine.cpu_model = None
        machine.ram_bytes = None
        machine.ram_speed_mhz = None
        machine.disks = None
        machine.facts_updated_at = None

    await set_machine_tags(db, machine, parse_tag_names_from_text(tags))
    await db.commit()

    await log_event(
        db,
        request=request,
        action="machine.update",
        summary=f'Updated machine "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"connection_target_changed": connection_target_changed},
    )

    return RedirectResponse(url=f"/machines/{machine.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/discover-host-key", dependencies=[need_manage, Depends(verify_csrf)])
async def discover_host_key(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)
    csrf_token, new_cookie = get_or_create_csrf_token(request)

    context: dict[str, object] = {"machine": machine, "csrf_token": csrf_token}
    await release_request_connection()
    try:
        context["fingerprint"] = await discover_host_key_fingerprint(
            machine.ip_address, machine.port, app_settings.ssh_connect_timeout
        )
    except SSHConnectionError as exc:
        context["error"] = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.host_key.discover",
        summary=f'Discovered host key fingerprint for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if "error" not in context else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": context["error"]} if "error" in context else None,
    )

    response = templates.TemplateResponse(request, "partials/host_key_discovery.html", context)
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post("/{machine_id}/trust-host-key", dependencies=[need_manage, Depends(verify_csrf)])
async def trust_host_key(
    request: Request,
    machine_id: uuid.UUID,
    fingerprint: str = Form(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    fingerprint = fingerprint.strip()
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

    # Now that the machine can be safely connected to, kick off an initial
    # facts gathering pass in the background — don't block the redirect on it.
    inventory_jobs.refresh_machine_facts.delay(str(machine.id))
    # Same idea for the readiness check — surfaces a banner on the Overview
    # tab if this machine (freshly onboarded through this app, or hand-
    # configured) is actually missing something this app's other features
    # depend on (see app.ssh.readiness).
    onboarding_jobs.check_machine_readiness.delay(str(machine.id))

    redirect_url = f"/machines/{machine.id}"
    # The fingerprint-confirmation form only ever renders inside an htmx fragment —
    # a plain 3xx redirect would be silently followed by htmx and the returned HTML
    # would end up swapped into just that panel. HX-Redirect tells htmx to navigate
    # the whole page instead.
    if request.headers.get("HX-Request") == "true":
        return Response(status_code=status.HTTP_200_OK, headers={"HX-Redirect": redirect_url})
    return RedirectResponse(url=redirect_url, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/test-connection", dependencies=[need_manage, Depends(verify_csrf)])
async def test_connection_endpoint(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = command_jobs.test_machine_connection.delay(str(machine.id))
    result: dict[str, object] | None = None
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 5)
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.job_timeout")
    except Exception as exc:
        # Celery's `AsyncResult.get()` re-raises whatever exception happened
        # inside the task (propagate=True is the default) — we want to show
        # that to the user as a test failure, not crash the request.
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

    return templates.TemplateResponse(
        request,
        "partials/test_connection_result.html",
        {"machine": machine, "result": result, "error": error},
    )


@router.post("/{machine_id}/refresh-facts", dependencies=[need_manage, Depends(verify_csrf)])
async def refresh_facts_endpoint(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_facts.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 5)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.job_timeout")
    except Exception as exc:
        error = str(exc)

    if error is None:
        # Facts were updated in the DB by the job — reload to pick them up.
        machine = await _get_machine_or_404(machine_id, db, current_user)

    await log_event(
        db,
        request=request,
        action="machine.facts.refresh",
        summary=f'Refreshed facts for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )

    # The partial has its own "Refresh facts" button, which needs a CSRF
    # token too — reuse the one already set on this client rather than
    # minting (and trying to re-set) a fresh cookie from inside an htmx swap.
    csrf_token, _ = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "partials/machine_facts.html",
        {"machine": machine, "error": error, "csrf_token": csrf_token},
    )


@router.post("/{machine_id}/refresh-packages", dependencies=[need_manage, Depends(verify_csrf)])
async def refresh_packages_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    pkg_q: str = Form(""),
    pkg_source: str = Form(""),
    held_only: bool = Form(False),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_packages.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.job_timeout")
    except Exception as exc:
        error = str(exc)

    if error is None:
        # Packages were updated in the DB by the job — reload to pick them up.
        machine = await _get_machine_or_404(machine_id, db, current_user)

    await log_event(
        db,
        request=request,
        action="machine.packages.refresh",
        summary=f'Refreshed installed packages for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )

    csrf_token, _ = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "partials/machine_packages.html",
        {
            "machine": machine,
            "error": error,
            "csrf_token": csrf_token,
            "packages": await _get_packages(
                machine_id, db, pkg_q=pkg_q, pkg_source=pkg_source, held_only=held_only
            ),
            "package_counts": await _get_package_counts(machine_id, db),
            "held_count": await _get_held_count(machine_id, db),
            "pkg_q": pkg_q,
            "pkg_source": pkg_source,
            "held_only": held_only,
        },
    )


@router.post("/{machine_id}/refresh-services", dependencies=[need_manage, Depends(verify_csrf)])
async def refresh_services_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    svc_q: str = Form(""),
    svc_state: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    async_result = inventory_jobs.refresh_machine_services.delay(str(machine.id))
    error: str | None = None
    try:
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 15)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.job_timeout")
    except Exception as exc:
        error = str(exc)

    if error is None:
        machine = await _get_machine_or_404(machine_id, db, current_user)

    await log_event(
        db,
        request=request,
        action="machine.services.refresh",
        summary=f'Refreshed services for "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )

    csrf_token, _ = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "partials/machine_services.html",
        {
            "machine": machine,
            "error": error,
            "csrf_token": csrf_token,
            "services": await _get_services(machine_id, db, svc_q=svc_q, svc_state=svc_state),
            "service_counts": await _get_service_counts(machine_id, db),
            "svc_q": svc_q,
            "svc_state": svc_state,
        },
    )


@router.get("/{machine_id}/proxmox")
async def machine_proxmox(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The Proxmox tab — VMs and containers with their state, ZFS pools,
    storages (Proxmox Backup Server included) and backups, from the latest
    monitoring sample and facts refresh (`app.ssh.proxmox`). A machine with
    none of that redirects to its Overview."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    if not machine.has_proxmox_tab:
        return RedirectResponse(
            url=f"/machines/{machine.id}", status_code=status.HTTP_303_SEE_OTHER
        )
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    now_epoch = int(datetime.now(UTC).timestamp())
    running, total = proxmox.guest_counts(machine.pve_guests)
    recent = await live_overview.load_recent(db, machine.id)
    uncovered, signed_off = proxmox.split_not_backed_up(
        machine.pve_backups, machine.pve_backup_exempt, machine.pve_guests
    )
    response = templates.TemplateResponse(
        request,
        "machines/proxmox.html",
        {
            "machine": machine,
            "tabs": _machine_tabs(request, machine, current_user),
            "active_tab": "proxmox",
            "csrf_token": csrf_token,
            "guests_running": running,
            "guests_total": total,
            "unhealthy_pools": proxmox.unhealthy_pools(machine.zfs_pools),
            "last_backup": proxmox.last_backup(machine.pve_backups),
            "not_backed_up": uncovered,
            "backup_exempt": signed_off,
            "guest_machines": await proxmox_guest_links.machines_for_guests(
                db, current_user, machine
            ),
            "failed_tasks": proxmox.recent_failed_tasks(machine.pve_failed_tasks, now_epoch),
            "failed_task_days": proxmox.FAILED_TASK_DAYS,
            "guest_backup_rows": proxmox.guest_backup_rows(
                machine.pve_guests,
                machine.pve_guest_backups,
                machine.pve_backup_exempt,
                now_epoch,
            ),
            "old_snapshots": update_snapshots.old_snapshots(machine),
            "old_snapshot_days": update_snapshots.OLD_SNAPSHOT_DAYS,
            "self_host_role": await self_host.role_of(db, machine),
            "can_manage": current_user.has_permission(Permission.MACHINE_MANAGE),
            "can_power": current_user.has_permission(Permission.ACTION_POWER),
            "now_epoch": now_epoch,
            "stale_seconds": proxmox.STALE_BACKUP_SECONDS,
            "queue_warn": proxmox.MAIL_QUEUE_WARN,
            # This node's CPU and memory and what its guests were given.
            "node": proxmox_capacity.local_capacity(machine),
            "guest_details": machine.pve_guest_details or {},
            "topology": network_topology.of_machine(
                machine, recent[0] if recent else None, recent[1] if len(recent) > 1 else None
            ),
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post(
    "/{machine_id}/proxmox/backup-exempt", dependencies=[need_manage, Depends(verify_csrf)]
)
async def proxmox_backup_exempt(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    vmid: str = Form(""),
    exempt: str = Form("1"),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Mark a guest as deliberately not backed up, so it leaves the "not
    in any backup job" warning (`exempt=0` puts it back). `vmid=all` takes
    every guest in the warning, or every marked one. `machine.manage`,
    audited as `machine.proxmox.backup_exempt.add` / `.remove`."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    marking = exempt not in ("0", "false", "")
    vmids = None if vmid.strip() == "all" else [int(vmid)] if vmid.strip().isdecimal() else []
    try:
        await proxmox_backup_exempt_service.set_exempt(
            db, request, machine, vmids, exempt=marking
        )
    except proxmox_backup_exempt_service.UnknownGuestError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No such guest in the list."
        ) from None
    return RedirectResponse(
        url=f"/machines/{machine.id}/proxmox#backups", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post(
    "/{machine_id}/proxmox/guests/{vmid}", dependencies=[need_power, Depends(verify_csrf)]
)
async def proxmox_guest_action(
    request: Request,
    machine_id: uuid.UUID,
    vmid: int,
    db: AsyncSession = Depends(get_db),
    action: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Start / shut down / reboot / stop one VM or container on a Proxmox
    VE host — same permission as the machine's own power actions, audited
    as `machine.guest.<action>`."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)
    guest = proxmox.find_guest(machine.pve_guests, vmid)
    error: str | None = None
    if action not in proxmox.GUEST_ACTIONS or guest is None:
        error = t(request, "proxmox.guest_action_invalid")
    else:
        try:
            result = await task_answer(
                command_jobs.run_proxmox_guest_action.delay(str(machine.id), vmid, action),
                timeout=app_settings.ssh_connect_timeout + 90,
            )
            if isinstance(result, dict) and not result.get("ok"):
                error = str(result.get("error") or "Unknown error.")
        except CeleryTimeoutError:
            error = str(LocalizedText(request, "common.error.command_timeout"))
        except Exception as exc:
            error = str(exc)
        label = f"{vmid} ({guest.get('name')})" if guest.get("name") else str(vmid)
        await log_event(
            db,
            request=request,
            action=f"machine.guest.{action}",
            summary=f'Guest {label} {action} on "{machine.name}"',
            outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details={"vmid": vmid, **({"error": error} if error else {})},
        )
    if error is not None:
        query = f"guest_error={sign_flash(error)}"
    else:
        query = "guest_notice=" + sign_flash(
            t(
                request,
                "proxmox.guest_action_sent",
                vmid=vmid,
                action=t(request, f"proxmox.action.{action}"),
            )
        )
    return RedirectResponse(
        url=f"/machines/{machine.id}/proxmox?{query}", status_code=status.HTTP_303_SEE_OTHER
    )


@router.get("/{machine_id}/history")
async def machine_history(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    days: int = machine_timeline.DEFAULT_RANGE_DAYS,
    kind: str = "",
    current_user: User = Depends(get_current_user),
) -> Response:
    """The History tab — notes, detected changes, update runs,
    reachability transitions and (with `audit.view`) audited actions on
    one time line; see `app.services.machine_timeline`."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    kind = kind if kind in machine_timeline.TIMELINE_KINDS else ""
    timeline = await machine_timeline.load_timeline(
        db,
        machine,
        days=days,
        include_audit=current_user.has_permission(Permission.AUDIT_VIEW),
        kinds={kind} if kind else None,
    )
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "machines/history.html",
        {
            "machine": machine,
            "tabs": _machine_tabs(request, machine, current_user),
            "active_tab": "history",
            "csrf_token": csrf_token,
            "timeline": timeline,
            "ranges": machine_timeline.TIMELINE_RANGES,
            "kinds": machine_timeline.TIMELINE_KINDS,
            "kind": kind,
            "note_error": request.query_params.get("note_error"),
            "max_note_length": MAX_NOTE_LENGTH,
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post("/{machine_id}/notes", dependencies=[need_manage, Depends(verify_csrf)])
async def add_machine_note(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    body: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    try:
        await add_note(db, request, machine, current_user, body)
    except EmptyNoteError:
        return RedirectResponse(
            url=f"/machines/{machine.id}/history?note_error=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/machines/{machine.id}/history", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post(
    "/{machine_id}/notes/{note_id}/delete", dependencies=[need_manage, Depends(verify_csrf)]
)
async def delete_machine_note(
    request: Request,
    machine_id: uuid.UUID,
    note_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    if not await delete_note(db, request, machine, note_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found.")
    return RedirectResponse(
        url=f"/machines/{machine.id}/history", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/{machine_id}/docker/check-images", dependencies=[need_manage, Depends(verify_csrf)])
async def check_image_updates_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    back: str = Form(""),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """"Check for image updates now" on the Docker tab — the same
    registry-digest comparison the daily sweep runs, on demand, with the
    Docker host check. `back=host` returns to Docker → Host."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)

    error: str | None = None
    try:
        async_result = container_jobs.check_machine_image_updates.delay(str(machine.id))
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 210)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.check_timeout")
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action="machine.docker.check_images",
        summary=f'Checked Docker image updates on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"error": error} if error else None,
    )
    query = {"images_checked": "1"}
    if error is not None:
        query["images_error"] = sign_flash(error)
    page = "/host" if back == "host" else ""
    return RedirectResponse(
        url=f"/machines/{machine.id}/docker{page}?{urlencode(query)}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post(
    "/{machine_id}/containers/{container}/{action}",
    dependencies=[need_power, Depends(verify_csrf)],
)
async def container_action_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    container: str,
    action: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Start/stop/restart one Docker container from the Docker tab. Same
    `action.power` permission as reboot/shutdown — stopping a service's
    container is the same kind of disruptive action. Waits for docker's own
    answer, then redirects back with the outcome."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    if action not in CONTAINER_ACTIONS or not is_container_name_valid(container):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request.")
    app_settings = await get_or_create_app_settings(db)

    error: str | None = None
    try:
        # Pausing debcontrol's own container would freeze this very page.
        if action == "pause":
            await docker_jobs.check_container(db, machine, container)
        async_result = container_jobs.run_container_action_task.delay(
            str(machine.id), action=action, container=container
        )
        result = await task_answer(async_result, timeout=app_settings.ssh_connect_timeout + 90)
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
    except docker_jobs.ProtectedError:
        error = LocalizedText(request, "docker.protected")
    except CeleryTimeoutError:
        error = LocalizedText(request, "common.error.command_timeout")
    except Exception as exc:
        error = str(exc)

    await log_event(
        db,
        request=request,
        action=f"machine.container.{action}",
        summary=f'Container "{container}" {action} on "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"container": container, **({"error": error} if error else {})},
    )

    query = {"container": sign_flash(container), "container_action": action}
    if error is not None:
        query["container_error"] = sign_flash(error)
    back = f"/machines/{machine.id}/docker"
    # Back to the container's own page, or the fleet table, when the
    # button was there.
    origin = request.query_params.get("from")
    if origin == "container":
        back += f"/containers/{container}"
    elif origin == "fleet":
        notice_key = "docker.bulk.done_" + action
        if error is None:
            return flash_redirect(
                "/docker/containers", notice=LocalizedText(request, notice_key, count=1)
            )
        return flash_redirect(
            "/docker/containers", error=f"{machine.name}: {getattr(error, 'localized', error)}"
        )
    return RedirectResponse(
        url=f"{back}?{urlencode(query)}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/{machine_id}/power")
async def power_tab(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The old "Power" tab's URL — reboot/shut down moved to Overview (see
    `machine_detail`), so this just redirects there instead of 404ing on
    whatever still links or is bookmarked here."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    query = f"?{request.url.query}" if request.url.query else ""
    return RedirectResponse(
        url=f"/machines/{machine.id}{query}", status_code=status.HTTP_301_MOVED_PERMANENTLY
    )


@router.get("/{machine_id}/power/{action}")
async def power_confirm_form(
    request: Request,
    machine_id: uuid.UUID,
    action: PowerAction,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """First confirmation step: a dedicated page stating exactly what's
    about to happen. The second step — typing the machine's name — is
    enforced server-side in `power_action`, not just disabled-until-typed
    in the browser."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request,
        "machines/power_confirm.html",
        {
            "machine": machine,
            "action": action,
            "error": None,
            "csrf_token": csrf_token,
            "self_host_role": await self_host.role_of(db, machine),
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post("/{machine_id}/power", dependencies=[need_power, Depends(verify_csrf)])
async def power_action(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    action: PowerAction = Form(...),
    confirm_name: str = Form(...),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)

    if confirm_name.strip() != machine.name:
        await log_event(
            db,
            request=request,
            action=f"machine.power.{action.value}",
            summary=f'Blocked {action.value} on "{machine.name}": confirmation mismatch',
            outcome=AuditOutcome.DENIED,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
        )
        csrf_token, new_cookie = get_or_create_csrf_token(request)
        response = templates.TemplateResponse(
            request,
            "machines/power_confirm.html",
            {
                "machine": machine,
                "action": action,
                "error": f'That doesn\'t match — type "{machine.name}" exactly to confirm.',
                "csrf_token": csrf_token,
            },
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
        if new_cookie:
            set_csrf_cookie(response, new_cookie)
        return response

    if not machine.host_key_fingerprint:
        await log_event(
            db,
            request=request,
            action=f"machine.power.{action.value}",
            summary=f'Blocked {action.value} on "{machine.name}": no pinned host key',
            outcome=AuditOutcome.DENIED,
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirm the host key fingerprint before sending power commands.",
        )

    # Fire-and-forget, same reasoning as system updates: the connection can
    # legitimately drop once the machine actually reboots/shuts down, so
    # there's nothing meaningful to wait for here.
    command_jobs.send_machine_power_command.delay(str(machine.id), action.value)

    await log_event(
        db,
        request=request,
        action=f"machine.power.{action.value}",
        summary=f'Sent {action.value} to "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )

    return RedirectResponse(
        url=f"/machines/{machine.id}?power_sent={action.value}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{machine_id}/delete", dependencies=[need_manage, Depends(verify_csrf)])
async def delete_machine(
    request: Request, machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    machine_name = machine.name
    await db.delete(machine)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.delete",
        summary=f'Deleted machine "{machine_name}"',
        target_type="machine",
        target_id=machine_id,
        target_label=machine_name,
    )
    return RedirectResponse(url="/machines", status_code=status.HTTP_303_SEE_OTHER)


# --- Acknowledging a problem (app.services.acknowledgements) ---------------


@router.post("/{machine_id}/acknowledge", dependencies=[need_manage, Depends(verify_csrf)])
async def acknowledge_machine(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    duration: str = Form("until_recovered"),
    note: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    """"I know about this one": withhold notifications about this machine
    until it recovers, the chosen time passes or someone clears it."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    try:
        hours = acknowledgements.hours_for(duration)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None
    await machine_health.acknowledge(
        db, machine, by=current_user.username, note=note, hours=hours
    )
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.acknowledge",
        summary=f'Snoozed the problem of "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"hours": hours, "note": machine.acknowledged_note},
    )
    return RedirectResponse(url=f"/machines/{machine.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/acknowledge/clear", dependencies=[need_manage, Depends(verify_csrf)])
async def clear_machine_acknowledgement(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    await machine_health.clear_acknowledgement(db, machine)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.acknowledge.clear",
        summary=f'Ended the snooze of "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    return RedirectResponse(url=f"/machines/{machine.id}", status_code=status.HTTP_303_SEE_OTHER)


# --- Snoozing one health problem (app.services.machine_health) ------------


def _back_to_health(
    request: Request, machine_id: uuid.UUID, origin: str = ""
) -> RedirectResponse:
    """Back where the button was: the fleet Health page, the Dashboard or
    the machine."""
    origin = origin or request.query_params.get("from", "")
    target = {"health": "/health", "dashboard": "/dashboard"}.get(
        origin, f"/machines/{machine_id}#health-panel"
    )
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/health/snooze", dependencies=[need_manage, Depends(verify_csrf)])
async def snooze_machine_health_problem(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    key: str = Form(...),
    duration: str = Form("24h"),
    note: str = Form(""),
    origin: str = Form(""),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Put one problem off: it stays listed, apart, and stops counting
    towards the machine's health until the time passes, it goes away or it
    gets worse."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    try:
        hours = machine_health.snooze_hours_for(duration)
        await machine_health.snooze(
            db, machine, key, hours=hours, by=current_user.username, note=note
        )
    except machine_health.UnknownFindingError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="No such problem on this machine."
        ) from None
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.health.snooze",
        summary=f'Snoozed "{key}" on "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"key": key, "hours": hours, "note": note.strip()[:500] or None},
    )
    return _back_to_health(request, machine.id, origin)


@router.post("/{machine_id}/health/unsnooze", dependencies=[need_manage, Depends(verify_csrf)])
async def unsnooze_machine_health_problem(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    key: str = Form(...),
    current_user: User = Depends(get_current_user),
) -> Response:
    machine = await _get_machine_or_404(machine_id, db, current_user)
    if await machine_health.unsnooze(db, machine, key):
        await db.commit()
        await log_event(
            db,
            request=request,
            action="machine.health.snooze.clear",
            summary=f'Cleared the snooze of "{key}" on "{machine.name}"',
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details={"key": key},
        )
    else:
        await db.commit()
    return _back_to_health(request, machine.id)


@router.post("/{machine_id}/asset", dependencies=[need_manage, Depends(verify_csrf)])
async def save_machine_asset(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    purchase_date: str = Form(""),
    warranty_until: str = Form(""),
    asset_serial: str = Form(""),
    asset_note: str = Form(""),
) -> Response:
    """What a person records about a physical machine: when it was bought,
    until when its warranty runs, a serial the firmware does not give."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    base = f"/machines/{machine.id}"
    if not hardware_inventory.applies(machine):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A virtual machine has no hardware record.",
        )
    try:
        hardware_inventory.apply_asset(
            machine,
            purchase_date=hardware_inventory.parse_date(purchase_date, "Purchased"),
            warranty_until=hardware_inventory.parse_date(warranty_until, "Warranty until"),
            asset_serial=asset_serial,
            asset_note=asset_note,
        )
    except hardware_inventory.AssetError as exc:
        return RedirectResponse(
            url=f"{base}?asset_error={sign_flash(str(exc))}#hardware",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.asset.update",
        summary=f'Changed the hardware record of "{machine.name}"',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={
            "purchase_date": purchase_date.strip() or None,
            "warranty_until": warranty_until.strip() or None,
        },
    )
    return RedirectResponse(url=f"{base}#hardware", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{machine_id}/wake", dependencies=[need_power, Depends(verify_csrf)])
async def wake_machine_endpoint(
    request: Request,
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Send a Wake-on-LAN packet for this machine through another managed
    machine on its network. Same permission as reboot and shutdown."""
    machine = await _get_machine_or_404(machine_id, db, current_user)
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    relay = ""
    try:
        result = await task_answer(
            command_jobs.wake_machine.delay(str(machine.id)),
            timeout=app_settings.ssh_connect_timeout + 90,
        )
        if isinstance(result, dict) and not result.get("ok"):
            error = str(result.get("error") or "Unknown error.")
        elif isinstance(result, dict):
            relay = str(result.get("relay") or "")
    except CeleryTimeoutError:
        error = str(LocalizedText(request, "common.error.command_timeout"))
    await log_event(
        db,
        request=request,
        action="machine.power.wake",
        summary=(
            f'Sent a Wake-on-LAN packet for "{machine.name}"'
            if error is None
            else f'Could not send a Wake-on-LAN packet for "{machine.name}"'
        ),
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"relay": relay, **({"error": error} if error else {})},
    )
    query = (
        f"wake_error={sign_flash(error)}"
        if error is not None
        else "wake_notice=" + sign_flash(t(request, "wake.sent", relay=relay))
    )
    return RedirectResponse(
        url=f"/machines/{machine.id}?{query}", status_code=status.HTTP_303_SEE_OTHER
    )
