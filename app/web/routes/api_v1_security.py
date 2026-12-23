"""REST API for security audits, findings marked as fine, and the firewall.

Part of `api_v1.router`; the rules every route here follows are in
`api_v1.py`'s module docstring.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import get_api_token_user
from app.db.machine_columns import without_details
from app.db.models.audit_log import AuditOutcome
from app.db.models.machine import Machine
from app.db.models.user import User
from app.db.session import get_db
from app.services import platform_expectations, security_audit
from app.services.access_scope import machines_visible_to
from app.services.firewall_overview import firewall_rows, fleet_recent_bans
from app.services.machine_actions import trigger_security_audits
from app.ssh import firewall
from app.web.routes.api_v1_common import action_updates, get_machine_or_404, view_machines

router = APIRouter(prefix="/api/v1")


@router.get("/security-audits", dependencies=[view_machines])
async def security_audits_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, object]]:
    """Every visible machine with its newest successful security audit
    (`audit`: hardening index and counts, no findings; null when never
    audited) and its newest audit of any outcome (`latest`, e.g. one still
    running or one that failed). `audit.active` counts the findings not
    marked OK on that machine."""
    visible = await machines_visible_to(db, user)
    query = visible.options(*without_details(*platform_expectations.AUDIT_COLUMNS))
    machines = list((await db.execute(query.order_by(Machine.name))).scalars().all())
    ids = visible.with_only_columns(Machine.id)
    latest = await security_audit.latest_by_machine(db, ids)
    succeeded = await security_audit.latest_by_machine(db, ids, succeeded_only=True)
    suppressed = await security_audit.suppressed_keys_by_machine(db, [m.id for m in machines])
    return [
        {
            "machine_id": str(m.id),
            "machine_name": m.name,
            "audit": security_audit.audit_to_dict(
                succeeded[m.id],
                findings=False,
                suppressed=suppressed.get(m.id, set()),
                expected=platform_expectations.expected_audit_keys(m, succeeded[m.id]),
            )
            if m.id in succeeded
            else None,
            "latest": security_audit.audit_to_dict(latest[m.id], findings=False)
            if m.id in latest
            else None,
        }
        for m in machines
    ]


def _firewall_to_dict(machine: Machine) -> dict[str, object]:
    return {
        "machine_id": str(machine.id),
        "machine_name": machine.name,
        **firewall.overview(machine.firewall, machine.fail2ban),
        "facts_updated_at": machine.facts_updated_at.isoformat()
        if machine.facts_updated_at
        else None,
    }


@router.get("/security/firewall", dependencies=[view_machines])
async def security_firewall_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> dict[str, object]:
    """The Security → Firewall page: every visible machine's packet filter
    summary (`protection` on/off/unknown, `backends`, `input_policy`,
    nftables `rules`) and Fail2Ban totals, plus the newest current bans
    across them (`recent_bans`). Read-only; gathered with the facts."""
    visible = await machines_visible_to(db, user)
    query = visible.options(*without_details(Machine.firewall, Machine.fail2ban))
    machines = list((await db.execute(query.order_by(Machine.name))).scalars().all())
    return {
        "machines": [_firewall_to_dict(r.machine) for r in firewall_rows(machines)],
        "recent_bans": [
            {**{k: v for k, v in ban.items() if k != "machine"},
             "machine_id": str(ban["machine"].id), "machine_name": ban["machine"].name}
            for ban in fleet_recent_bans(machines)
        ],
    }


@router.get("/machines/{machine_id}/firewall", dependencies=[view_machines])
async def machine_firewall_api(
    machine_id: uuid.UUID, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """The machine Security tab's firewall panel: the summary as in
    `GET /security/firewall`, plus everything collected — `firewall`
    (systemd units, nftables tables and input chains, ufw state and
    rules, Proxmox VE firewall options) and `fail2ban` (each jail's counts
    and current bans with their start times, in the machine's local time)."""
    machine = await get_machine_or_404(machine_id, db, user)
    return {
        **_firewall_to_dict(machine),
        "firewall": machine.firewall,
        "fail2ban": machine.fail2ban,
    }


@router.get("/machines/{machine_id}/security-audits", dependencies=[view_machines])
async def machine_security_audits_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """The machine's kept security audits, newest first, each with
    debcontrol's own `checks` (`id`, `status`, `value`), Lynis's
    `warnings` and `suggestions` (`test`, `text`, `detail`, `solution`),
    `details` (a setting's current and recommended value) and `facts`.
    Every finding has the `key` it is marked OK by; `active` counts those
    not marked OK on this machine."""
    machine = await get_machine_or_404(machine_id, db, user)
    suppressed = set(await security_audit.suppressions(db, machine.id))
    return [
        security_audit.audit_to_dict(
            a,
            suppressed=suppressed,
            expected=platform_expectations.expected_audit_keys(machine, a),
        )
        for a in await security_audit.history(db, machine.id)
    ]


@router.get(
    "/machines/{machine_id}/security-audits/{audit_id}/log",
    dependencies=[action_updates],
    response_class=PlainTextResponse,
)
async def machine_security_audit_log_api(
    machine_id: uuid.UUID,
    audit_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    """One audit run's log as plain text — the API equivalent of the
    Security tab's "Download log". 404 when the audit has none (it ran
    before 0.139.0 or is still running). Needs `action.updates`, like
    starting an audit."""
    machine = await get_machine_or_404(machine_id, db, user)
    found = await security_audit.get_run_log(db, machine.id, audit_id)
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No log for this audit.")
    audit, text = found
    filename = security_audit.run_log_filename(machine.name, audit)
    return PlainTextResponse(
        text, headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@router.get("/machines/{machine_id}/security-audits/ok", dependencies=[view_machines])
async def machine_security_findings_ok_api(
    machine_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    """The findings marked OK on this machine."""
    machine = await get_machine_or_404(machine_id, db, user)
    rows = await security_audit.suppressions(db, machine.id)
    return [security_audit.suppression_to_dict(r) for r in rows.values()]


class _FindingOkRequest(BaseModel):
    key: str = Field(max_length=security_audit.KEY_MAX)
    label: str = Field(default="", max_length=500)
    note: str | None = Field(default=None, max_length=500)


@router.post(
    "/machines/{machine_id}/security-audits/ok",
    dependencies=[action_updates],
    status_code=status.HTTP_201_CREATED,
)
async def mark_security_finding_ok_api(
    request: Request,
    payload: _FindingOkRequest,
    machine_id: uuid.UUID,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Mark a finding OK on this machine by its `key` (from
    `GET .../security-audits`): it no longer counts, on this audit and
    later ones. 200 when it already was; 400 for a key no finding has."""
    machine = await get_machine_or_404(machine_id, db, user)
    if not security_audit.valid_key(payload.key):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown finding key.")
    added = await security_audit.suppress(
        db,
        machine.id,
        payload.key,
        label=payload.label,
        note=payload.note,
        created_by=user.username,
    )
    await db.commit()
    if added:
        await log_event(
            db,
            request=request,
            action="machine.security_audit.mark_ok",
            summary=f'Marked a security audit finding OK on "{machine.name}" (REST API): '
            f"{(payload.label or payload.key)[:200]}",
            target_type="machine",
            target_id=machine.id,
            target_label=machine.name,
            details={"key": payload.key, "label": payload.label, "note": payload.note},
        )
    else:
        response.status_code = status.HTTP_200_OK
    rows = await security_audit.suppressions(db, machine.id)
    return security_audit.suppression_to_dict(rows[payload.key])


@router.delete(
    "/machines/{machine_id}/security-audits/ok",
    dependencies=[action_updates],
    status_code=status.HTTP_204_NO_CONTENT,
)
async def unmark_security_finding_ok_api(
    request: Request,
    machine_id: uuid.UUID,
    key: str = Query(max_length=security_audit.KEY_MAX),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    """Take an "OK" back (`?key=...`); 404 when that finding isn't marked."""
    machine = await get_machine_or_404(machine_id, db, user)
    if not await security_audit.unsuppress(db, machine.id, key):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not marked OK.")
    await db.commit()
    await log_event(
        db,
        request=request,
        action="machine.security_audit.unmark_ok",
        summary=f'Security audit finding counts again on "{machine.name}" (REST API): {key}',
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
        details={"key": key},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class _SecurityAuditRequest(BaseModel):
    # Accepted and ignored since 0.118.0: every audit installs or updates
    # Lynis. Kept so existing clients that send it don't break.
    install_if_missing: bool = False


@router.post(
    "/machines/{machine_id}/security-audits",
    dependencies=[action_updates],
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_machine_security_audit_api(
    request: Request,
    machine_id: uuid.UUID,
    payload: _SecurityAuditRequest | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Start a security audit of the machine (debcontrol's own checks and
    Lynis), installing or updating Lynis first (from CISOfy's repository
    where the machine has it); `install_if_missing` is accepted and ignored.
    Returns the pending
    audit; poll `GET .../security-audits` for the result. 409 when the
    machine has no confirmed host key or an audit is already under way."""
    machine = await get_machine_or_404(machine_id, db, user)
    audits, _skipped = await trigger_security_audits(db, [machine], started_by=user.username)
    await log_event(
        db,
        request=request,
        action="machine.security_audit.run",
        summary=f'Started a security audit (Lynis) of "{machine.name}"'
        if audits
        else f'Could not start a security audit (Lynis) of "{machine.name}"',
        outcome=AuditOutcome.SUCCESS if audits else AuditOutcome.FAILURE,
        target_type="machine",
        target_id=machine.id,
        target_label=machine.name,
    )
    if not audits:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The machine has no confirmed host key, or an audit is already under way.",
        )
    return security_audit.audit_to_dict(audits[0])
