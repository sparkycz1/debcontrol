"""REST API for who gets onto the machines and what runs there on a
schedule (`app.services.machine_access`) — the same reads as Security →
SSH logins, Security → Accounts and keys and Health → Scheduled jobs,
scoped to the machines the token's account can see (`machine.view`).

- `GET /api/v1/security/logins?days=&machine_id=&q=&new=&limit=` — SSH
  logins, newest first.
- `GET /api/v1/security/failed-logins?days=&machine_id=` — failed attempts
  per machine, with the addresses they came from most.
- `GET /api/v1/security/accounts?machine_id=` — accounts of each machine:
  sudo, password state and SSH keys. `complete` is false where debcontrol's
  account may not read the other accounts' keys.
- `GET /api/v1/security/ssh-keys?machine_id=` — every key and the accounts
  it opens.
- `POST /api/v1/security/ssh-keys/remove` — take a key off machines
  (`action.terminal`), and `GET .../ssh-keys/removals` how that went.
- `GET /api/v1/scheduled-jobs?state=&machine_id=&q=` — systemd timers and
  cron jobs. `command` of a cron job only with `action.terminal`: it may
  hold a password."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user, require_api_permission
from app.db.models.role import Permission
from app.db.models.user import User
from app.db.session import get_db
from app.services import machine_access
from app.web.routes.machine_access import log_key_removal

router = APIRouter(prefix="/api/v1")
_view = Depends(require_api_permission(Permission.MACHINE_VIEW))


def _since(days: int) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)


@router.get("/security/logins", dependencies=[_view])
async def list_ssh_logins_api(
    days: int = Query(7, ge=1, le=3650),
    machine_id: uuid.UUID | None = None,
    q: str = Query("", max_length=100),
    new: bool = False,
    limit: int = Query(200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    rows, more = await machine_access.list_logins(
        db, user, since=_since(days), machine_id=machine_id, query=q, new_only=new, limit=limit
    )
    return {
        "logins": [
            {
                "at": row.login.at.isoformat(),
                "machine_id": str(row.login.machine_id),
                "machine_name": row.machine_name,
                "username": row.login.username,
                "address": row.login.address,
                "method": row.login.method,
                "key_fingerprint": row.login.key_fingerprint,
                "new_address": row.login.new_address,
            }
            for row in rows
        ],
        "more": more,
    }


@router.get("/security/failed-logins", dependencies=[_view])
async def list_failed_logins_api(
    days: int = Query(7, ge=1, le=3650),
    machine_id: uuid.UUID | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    rows = await machine_access.list_failed(db, user, since=_since(days), machine_id=machine_id)
    return [
        {
            "machine_id": str(row.machine_id),
            "machine_name": row.machine_name,
            "count": row.count,
            "addresses": row.addresses,
            "last_at": row.last_at.isoformat(),
            "top": [{"address": address, "count": count} for address, count in row.top],
        }
        for row in rows
    ]


@router.get("/security/accounts", dependencies=[_view])
async def list_accounts_api(
    machine_id: uuid.UUID | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    return [
        {
            "machine_id": str(row.machine_id),
            "machine_name": row.machine_name,
            "checked_at": row.state.checked_at.isoformat() if row.state else None,
            "complete": row.state.accounts_complete if row.state else None,
            "accounts": [
                {
                    **{k: v for k, v in account.items() if k not in ("keys", "sudo_group")},
                    "keys": [
                        {k: v for k, v in key.items() if k != "blob"} for key in account["keys"]
                    ],
                }
                for account in (row.state.accounts if row.state else None) or []
            ],
        }
        for row in await machine_access.states(db, user, machine_id)
    ]


@router.get("/security/ssh-keys", dependencies=[_view])
async def list_ssh_keys_api(
    machine_id: uuid.UUID | None = None,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    keys = machine_access.keys_by_fingerprint(
        await machine_access.states(db, user, machine_id),
        await machine_access.own_fingerprints(db),
    )
    return [
        {
            "fingerprint": key.fingerprint,
            "type": key.type,
            "comments": key.comments,
            # debcontrol's own key: can't be removed.
            "own": key.own,
            "authority": key.authority,
            "places": [
                {
                    "machine_id": str(place.machine_id),
                    "machine_name": place.machine_name,
                    "account": place.account,
                    "sudo": place.sudo,
                    "options": place.options,
                }
                for place in key.places
            ],
        }
        for key in keys
    ]


class RemoveKeyRequest(BaseModel):
    fingerprint: str = Field(min_length=1, max_length=64)
    # Left out: every machine that has it.
    machine_ids: list[uuid.UUID] | None = None


def _removal(row: machine_access.RemovalRow) -> dict[str, Any]:
    removal = row.removal
    return {
        "id": str(removal.id),
        "fingerprint": removal.fingerprint,
        "comment": removal.comment,
        "machine_id": str(removal.machine_id),
        "machine_name": row.machine_name,
        "requested_by": removal.requested_by,
        "requested_at": removal.requested_at.isoformat(),
        "finished_at": removal.finished_at.isoformat() if removal.finished_at else None,
        "status": removal.status,
        "error": removal.error,
    }


@router.post(
    "/security/ssh-keys/remove",
    dependencies=[Depends(require_api_permission(Permission.ACTION_TERMINAL))],
    status_code=status.HTTP_202_ACCEPTED,
)
async def remove_ssh_key_api(
    request: Request,
    payload: RemoveKeyRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """Take a key out of `authorized_keys` on these machines, in the
    background. 409 for debcontrol's own key and for a key none of them
    has."""
    chosen = None if payload.machine_ids is None else set(payload.machine_ids)
    try:
        removals = await machine_access.request_key_removal(db, user, payload.fingerprint, chosen)
    except machine_access.KeyNotRemovableError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    ids = [str(removal.id) for removal in removals]
    await log_key_removal(db, request, removals)
    return {"removals": ids}


@router.get("/security/ssh-keys/removals", dependencies=[_view])
async def list_key_removals_api(
    fingerprint: str = Query("", max_length=64),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    return [_removal(r) for r in await machine_access.list_removals(db, user, fingerprint)]


@router.get("/scheduled-jobs", dependencies=[_view])
async def list_scheduled_jobs_api(
    state: str = Query("", pattern="^(|problem|failed|missed|running|ok|unknown|off)$"),
    machine_id: uuid.UUID | None = None,
    q: str = Query("", max_length=100),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, Any]]:
    commands = user.has_permission(Permission.ACTION_TERMINAL)
    return [
        {
            "machine_id": str(row.machine_id),
            "machine_name": row.machine_name,
            **{k: v for k, v in row.job.items() if k != "key"},
            "command": row.job["command"] if commands or row.job["kind"] == "timer" else None,
        }
        for row in machine_access.list_jobs(
            await machine_access.states(db, user, machine_id, want="jobs"), state, q
        )
    ]
