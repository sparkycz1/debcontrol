"""How far "manage users" reaches: an account manager can hand out, and take
over, only what they have themselves.

Without this, `user.manage` alone was every permission there is: create an
account with a stronger role (or reset the password of one that has it) and
sign in as it. So a role, a temporary permission or an account that holds a
permission the manager's own role lacks can't be assigned, edited, reset or
impersonated by them.

- **The manager's own role counts, not their temporary permissions**: a
  permission lent for two hours must not be passed on for good.
- **A permission nobody has** (one an upgrade brought) can be handed out by
  a manager whose role covers everything any active account's role does.
  Otherwise no one could ever hand it out.
- Which machine groups an account may see is not part of this check.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.core.config import get_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.role import Permission, Role, RolePermission
from app.db.models.user import User, role_has_permission
from app.i18n import get_locale, translate


async def grantable(db: AsyncSession, actor: User) -> frozenset[Permission]:
    """Every permission `actor` may hand out."""
    own = frozenset(p for p in Permission if role_has_permission(actor.role, p))
    if len(own) == len(Permission):
        return own
    held = set(
        (
            await db.scalars(
                select(RolePermission.permission)
                .where(
                    RolePermission.role_id.in_(
                        select(User.role_id).where(User.is_active.is_(True))
                    )
                )
                .distinct()
            )
        ).all()
    )
    if held <= own:
        return frozenset(Permission)
    return own


def permissions_of(user: User) -> set[Permission]:
    """What an account can do right now, temporary permissions included."""
    return set(user.role.permissions) | user.active_temporary_permissions


def is_within(permissions: Iterable[Permission], limit: frozenset[Permission]) -> bool:
    return limit.issuperset(permissions)


async def require_permissions(
    db: AsyncSession, request: Request, permissions: Iterable[Permission], *, label: str
) -> None:
    """403 unless the signed-in account may hand out all of `permissions`;
    `label` names the role or permission it is about."""
    beyond = set(permissions) - await grantable(db, request.state.user)
    if beyond:
        await _refuse(db, request, "users.error.beyond_role", label, beyond)


async def require_role(
    db: AsyncSession, request: Request, role: Role, *, current: uuid.UUID | None = None
) -> None:
    """403 when `role` grants more than the signed-in account may hand out.
    `current` is the role an account has already: keeping it is no grant."""
    if role.id == current:
        return
    await require_permissions(db, request, role.permissions, label=role.name)


async def require_accounts(db: AsyncSession, request: Request, users: Iterable[User]) -> None:
    """403 when one of `users` can do something the signed-in account can't.
    Your own account is always yours to edit."""
    actor: User = request.state.user
    others = [u for u in users if u.id != actor.id]
    if not others:
        return
    limit = await grantable(db, actor)
    for user in others:
        beyond = permissions_of(user) - limit
        if beyond:
            await _refuse(db, request, "users.error.beyond_account", user.username, beyond)


async def _refuse(
    db: AsyncSession, request: Request, key: str, label: str, beyond: set[Permission]
) -> None:
    codes = sorted(p.value for p in beyond)
    await log_event(
        db,
        request=request,
        action="user.permission_limit",
        summary=f'Refused a change to "{label}": it has permissions the account manager lacks',
        outcome=AuditOutcome.DENIED,
        target_label=label,
        details={"permissions": codes},
    )
    # The API answers in English, like everywhere else.
    locale = (
        get_locale("en")
        if request.url.path.startswith("/api/")
        else get_locale(request.state.user.locale, default=get_settings().default_locale)
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=translate(locale, key, name=label, permissions=", ".join(codes)),
    )
