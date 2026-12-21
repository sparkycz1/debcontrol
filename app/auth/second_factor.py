"""Whether an account still owes a second factor its role asks for
(`Role.require_totp`) — one rule for all four ways in: the web pages
(`app.auth.middleware`), the REST API (`app.auth.dependencies`), and the
WebSockets, which the middleware never sees (`app.auth.websocket`).

Real-time, on every request — derived from the account's *current* role
and *current* TOTP/passkey state, not cached from login. This is what makes
switching a role's `require_totp` on take effect immediately for people
already signed in.

A registered passkey (`app.auth.webauthn`) counts as much as TOTP does.

OIDC accounts are exempt: neither TOTP nor passkey registration is offered
for them here (see `app.db.models.user`'s module docstring), so the rule
would be a permanent lockout with no enrollment to complete. Their provider
is expected to own MFA instead.
"""

from __future__ import annotations

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.user import AuthProvider, User
from app.db.models.webauthn_credential import WebAuthnCredential


async def is_missing(db: AsyncSession, user: User) -> bool:
    """True when `user` must set up TOTP or a passkey before doing anything
    else. Asks the database only when the answer depends on a passkey, so a
    role with no such rule, or an account with TOTP on, costs nothing."""
    if not user.role.require_totp or user.auth_provider == AuthProvider.OIDC or user.totp_enabled:
        return False
    has_passkey = await db.scalar(
        select(exists().where(WebAuthnCredential.user_id == user.id))
    )
    return not has_passkey
