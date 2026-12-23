"""Signing in, and staying signed in, over a WebSocket.

`app.auth.middleware` never runs for WebSockets (Starlette only invokes
`http`-scoped middleware for those), so every socket authenticates by hand
before it is accepted. These are the parts they share.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from fastapi import WebSocket, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import password_change, second_factor, session_policy
from app.auth.sessions import SESSION_COOKIE_NAME, get_open_session, get_valid_session
from app.auth.websocket_origin import is_same_origin
from app.db.models.user import User

logger = logging.getLogger(__name__)

POLICY_VIOLATION = status.WS_1008_POLICY_VIOLATION

# How often an open terminal or log stream asks whether its account may
# still have it. A revoked session ends within this long.
ACCESS_CHECK_SECONDS = 20

_MAX_UNANSWERED = 15

ACCESS_ENDED = "Your access has ended."


async def refuse(websocket: WebSocket, reason: str) -> None:
    await websocket.close(code=POLICY_VIOLATION, reason=reason)


async def signed_in_user(websocket: WebSocket) -> tuple[User, str] | None:
    """The account behind this connection and its raw session token, or None
    after closing the socket with the reason. The same conditions as for a
    page: same origin, an allowed network, a valid session, and neither a
    password change nor a second factor still owed."""
    # Cross-site WebSocket hijacking guard — see `app.auth.websocket_origin`.
    if not is_same_origin(websocket.headers):
        await refuse(websocket, "Cross-origin request refused.")
        return None
    if not await session_policy.websocket_network_allowed(websocket):
        await refuse(websocket, "Not allowed from this network.")
        return None
    raw_token = websocket.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        await refuse(websocket, "Not authenticated.")
        return None
    async with websocket.app.state.db_session_factory() as db:
        session = await get_valid_session(db, raw_token)
        if session is None:
            await refuse(websocket, "Not authenticated.")
            return None
        if password_change.is_due_for_session(session):
            await refuse(websocket, "Change your password first.")
            return None
        if await second_factor.is_missing(db, session.user):
            await refuse(websocket, "Set up two-factor authentication first.")
            return None
        return session.user, raw_token


async def wait_for_access_end(
    websocket: WebSocket,
    raw_token: str,
    may_continue: Callable[[AsyncSession, User], Awaitable[bool]],
) -> None:
    """Returns once the account may no longer have this connection: signed
    out, session revoked, account deactivated, or `may_continue` (its
    permission, its machine scope) says no.

    A socket authenticates once, when it opens, but a terminal stays open
    for up to two hours — without this, "log out everywhere" left a shell
    running. Being idle elsewhere doesn't end it: a terminal in use is not
    an abandoned tab, and it has its own time limit.

    A database that doesn't answer is not a "no": a restart of it must not
    close everybody's terminal. Only when it stays away (`_MAX_UNANSWERED`
    checks in a row) does the connection end, since nobody could be shut
    out in the meantime.
    """
    unanswered = 0
    while unanswered < _MAX_UNANSWERED:
        await asyncio.sleep(ACCESS_CHECK_SECONDS)
        try:
            async with websocket.app.state.db_session_factory() as db:
                session = await get_open_session(db, raw_token)
                if session is None or not await may_continue(db, session.user):
                    return
            unanswered = 0
        except (SQLAlchemyError, OSError) as exc:
            unanswered += 1
            logger.warning("Could not check an open connection's access: %s", exc)
