"""Whether an account must replace a password somebody else chose before it
may do anything else (`User.must_change_password`) — one rule for the web
pages (`app.auth.middleware`), the REST API (`app.auth.dependencies`) and
the WebSockets (`app.auth.websocket`), like `app.auth.second_factor`.

Set when an administrator creates a local account or resets its password.
Only local accounts have a password here to change; an LDAP or OIDC account
can never owe one. Somebody signed in *as* the account (`user.impersonate`)
is not asked either: they don't know its password and must not set it.
"""

from __future__ import annotations

from app.db.models.user import AuthProvider, User
from app.db.models.user_session import UserSession


def is_due(user: User) -> bool:
    return user.must_change_password and user.auth_provider == AuthProvider.LOCAL


def is_due_for_session(session: UserSession) -> bool:
    return session.impersonator_id is None and is_due(session.user)
