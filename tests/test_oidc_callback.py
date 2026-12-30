"""The OIDC callback's account matching (`app.web.routes.auth.oidc_callback`).

`handle_callback` (the Authlib round trip to the provider) is replaced by a
stub returning fixed claims — what's under test is what debcontrol does with them."""

from __future__ import annotations

from typing import Any

import pytest

from app.auth.sessions import SESSION_COOKIE_NAME
from app.core.app_settings import get_or_create_app_settings
from app.db.models.role import Role
from app.db.models.user import AuthProvider, User
from app.web.routes import auth as auth_routes


@pytest.fixture
async def oidc_user(db_session_factory: Any) -> User:
    async with db_session_factory() as db:
        settings = await get_or_create_app_settings(db)
        settings.oidc_enabled = True
        role = Role(name="oidc-role")
        db.add(role)
        await db.flush()
        user = User(username="alice@example.com", auth_provider=AuthProvider.OIDC, role=role)
        db.add(user)
        await db.commit()
        return user


def _stub_claims(monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any]) -> None:
    async def _fake_handle_callback(_request: Any, _settings: Any) -> dict[str, Any]:
        return claims

    monkeypatch.setattr(auth_routes, "handle_callback", _fake_handle_callback)


async def test_oidc_login_matches_account_by_email(anonymous_client, oidc_user, monkeypatch):
    _stub_claims(monkeypatch, {"email": "alice@example.com", "email_verified": True})
    response = await anonymous_client.get("/auth/oidc/callback")
    assert response.status_code == 303
    assert "oidc_error" not in response.headers["location"]
    assert anonymous_client.cookies.get(SESSION_COOKIE_NAME)


async def test_oidc_login_without_email_verified_claim_still_works(
    anonymous_client, oidc_user, monkeypatch
):
    """Entra ID and others don't send `email_verified` at all."""
    _stub_claims(monkeypatch, {"email": "alice@example.com"})
    response = await anonymous_client.get("/auth/oidc/callback")
    assert "oidc_error" not in response.headers["location"]


@pytest.mark.parametrize("flag", [False, "false"])
async def test_oidc_login_refuses_unverified_email(
    anonymous_client, oidc_user, monkeypatch, flag
):
    _stub_claims(monkeypatch, {"email": "alice@example.com", "email_verified": flag})
    response = await anonymous_client.get("/auth/oidc/callback")
    assert response.status_code == 303
    assert response.headers["location"] == "/login?oidc_error=no_account"
    assert not anonymous_client.cookies.get(SESSION_COOKIE_NAME)
