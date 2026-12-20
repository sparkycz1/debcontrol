"""The light/dark theme toggle (POST /theme)."""

from __future__ import annotations

from sqlalchemy import select

from app.db.models.user import User
from tests.conftest import ADMIN_USERNAME


async def test_dashboard_defaults_to_dark_theme(client):
    response = await client.get("/dashboard")
    assert response.status_code == 200
    assert 'data-theme="dark"' in response.text


async def test_switching_to_light_sets_the_cookie_and_reflects_in_the_page(client):
    await client.get("/dashboard")
    csrf_token = client.cookies.get("csrftoken")

    response = await client.post(
        "/theme",
        data={"theme": "light", "next": "/dashboard", "csrf_token": csrf_token},
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"
    assert client.cookies.get("theme") == "light"

    dashboard = await client.get("/dashboard")
    assert 'data-theme="light"' in dashboard.text
    # The header toggle now offers the next one: follow the system.
    assert "Switch to system theme" in dashboard.text


async def test_switching_back_to_dark(client):
    await client.get("/dashboard")
    csrf_token = client.cookies.get("csrftoken")
    await client.post(
        "/theme", data={"theme": "light", "next": "/dashboard", "csrf_token": csrf_token}
    )
    await client.post(
        "/theme", data={"theme": "dark", "next": "/dashboard", "csrf_token": csrf_token}
    )
    assert client.cookies.get("theme") == "dark"


async def test_an_invalid_theme_value_falls_back_to_dark(client):
    await client.get("/dashboard")
    csrf_token = client.cookies.get("csrftoken")
    await client.post(
        "/theme",
        data={"theme": "not-a-real-theme", "next": "/dashboard", "csrf_token": csrf_token},
    )
    assert client.cookies.get("theme") == "dark"


async def test_requires_csrf_token(client):
    await client.get("/dashboard")
    response = await client.post(
        "/theme", data={"theme": "light", "next": "/dashboard", "csrf_token": "wrong"}
    )
    assert response.status_code == 403


async def test_an_external_next_target_is_rejected(client):
    await client.get("/dashboard")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/theme",
        data={"theme": "light", "next": "//evil.example/phish", "csrf_token": csrf_token},
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"


async def test_theme_route_requires_a_session(anonymous_client):
    response = await anonymous_client.post(
        "/theme", data={"theme": "light", "next": "/dashboard", "csrf_token": "anything"}
    )
    assert response.status_code in (303, 401)


async def test_the_choice_is_kept_on_the_account_not_just_the_cookie(client, db_session_factory):
    """Another browser (no cookie) of the same account sees it too."""
    await client.get("/dashboard")
    csrf_token = client.cookies.get("csrftoken")
    await client.post(
        "/theme", data={"theme": "system", "next": "/account", "csrf_token": csrf_token}
    )
    async with db_session_factory() as db:
        user = (await db.execute(select(User).where(User.username == ADMIN_USERNAME))).scalar_one()
        assert user.theme == "system"

    client.cookies.delete("theme")
    page = await client.get("/account")
    assert 'data-theme="system"' in page.text
    assert '<option value="system" selected>' in page.text
    # The toggle cycles dark -> light -> system -> dark.
    assert 'name="theme" value="dark"' in page.text


async def test_the_api_sets_and_reads_the_theme(client):
    from tests.test_api_v1_extended import _api_token

    headers = await _api_token(client)
    changed = await client.post("/api/v1/account/theme", json={"theme": "light"}, headers=headers)
    assert changed.status_code == 200 and changed.json() == {"theme": "light"}
    account = await client.get("/api/v1/account", headers=headers)
    assert account.json()["theme"] == "light"
    refused = await client.post("/api/v1/account/theme", json={"theme": "pink"}, headers=headers)
    assert refused.status_code == 422
