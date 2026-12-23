"""Settings' tab split (General / Checks & retention / Security /
Integrations / AI) — see app/web/routes/settings.py's module comment
above `_tabs`. Unlike the machine/group tabs, there's one GET route for
all five (`?tab=...`), so these tests focus on: each tab shows only its
own content, a POST handler redirects back to *its own* tab (not always
"General"), and an unknown tab value falls back cleanly instead of
404ing or rendering nothing.
"""

from __future__ import annotations

import re
from typing import Any

import httpx2
import pytest


def _tabnav_html(page_text: str) -> str:
    match = re.search(r'<nav class="tab-nav">.*?</nav>', page_text, re.DOTALL)
    assert match is not None, "no tab-nav found on the settings page"
    return match.group(0)


async def test_settings_tabs_show_the_same_six_tabs_everywhere(client):
    for tab in ("general", "checks", "security", "integrations", "ai", "update"):
        response = await client.get(f"/settings?tab={tab}")
        assert response.status_code == 200, tab
        tabnav = _tabnav_html(response.text)
        for expected in (
            "/settings?tab=general",
            "/settings?tab=checks",
            "/settings?tab=security",
            "/settings?tab=integrations",
            "/settings?tab=ai",
            "/settings?tab=update",
        ):
            assert f'href="{expected}"' in tabnav
        assert tabnav.count('class="active" aria-current="page"') == 1


async def test_default_tab_is_general(client):
    response = await client.get("/settings")
    assert response.status_code == 200
    assert "App SSH identity" in response.text
    assert "LDAP login" not in response.text
    assert "AI assistant" not in response.text


async def test_unknown_tab_falls_back_to_general(client):
    response = await client.get("/settings?tab=not-a-real-tab")
    assert response.status_code == 200
    assert "App SSH identity" in response.text


async def test_security_tab_has_audit_log_not_general_or_checks_content(client):
    response = await client.get("/settings?tab=security")
    assert response.status_code == 200
    assert "Audit log" in response.text
    assert 'name="retention_days"' in response.text
    assert "App SSH identity" not in response.text
    assert "Dashboard trends" not in response.text


async def test_checks_tab_has_background_checks_and_retention(client):
    response = await client.get("/settings?tab=checks")
    assert response.status_code == 200
    assert "Dashboard trends" in response.text
    assert "Update run history" in response.text
    assert "Monitoring history" in response.text
    assert 'name="ssh_connect_timeout"' in response.text
    assert "App SSH identity" not in response.text
    # Audit log retention moved to the Security tab — not shown here anymore.
    assert 'id="retention_days"' not in response.text


async def test_integrations_tab_has_syslog_ldap_and_oidc(client):
    response = await client.get("/settings?tab=integrations")
    assert response.status_code == 200
    assert "Syslog forwarding" in response.text
    assert "LDAP login" in response.text
    assert "OIDC login" in response.text
    assert "AI assistant" not in response.text
    # On (verified) by default — an unchecked box would silently disable
    # certificate verification, the opposite of the safe default.
    assert 'name="ldap_tls_verify" checked' in response.text


async def test_ai_tab_has_ai_assistant_content(client):
    response = await client.get("/settings?tab=ai")
    assert response.status_code == 200
    assert "AI assistant" in response.text
    assert "Token limits" in response.text
    assert "LDAP login" not in response.text


async def test_saving_audit_retention_redirects_back_to_security_tab(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/audit-retention",
        data={"retention_days": "10", "csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings?tab=security"


async def test_saving_background_checks_redirects_back_to_checks_tab(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/background-checks",
        data={
            "csrf_token": csrf_token,
            "ssh_connect_timeout": "15",
            "update_timeout_seconds": "900",
            "reachability_check_interval_seconds": "30",
            "facts_refresh_interval_seconds": "1800",
            "monitoring_interval_seconds": "60",
            "reachability_check_concurrency": "10",
            "notification_condition_check_interval_seconds": "60",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings?tab=checks"

    page = await client.get("/settings?tab=checks")
    assert 'id="ssh_connect_timeout"' in page.text
    ssh_timeout_field = re.search(r'id="ssh_connect_timeout"[^>]*>', page.text)
    assert ssh_timeout_field is not None
    assert 'value="15"' in ssh_timeout_field.group(0)


async def test_saving_one_checks_section_keeps_fields_it_does_not_carry(client):
    """Regression: the Checks tab splits the background-check fields across
    several section forms posting to the same route; one that doesn't carry
    a field (here the condition-check interval) must keep it, not fail."""
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/background-checks",
        data={"csrf_token": csrf_token, "ssh_connect_timeout": "15"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    page = await client.get("/settings?tab=checks")
    field = re.search(r'id="ssh_connect_timeout"[^>]*>', page.text)
    assert field is not None
    assert 'value="15"' in field.group(0)


async def test_background_checks_rejects_out_of_range_values(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/background-checks",
        data={
            "csrf_token": csrf_token,
            "ssh_connect_timeout": "9999",
            "update_timeout_seconds": "900",
            "reachability_check_interval_seconds": "30",
            "facts_refresh_interval_seconds": "1800",
            "monitoring_interval_seconds": "60",
            "reachability_check_concurrency": "10",
            "notification_condition_check_interval_seconds": "60",
        },
    )
    assert response.status_code == 200
    assert "must be between" in response.text


async def test_saving_ldap_settings_redirects_back_to_integrations_tab(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/ldap",
        data={"csrf_token": csrf_token, "ldap_enabled": ""},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings?tab=integrations"


async def test_disabling_ldap_tls_verify_persists(client, db_session_factory):
    from sqlalchemy import select

    from app.db.models.app_settings import AppSettings

    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    await client.post(
        "/settings/ldap",
        data={"csrf_token": csrf_token, "ldap_enabled": ""},  # ldap_tls_verify omitted = unchecked
        follow_redirects=False,
    )

    async with db_session_factory() as db:
        result = await db.execute(select(AppSettings))
        app_settings = result.scalar_one()
        assert app_settings.ldap_tls_verify is False

    response = await client.get("/settings?tab=integrations")
    assert 'name="ldap_tls_verify" checked' not in response.text


async def test_saving_oidc_provider_name_persists(client, db_session_factory):
    from sqlalchemy import select

    from app.db.models.app_settings import AppSettings

    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    await client.post(
        "/settings/oidc",
        data={
            "csrf_token": csrf_token,
            "oidc_provider_name": "Entra ID",
            "oidc_expected_issuer": " https://login.example.com/abc/v2.0 ",
            "oidc_username_claim": "preferred_username",
            "oidc_scopes": "openid profile",
        },
        follow_redirects=False,
    )

    async with db_session_factory() as db:
        result = await db.execute(select(AppSettings))
        app_settings = result.scalar_one()
        assert app_settings.oidc_provider_name == "Entra ID"
        assert app_settings.oidc_expected_issuer == "https://login.example.com/abc/v2.0"

    response = await client.get("/settings?tab=integrations")
    assert 'value="Entra ID"' in response.text


async def test_login_button_shows_the_configured_oidc_provider_name(
    anonymous_client, db_session_factory
):
    from app.db.models.app_settings import AppSettings

    async with db_session_factory() as db:
        db.add(
            AppSettings(
                oidc_enabled=True,
                oidc_provider_name="Entra ID",
                oidc_issuer_url="https://idp.example.com",
                oidc_client_id="client-id",
            )
        )
        await db.commit()

    response = await anonymous_client.get("/login")
    assert "Log in with Entra ID" in response.text
    assert "Log in with OIDC" not in response.text


def _serve_discovery(monkeypatch: pytest.MonkeyPatch, issuer: str) -> None:
    """The provider at idp.example.com answers with a discovery document
    whose `issuer` is `issuer`."""
    document = {
        "issuer": issuer,
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "jwks_uri": "https://idp.example.com/jwks",
    }

    send = httpx2.AsyncClient.send

    async def answer(
        self: httpx2.AsyncClient, request: httpx2.Request, **kwargs: Any
    ) -> httpx2.Response:
        if request.url.host != "idp.example.com":  # the test's own client
            return await send(self, request, **kwargs)
        return httpx2.Response(200, json=document, request=request)

    monkeypatch.setattr(httpx2.AsyncClient, "send", answer)


@pytest.mark.parametrize(
    ("issuer", "expected", "accepted"),
    [
        ("https://idp.example.com", None, True),
        ("https://idp.example.com/", None, True),
        ("http://idp.example.com", None, False),
        ("https://other.example.com", None, False),
        ("https://other.example.com", "https://other.example.com", True),
        ("https://idp.example.com", "https://other.example.com", False),
    ],
)
async def test_oidc_test_reports_another_issuer_than_the_configured_one(
    monkeypatch: pytest.MonkeyPatch, issuer: str, expected: str | None, accepted: bool
) -> None:
    from app.auth.oidc import check_discovery
    from app.db.models.app_settings import AppSettings

    _serve_discovery(monkeypatch, issuer)
    app_settings = AppSettings(
        oidc_issuer_url="https://idp.example.com",
        oidc_expected_issuer=expected,
        oidc_client_id="client-id",
    )

    if accepted:
        assert await check_discovery(app_settings) == issuer
    else:
        with pytest.raises(ValueError, match="calls itself"):
            await check_discovery(app_settings)


@pytest.mark.parametrize("expected", ["http://idp.example.com", None])
async def test_oidc_login_needs_the_issuer_the_provider_reports(
    anonymous_client: httpx2.AsyncClient,
    db_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
    expected: str | None,
) -> None:
    from sqlalchemy import select

    from app.db.models.app_settings import AppSettings
    from app.db.models.audit_log import AuditLogEntry

    async with db_session_factory() as db:
        db.add(
            AppSettings(
                oidc_enabled=True,
                oidc_issuer_url="https://idp.example.com",
                oidc_expected_issuer=expected,
                oidc_client_id="client-id",
            )
        )
        await db.commit()

    _serve_discovery(monkeypatch, "http://idp.example.com")
    response = await anonymous_client.get("/auth/oidc/login", follow_redirects=False)

    if expected:
        assert response.headers["location"].startswith("https://idp.example.com/authorize?")
        return
    assert response.headers["location"] == "/login?oidc_error=discovery_failed"
    async with db_session_factory() as db:
        entry = (await db.scalars(select(AuditLogEntry))).one()
    assert "different issuer" in entry.summary


async def test_saving_ai_limits_redirects_back_to_ai_tab(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/ai-limits",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings?tab=ai"


async def test_generating_ssh_key_redirects_back_to_general_tab(client):
    await client.get("/settings")
    csrf_token = client.cookies.get("csrftoken")
    response = await client.post(
        "/settings/ssh-key/generate",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings?tab=general"
