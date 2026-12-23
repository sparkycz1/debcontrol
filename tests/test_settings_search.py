"""Finding a setting (`app.services.settings_index`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from app.db.models.role import Permission
from app.services.settings_index import SECTIONS
from tests.test_api_v1_extended import _api_token

_TEMPLATES = Path("app/web/templates/settings")
_FIELD = re.compile(r'<label for="([^"{]+)">\{\{ t\(request, "([^"]+)"')
_HEADING = re.compile(r'<section[^>]*id="([^"]+)"[^>]*>\s*<h2>\{\{ t\(request, "([^"]+)"')


@pytest.mark.parametrize("tab", ["general", "checks", "security", "integrations", "ai", "update"])
def test_every_field_of_a_tab_can_be_found(tab: str) -> None:
    source = (_TEMPLATES / f"_{tab}.html").read_text(encoding="utf-8")
    sections = [s for s in SECTIONS if s.tab == tab]
    fields = {(o.anchor, o.label) for s in sections for o in s.options}
    assert set(_FIELD.findall(source)) <= fields
    assert set(_HEADING.findall(source)) == {(s.anchor, s.label) for s in sections}
    assert source.count("<h2>") == len(sections), "a section without an id"


async def test_every_result_leads_to_something_on_the_page(client: Any) -> None:
    for section in SECTIONS:
        page = (await client.get(f"/settings?tab={section.tab}")).text
        assert page.count(f'id="{section.anchor}"') == 1, section.anchor
        for option in section.options:
            if not option.anchor.startswith("fleet_summary_"):  # needs an AI provider
                assert page.count(f'id="{option.anchor}"') == 1, f"{section.tab}#{option.anchor}"


async def test_the_search_box(client: Any) -> None:
    results = (await client.get("/settings/search?q=allowed networks")).text
    assert "/settings?tab=security#login_allowed_networks" in results
    assert results.count("<li>") == 1
    # More words, and a field's name in the API.
    assert "#ldap" in (await client.get("/settings/search?q=active directory")).text
    assert "#update_timeout_seconds" in (
        await client.get("/settings/search?q=update_timeout_seconds")
    ).text
    # Without JavaScript the page itself has them.
    assert "#oidc_client_id" in (await client.get("/settings?q=client id")).text
    nothing = (await client.get("/settings/search?q=<b>zzz")).text
    assert "&lt;b&gt;zzz" in nothing
    assert "<li>" not in nothing
    assert (await client.get("/settings/search?q=")).text.strip() == ""

    await client.get("/account")
    csrf = client.cookies.get("csrftoken")
    await client.post("/account/locale", data={"locale": "cs", "csrf_token": csrf})
    czech = (await client.get("/settings/search?q=pristup jen z techto siti")).text
    assert "#login_allowed_networks" in czech


async def test_settings_in_the_whole_apps_search(client: Any, login_as: Any) -> None:
    headers = await _api_token(client)
    groups = (await client.get("/api/v1/search?q=lockout", headers=headers)).json()
    found = str(groups)
    assert "/settings?tab=security#login_lockout_minutes" in found

    await login_as(client, username="viewer", permissions={Permission.MACHINE_VIEW})
    assert "login_lockout" not in (await client.get("/search?q=lockout")).text
    assert (await client.get("/settings/search?q=lockout")).status_code == 403
