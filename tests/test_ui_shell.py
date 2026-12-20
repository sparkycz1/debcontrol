"""The page frame (base.html): the sidebar menu in sections, the
"Are you sure?" dialog, the loading bar and the speculation rules."""

from __future__ import annotations

import re
from pathlib import Path

from app.db.models.role import Permission
from app.web.routes import speculation

_STATIC_JS = Path(__file__).resolve().parent.parent / "app" / "web" / "static" / "js"


async def test_the_sidebar_groups_the_menu_in_sections(client):
    page = await client.get("/machines")
    assert page.status_code == 200
    sections = re.findall(r'<h2 class="nav-section-title">([^<]+)</h2>', page.text)
    assert sections == ["Overview", "Fleet", "Operations", "Administration"]
    assert '<a href="/machines" class="active" aria-current="page">' in page.text


async def test_a_section_with_nothing_allowed_is_left_out(client, login_as):
    await login_as(client, permissions={Permission.MACHINE_VIEW})
    page = await client.get("/machines")
    sections = re.findall(r'<h2 class="nav-section-title">([^<]+)</h2>', page.text)
    # API docs need no permission, so Administration stays with that one link.
    assert "Fleet" in sections
    assert 'href="/users"' not in page.text and 'href="/settings"' not in page.text


async def test_signed_in_pages_carry_the_speculation_rules(client):
    page = await client.get("/dashboard")
    assert page.headers["speculation-rules"] == f'"{speculation.PATH}"'
    rules = await client.get(speculation.PATH)
    assert rules.status_code == 200
    assert rules.headers["content-type"].startswith(speculation.MEDIA_TYPE)
    body = rules.json()
    assert "prerender" not in body  # prefetch only: no page runs unseen
    excluded = body["prefetch"][0]["where"]["and"][1]["not"]["href_matches"]
    assert "/logout" in excluded and "/api/*" in excluded

    api = await client.get("/api/v1/account")
    assert "speculation-rules" not in api.headers


async def test_the_login_page_has_no_speculation_rules(anonymous_client):
    page = await anonymous_client.get("/login")
    assert "speculation-rules" not in page.headers
    assert (await anonymous_client.get(speculation.PATH)).status_code in (303, 401)


async def test_the_frame_ships_the_dialog_texts_and_the_scripts(client):
    page = await client.get("/dashboard")
    assert '<template id="confirm-dialog" data-confirm="Confirm"' in page.text
    assert 'data-cancel="Cancel"' in page.text
    assert 'id="request-progress"' in page.text
    assert "js/confirm.js" in page.text and "js/ux.js" in page.text


def test_no_script_of_ours_calls_window_confirm():
    """confirm.js asks with a <dialog>; a bare window.confirm elsewhere
    would bring the browser's own box back."""
    offenders = [
        path.name
        for path in _STATIC_JS.glob("*.js")
        if not path.name.endswith(".min.js")
        and not path.name.startswith(("xterm", "swagger"))
        and "window.confirm(" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
