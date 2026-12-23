"""A script only one kind of page needs is loaded by that page, not by
base.html: a template that uses a script's `data-` hooks must be shown on a
page that loads the script."""

from __future__ import annotations

from pathlib import Path

import pytest
from httpx2 import AsyncClient

TEMPLATES = Path("app/web/templates")

# script -> the hook it looks for, and the pages that load it.
PAGE_SCRIPTS = {
    "ai-chat": (("data-ai-compose", "data-copy-text"), {"ai/conversation.html"}),
    "model-picker": (("data-model-search",), {"settings/index.html"}),
    "smtp-encryption": (("data-smtp-encryption",), {"settings/index.html"}),
    "checklist-filter": (
        ("data-checklist-filter",),
        {"notifications/rule_form.html", "scheduling/maintenance_form.html"},
    ),
    "notification-conditions": (("data-condition-add",), {"notifications/rule_form.html"}),
    "notification-delivery": (("data-delivery-for",), {"notifications/rule_form.html"}),
}
# A partial with a hook -> the page it is part of.
SHOWN_ON = {
    "partials/ai_messages_panel.html": "ai/conversation.html",
    "settings/_ai.html": "settings/index.html",
    "settings/_integrations.html": "settings/index.html",
}


@pytest.mark.parametrize("script", PAGE_SCRIPTS)
def test_a_page_that_needs_a_script_loads_it(script: str) -> None:
    hooks, pages = PAGE_SCRIPTS[script]
    texts = {
        path.relative_to(TEMPLATES).as_posix(): path.read_text(encoding="utf-8")
        for path in TEMPLATES.rglob("*.html")
    }
    using = {name for name, text in texts.items() if any(hook in text for hook in hooks)}
    loading = {name for name, text in texts.items() if f"static_url('js/{script}.js')" in text}

    assert using
    assert {SHOWN_ON.get(name, name) for name in using} == pages
    assert loading == pages


async def test_settings_tabs_load_their_scripts(client: AsyncClient) -> None:
    mail = await client.get("/settings?tab=integrations")
    models = await client.get("/settings?tab=ai")

    assert "js/smtp-encryption.js" in mail.text and "js/model-picker.js" not in mail.text
    assert "js/model-picker.js" in models.text and "js/smtp-encryption.js" not in models.text
