"""Defence in depth behind the CSP on the browser side: htmx runs no
script and evaluates no expression from a response, and debcontrol's own
JavaScript never hands an HTML string to the DOM (no DOM-XSS sink), so a
string a managed machine reported can never become markup or code."""

from __future__ import annotations

import json
import re
from pathlib import Path

from httpx2 import AsyncClient

from app.core import server_timing

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "app" / "web" / "templates"
JS = ROOT / "app" / "web" / "static" / "js"
# Vendored third-party bundles, copied verbatim (CLAUDE.md, item 9).
_VENDORED = {
    "htmx.min.js",
    "xterm.min.js",
    "xterm-addon-fit.min.js",
    "xterm-addon-webgl.min.js",
    "swagger-ui-bundle.js",
    "swagger-ui-standalone-preset.js",
}
_SINKS = re.compile(
    r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|"
    r"\beval\s*\(|new\s+Function\s*\(|DOMParser|createContextualFragment|"
    r"parseHTMLUnsafe|setHTMLUnsafe"
)
# A sink with a reason. live-fleet.js parses the fleet grid it fetched
# from this same origin (a server-rendered, autoescaped page, exactly what
# htmx itself would swap in) and moves nodes, never strings, into the page.
# command-palette.js parses the /search page the same way and copies
# only text out of it (textContent). trusted-types.js names the two
# inert-parse sinks its enforced default policy lets through.
_ALLOWED_SINKS = {
    ("live-fleet.js", "DOMParser"),
    ("command-palette.js", "DOMParser"),
    ("trusted-types.js", "DOMParser"),
    ("trusted-types.js", "parseHTMLUnsafe"),
}
# Fragments that do contain a <script>, each only ever part of a full page
# (a macro or an {% include %}), never an htmx swap target's response.
_FULL_PAGE_ONLY = {
    "partials/terminal.html",
    "partials/_js_i18n.html",
    "settings/_update.html",
    "docker/fleet/_layout.html",
    "machines/docker/_layout.html",
}


def test_htmx_config_keeps_htmx_2_safety_and_behaviour() -> None:
    base = (TEMPLATES / "base.html").read_text()
    match = re.search(r"<meta name=\"htmx-config\" content='([^']*)'>", base)
    assert match is not None
    config = json.loads(match.group(1))
    # Only the hardening extension may register (it turns eval off).
    assert config["extensions"] == "debcontrol-hardening"
    assert config["history"] is False
    assert config["includeIndicatorCSS"] is False
    assert config["defaultTimeout"] == 0
    assert config["noSwap"] == [204, 304, "4xx", "5xx"]
    hardening = (JS / "htmx-hardening.js").read_text()
    assert 'registerExtension("debcontrol-hardening"' in hardening
    assert "api.initSecurity(null, refuse, refuse)" in hardening
    assert base.index("'js/htmx.min.js'") < base.index("'js/htmx-hardening.js'")


def test_vendored_htmx_is_4() -> None:
    assert 'version="4.0.2"' in (JS / "htmx.min.js").read_text()


def test_no_template_relies_on_htmx_eval() -> None:
    for path in TEMPLATES.rglob("*.html"):
        text = path.read_text()
        assert "hx-on" not in text.replace("hx-on`", ""), path
        assert not re.search(r'hx-trigger="[^"]*\[', text), path
        assert not re.search(r"hx-(vals|headers|confirm)=['\"]js:", text), path
        # htmx 2 names that htmx 4 no longer reads.
        assert "hx-disabled-elt" not in text, path
        assert "hx-disinherit" not in text and "hx-inherit=" not in text, path


def test_fragments_carry_no_script() -> None:
    for path in TEMPLATES.rglob("*.html"):
        name = path.relative_to(TEMPLATES).as_posix()
        fragment = name.startswith("partials/") or Path(name).name.startswith("_")
        if fragment and name not in _FULL_PAGE_ONLY:
            assert "<script" not in path.read_text(), name


def test_own_javascript_has_no_html_sinks() -> None:
    for path in sorted(JS.glob("*.js")):
        if path.name in _VENDORED:
            continue
        for found in _SINKS.finditer(path.read_text()):
            assert (path.name, found.group(0)) in _ALLOWED_SINKS, f"{path.name}: {found.group(0)}"


def test_server_timing_header_shape() -> None:
    timing = server_timing.start()
    timing.db_seconds = 0.0123
    timing.queries = 3
    header = timing.header()
    assert header.startswith("app;dur=")
    assert 'db;dur=12.3;desc="3 queries"' in header


async def test_server_timing_only_for_signed_in(
    client: AsyncClient, anonymous_client: AsyncClient
) -> None:
    signed_in = await client.get("/machines")
    assert signed_in.status_code == 200
    header = signed_in.headers["server-timing"]
    match = re.search(r'db;dur=[0-9.]+;desc="(\d+) queries"', header)
    assert match is not None
    assert int(match.group(1)) > 0
    assert "server-timing" not in (await anonymous_client.get("/login")).headers
