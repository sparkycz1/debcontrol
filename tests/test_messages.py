"""The app's own English messages (form validation, background jobs) in
the reader's language — `app.i18n.translate_message`."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from app.i18n import DEFAULT_LOCALE_CODE, available_locales, get_locale, translate_message

_ROUTES = Path(__file__).resolve().parent.parent / "app" / "web" / "routes"
_PLACEHOLDER = re.compile(r"\{(\w+)\}")
_CS = get_locale("cs")


def test_known_unknown_and_filled_in_messages() -> None:
    assert translate_message(_CS, "Invalid code.") == "Neplatný kód."
    assert translate_message(_CS, "Value error, Invalid code.") == "Neplatný kód."
    assert translate_message(_CS, 'A user named "eva" already exists.') == (
        "Uživatel „eva“ už existuje."
    )
    assert translate_message(_CS, "A runbook has at most 12 steps.") == (
        "Runbook může mít nejvýš 12 kroků."
    )
    # Not ours: what a server said is shown as it came.
    assert translate_message(_CS, "E: Unable to locate package x") == (
        "E: Unable to locate package x"
    )
    assert translate_message(get_locale("en"), "Value error, Invalid code.") == "Invalid code."


def test_every_language_has_every_message_with_the_same_placeholders() -> None:
    english = {
        key: text
        for key, text in get_locale(DEFAULT_LOCALE_CODE).strings.items()
        if key.startswith("message.")
    }
    assert english
    for locale in available_locales():
        for key, text in english.items():
            assert key in locale.strings, f"{locale.code}: {key}"
            assert set(_PLACEHOLDER.findall(locale.strings[key])) == set(
                _PLACEHOLDER.findall(text)
            ), f"{locale.code}: {key}"


def _text_of(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            str(part.value) if isinstance(part, ast.Constant) else "7" for part in node.values
        )
    return None


def _shown_errors(tree: ast.AST) -> list[str]:
    """Texts written out as `errors.append("...")`, `errors=["..."]`,
    `error="..."` or `error = "..."`."""
    found: list[ast.expr] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "errors"
        ):
            found.extend(node.args)
        elif isinstance(node, ast.keyword) and node.arg in ("error", "errors"):
            found.extend(node.value.elts if isinstance(node.value, ast.List) else [node.value])
        elif isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "error" for target in node.targets
        ):
            found.append(node.value)
    return [text for text in map(_text_of, found) if text and " " in text]


@pytest.mark.parametrize(
    "path",
    [p for p in sorted(_ROUTES.glob("*.py")) if not p.name.startswith("api_v1")],
    ids=lambda p: p.stem,
)
def test_every_error_a_page_shows_is_translated(path: Path) -> None:
    untranslated = [
        text
        for text in _shown_errors(ast.parse(path.read_text(encoding="utf-8")))
        if translate_message(_CS, text) == text and re.search(r"[A-Za-z]", text)
    ]
    assert not untranslated, "add a message.* key to every locale file"
