"""`t(...) | safe` marks a translation with HTML in it as ready to print, and
everything interpolated into it with it: each value has to be escaped on its
own (`name=(machine.name | e)`)."""

from __future__ import annotations

from pathlib import Path

from jinja2 import nodes

from app.web.templating import templates

TEMPLATES = Path("app/web/templates")
# The only thing printed as it is: an SVG drawn by the server itself.
_OWN_HTML = {("auth/totp_enroll.html", "qr_svg")}
# Chosen from fixed translations by the template itself.
_FIXED_WORDS = {"action_word"}
_HARMLESS_FILTERS = {"e", "length", "int", "round", "local_time"}


def _is_harmless(value: nodes.Expr) -> bool:
    match value:
        case nodes.Const():
            return True
        case nodes.Name():
            return value.name in _FIXED_WORDS
        case nodes.Filter():
            return value.name in _HARMLESS_FILTERS
        case nodes.CondExpr():
            return _is_harmless(value.expr1) and (
                value.expr2 is None or _is_harmless(value.expr2)
            )
        case nodes.Call(node=nodes.Name(name="t")):
            return all(_is_harmless(argument.value) for argument in value.kwargs)
    return False


def test_every_value_in_a_safe_translation_is_escaped() -> None:
    unescaped = []
    for path in sorted(TEMPLATES.rglob("*.html")):
        name = path.relative_to(TEMPLATES).as_posix()
        tree = templates.env.parse(path.read_text(encoding="utf-8"))
        for safe in tree.find_all(nodes.Filter):
            if safe.name != "safe" or safe.node is None:
                continue
            if isinstance(safe.node, nodes.Name) and (name, safe.node.name) in _OWN_HTML:
                continue
            if not _is_harmless(safe.node):
                unescaped.append(f"{name}:{safe.lineno}")

    assert unescaped == []
