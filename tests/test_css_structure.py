"""style.css keeps its cascade layers, its nesting and its size containers.

The stylesheet is split into two cascade layers (`base`, `components`,
0.160.0+). A rule written after the last layer block would be unlayered and
beat every layered rule regardless of specificity, which is easy to do by
accident when appending to the end of the file, so this checks that only
the deliberate exception (the cross-document view transition switch) lives
outside them. It also checks the named size containers the `@container`
queries rely on.
"""

from __future__ import annotations

import re
from pathlib import Path

STYLE = Path(__file__).resolve().parent.parent / "app" / "web" / "static" / "css" / "style.css"


def _without_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _top_level_blocks(css: str) -> list[str]:
    """The preludes of the top-level statements and blocks, in order."""
    preludes: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(css):
        if char == "{":
            if depth == 0:
                preludes.append(css[start:index].strip())
            depth += 1
        elif char == "}":
            depth -= 1
            assert depth >= 0, "unbalanced braces in style.css"
            if depth == 0:
                start = index + 1
        elif char == ";" and depth == 0:
            preludes.append(css[start : index + 1].strip())
            start = index + 1
    assert depth == 0, "unbalanced braces in style.css"
    return preludes


def test_the_layer_order_is_declared_first() -> None:
    preludes = _top_level_blocks(_without_comments(STYLE.read_text(encoding="utf-8")))
    assert preludes[0] == "@layer base, components;"


def test_every_rule_sits_in_a_layer() -> None:
    preludes = _top_level_blocks(_without_comments(STYLE.read_text(encoding="utf-8")))
    outside = [
        prelude
        for prelude in preludes[1:]
        if prelude not in {"@layer base", "@layer components"}
    ]
    # Only the view transition switch, which is not a style to layer.
    assert outside == ["@media (prefers-reduced-motion: no-preference)"]


def test_container_queries_name_their_container() -> None:
    css = _without_comments(STYLE.read_text(encoding="utf-8"))
    assert "container: main / inline-size;" in css
    assert "container: cards / inline-size;" in css
    queries = re.findall(r"@container\s+([^\s(]*)\s*\(", css)
    assert queries, "expected @container queries"
    # An unnamed query would match whichever container is nearest, which
    # changes meaning as soon as another one is added around it.
    assert set(queries) <= {"main", "cards"}


def _luminance(color: str) -> float:
    channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    red, green, blue = (
        c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels
    )
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def test_white_button_text_is_readable_in_both_themes() -> None:
    """WCAG 1.4.3: 4.5:1 for normal text."""
    css = STYLE.read_text(encoding="utf-8")
    fills = re.findall(
        r"--color-(?:accent|danger)-fill[a-z-]*: light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\)", css
    )

    assert len(fills) == 4
    for fill in (color for pair in fills for color in pair):
        assert 1.05 / (_luminance(fill) + 0.05) >= 4.5, fill
