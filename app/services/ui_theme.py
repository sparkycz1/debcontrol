"""The colour theme each account sees: dark, light, or whatever the
operating system says (`system`, through `prefers-color-scheme`).

Stored on the account (`User.theme`, set by the header toggle, the
Account page or `POST /api/v1/account/theme`), so it follows the person to
another browser. The `theme` cookie keeps the last choice for pages shown
before sign-in (the login page) and for an account that never chose; dark
stays the default for both, as it always was."""

from __future__ import annotations

from typing import Any

DARK = "dark"
LIGHT = "light"
SYSTEM = "system"
CHOICES = (DARK, LIGHT, SYSTEM)
DEFAULT = DARK
# What the header toggle switches to next.
NEXT = {DARK: LIGHT, LIGHT: SYSTEM, SYSTEM: DARK}


def normalize(value: str | None) -> str | None:
    """One of `CHOICES`, or None for anything else."""
    return value if value in CHOICES else None


def resolve(user: Any, cookie: str | None) -> str:
    """The account's choice, else the cookie's, else dark."""
    return normalize(getattr(user, "theme", None)) or normalize(cookie) or DEFAULT
