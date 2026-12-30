"""Per-user UI language — a self-contained JSON file per locale under
`app/i18n/locales/`, auto-discovered at process start. Adding a language
needs **no code change**: drop a new `<code>.json` file next to `en.json`
(same `strings` keys, translated — partial is fine, see `translate()`'s
fallback) and it appears in every "Language" picker automatically, for
every account, the next time the app restarts.

File shape:

    {
      "meta": {"code": "cs", "label": "Čeština"},
      "strings": {"nav.dashboard": "Přehled", "...": "..."}
    }

`meta.code` must match the filename stem (`cs.json` → `"code": "cs"`) — a
defensive check, not just convention, so a renamed or copy-pasted file
fails loudly (skipped, logged) at startup instead of silently registering
under the wrong code.

Lookup order for any single key (`translate()`): the requested locale's
own string → the default locale's (English) → the literal key itself. A
locale file that's missing a key — translation still catching up, or
someone only translated part of the app — degrades to readable English
rather than a blank string or a crash, the same "never worse than doing
nothing" defensive style `app.ssh.facts` already uses for an unreadable
fact.

Plurals: when a call passes an integer `count`, `translate()` first looks
for `<key>.<category>` — the CLDR plural category of `count` in that
locale (`plural_category()`: English has `one`/`other`, Czech
`one`/`few`/`other`) — then falls back to `<key>` itself. So a string only
needs plural variants in the languages whose grammar needs them
(`"roles.assigned_to.one"`, `".few"`, `".other"` in cs.json), and every
existing single-form key keeps working unchanged.

Deliberately not `gettext`/Babel: this app has no other i18n need (dates
render in `Settings.tz`, not per-locale — see `app.web.templating.
local_time`) and a flat JSON key→string map is the lowest-friction format
for a contributor with no Python/Babel tooling to send a translation for.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

LOCALES_DIR = Path(__file__).resolve().parent / "locales"

# The locale every account starts on, and the fallback for any key a
# non-default locale doesn't have (yet, or ever). Must always have a
# corresponding en.json — see _registry()'s own guard if it somehow doesn't.
DEFAULT_LOCALE_CODE = "en"


@dataclass(frozen=True)
class Locale:
    code: str
    label: str  # Native name, e.g. "Čeština" — shown in the picker, not "Czech".
    strings: dict[str, str]


def _load_locale_file(path: Path) -> Locale | None:
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("i18n: skipping unreadable locale file %s: %s", path, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("i18n: skipping %s — not a JSON object", path)
        return None
    meta, strings = data.get("meta"), data.get("strings")
    if not isinstance(meta, dict) or not isinstance(strings, dict):
        logger.warning("i18n: skipping %s — missing/malformed \"meta\" or \"strings\"", path)
        return None
    code, label = meta.get("code"), meta.get("label")
    if not isinstance(code, str) or not code or not isinstance(label, str) or not label:
        logger.warning("i18n: skipping %s — meta.code/meta.label must be non-empty strings", path)
        return None
    if code != path.stem:
        logger.warning(
            'i18n: skipping %s — meta.code %r doesn\'t match its filename ("%s.json" expected)',
            path,
            code,
            code,
        )
        return None
    return Locale(
        code=code,
        label=label,
        strings={k: v for k, v in strings.items() if isinstance(k, str) and isinstance(v, str)},
    )


@lru_cache
def _registry() -> dict[str, Locale]:
    """Every valid locale file under `LOCALES_DIR`, keyed by code — parsed
    once per process (each web/worker/beat process loads its own copy, same
    as `app.web.os_logos`'s badge icons). Restart to pick up an added or
    edited locale file."""
    locales: dict[str, Locale] = {}
    if LOCALES_DIR.is_dir():
        for path in sorted(LOCALES_DIR.glob("*.json")):
            locale = _load_locale_file(path)
            if locale is not None:
                locales[locale.code] = locale
    if DEFAULT_LOCALE_CODE not in locales:
        # Should be unreachable — en.json ships with the app — but a
        # corrupt default locale file must never take the whole app down
        # over a translation, only degrade every string to its raw key.
        logger.error(
            "i18n: %s.json is missing or invalid — falling back to raw keys", DEFAULT_LOCALE_CODE
        )
        locales[DEFAULT_LOCALE_CODE] = Locale(code=DEFAULT_LOCALE_CODE, label="English", strings={})
    return locales


def available_locales() -> list[Locale]:
    """Every usable locale — English first, the rest alphabetized by their
    own native label. What a "Language" `<select>` should iterate."""
    locales = _registry()
    default = locales[DEFAULT_LOCALE_CODE]
    rest = sorted(
        (locale for locale in locales.values() if locale.code != DEFAULT_LOCALE_CODE),
        key=lambda locale: locale.label,
    )
    return [default, *rest]


def get_locale(code: str | None, *, default: str | None = None) -> Locale:
    """The requested locale, or a fallback if `code` is `None`/unknown — a
    user who never chose one, or whose chosen locale's file was since
    removed (see `User.locale`'s own docstring).

    `default` is the deploy-wide starting locale (`Settings.default_locale`,
    `DEFAULT_LANGUAGE` — what a fresh account or an anonymous request
    should render in before anyone's picked a language for themselves), not
    the same thing as `DEFAULT_LOCALE_CODE` above (the translation-gap
    fallback, always English, never configurable). Omitted or itself
    unrecognized, this falls back to `DEFAULT_LOCALE_CODE` exactly as
    before."""
    locales = _registry()
    if code and code in locales:
        return locales[code]
    if default and default in locales:
        return locales[default]
    return locales[DEFAULT_LOCALE_CODE]


def plural_category(code: str, count: int) -> str:
    """The CLDR cardinal plural category of an integer `count` in locale
    `code` — only the integer rules, since counts here are always whole.
    Czech (and Slovak): 1 -> one, 2-4 -> few, everything else (0, 5+) ->
    other. English and any language without its own rule here: 1 -> one,
    else other."""
    n = abs(count)
    if code in ("cs", "sk"):
        if n == 1:
            return "one"
        if 2 <= n <= 4:
            return "few"
        return "other"
    return "one" if n == 1 else "other"


def _lookup(locale: Locale, key: str) -> str | None:
    template = locale.strings.get(key)
    if template is None and locale.code != DEFAULT_LOCALE_CODE:
        template = _registry()[DEFAULT_LOCALE_CODE].strings.get(key)
    return template


def translate(locale: Locale, key: str, /, **kwargs: object) -> str:
    """`locale`'s own string for `key`, falling back to the default
    locale's, falling back to the literal key itself — see module
    docstring. `**kwargs` are `str.format`-substituted into the result
    (`translate(locale, "greeting", name=user.display_name)` against a
    string like `"Hello, {name}!"`); a template referencing a placeholder
    no caller supplied is returned unsubstituted rather than raising —
    a translation typo should never break a page render."""
    template: str | None = None
    count = kwargs.get("count")
    if isinstance(count, int) and not isinstance(count, bool):
        # A plural form in *this* locale first (English's plural forms
        # don't fit another language's grammar), then the plain key.
        template = locale.strings.get(f"{key}.{plural_category(locale.code, count)}")
    if template is None:
        template = _lookup(locale, key)
    if template is None:
        return key
    if not kwargs:
        return template
    try:
        return template.format(**kwargs)
    except (KeyError, IndexError):
        return template


# `message.*`: the texts the app itself produces in English deep inside
# validation and background jobs, where no request (and so no language)
# is known — the REST API, the audit log and the web share them.
_MESSAGE_PREFIX = "message."
_PLACEHOLDER = re.compile(r"\{(\w+)\}")
_MAX_MESSAGE_LENGTH = 1000


@lru_cache
def _message_index() -> tuple[dict[str, str], list[tuple[str, re.Pattern[str], str]]]:
    """English text -> key, for messages with nothing to fill in, and
    `(fixed beginning, pattern, key)` for those with a `{placeholder}`."""
    exact: dict[str, str] = {}
    patterns: list[tuple[str, re.Pattern[str], str]] = []
    for key, text in _registry()[DEFAULT_LOCALE_CODE].strings.items():
        if not key.startswith(_MESSAGE_PREFIX):
            continue
        parts = _PLACEHOLDER.split(text)  # fixed text, name, fixed text, ...
        if len(parts) == 1:
            exact[text] = key
            continue
        pattern = "".join(
            f"(?P<{part}>.+)" if index % 2 else re.escape(part) for index, part in enumerate(parts)
        )
        patterns.append((parts[0], re.compile(pattern), key))
    return exact, patterns


def translate_message(locale: Locale, message: str) -> str:
    """`message` — one of the app's own English texts — in `locale`.
    Anything it doesn't know (what a server or a library said) comes
    back unchanged."""
    message = message.removeprefix("Value error, ")  # pydantic's own prefix
    if locale.code == DEFAULT_LOCALE_CODE or len(message) > _MAX_MESSAGE_LENGTH:
        return message
    exact, patterns = _message_index()
    if key := exact.get(message):
        return translate(locale, key)
    for beginning, pattern, key in patterns:
        if message.startswith(beginning) and (match := pattern.fullmatch(message)):
            return translate(locale, key, **match.groupdict())
    return message
