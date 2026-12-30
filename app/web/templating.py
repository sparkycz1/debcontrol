"""Shared Jinja2 templates instance (kept separate from `app.main` so it can be
imported from routers without a circular dependency)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo

import mistune
from fastapi import Request
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from jinja2.runtime import Context
from markupsafe import Markup, escape

from app.core.config import get_settings
from app.core.timezones import zone
from app.core.version import APP_VERSION, get_git_commit
from app.db.models.role import Permission
from app.i18n import DEFAULT_LOCALE_CODE, get_locale, translate_message
from app.i18n import translate as _translate
from app.services import (
    acknowledgements,
    audit_subject,
    docker_overview,
    fleet_overview,
    live_overview,
    machine_health,
    network_units,
    ui_theme,
)
from app.ssh import proxmox
from app.ssh.onboarding import SUDO_COMMAND_LIST
from app.ssh.updates import reboot_hint_packages
from app.web import charts
from app.web.branding import favicon_href, logo_src
from app.web.flash import read_flash
from app.web.os_logos import badge_for

if TYPE_CHECKING:
    from app.db.models.user import User

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
# The lines that only hold `{% if %}`, `{% for %}` and the like leave nothing
# behind in the page. Every row of a long table repeats them.
templates.env.trim_blocks = True
templates.env.lstrip_blocks = True
templates.env.autoescape = True
# Templates only change with a new image (and a restart), so Jinja need not
# stat every template file again on each render to see whether it changed.
templates.env.auto_reload = False
# Typed loosely on purpose: Jinja infers its globals' value type from its
# own defaults, and these hold every kind of helper.
template_globals: dict[str, Any] = templates.env.globals


def _display_zone(tz_name: str) -> ZoneInfo:
    """Cached per zone name (`app.core.timezones.zone`) so a template
    rendering many timestamps in a loop doesn't re-resolve the zone
    database on every one. Falls back to UTC for an unset or unrecognized
    `TZ` — see `Settings.tz`."""
    return zone(tz_name)


def local_time(value: datetime | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
    """Render a stored datetime in the configured `TZ` (default UTC).

    Every datetime this app writes to the DB is UTC, naive or not — a naive
    one is treated as UTC rather than local time. Include `%Z` in `fmt` to
    print the zone's abbreviation instead of hardcoding "UTC" in the
    template. Returns "—" for `None` so callers don't need their own
    `if value else "—"` ternary.
    """
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(_display_zone(get_settings().tz)).strftime(fmt)


templates.env.filters["local_time"] = local_time


def token_count(value: int | None) -> str:
    """A token total grouped in threes ("12 345"), or "—" for none."""
    if not value:
        return "—"
    return f"{value:,}".replace(",", "\u202f")


templates.env.filters["token_count"] = token_count


def to_local_input(value: datetime | None) -> str:
    """A stored UTC timestamp as a `<input type="datetime-local">` value in
    the configured `TZ` (the zone every other timestamp is shown in)."""
    return local_time(value, "%Y-%m-%dT%H:%M") if value is not None else ""


def parse_local_input(raw: str) -> datetime:
    """The inverse of `to_local_input`: a `datetime-local` value, read in
    the configured `TZ`, as an aware UTC datetime. Raises `ValueError`."""
    naive = datetime.fromisoformat(raw.strip())
    if naive.tzinfo is not None:
        return naive.astimezone(UTC)
    return naive.replace(tzinfo=_display_zone(get_settings().tz)).astimezone(UTC)


templates.env.filters["local_input"] = to_local_input


def format_uptime(seconds: int | None) -> str:
    """Render a machine's uptime as e.g. "12d 3h 4m" — the DB only stores
    the raw second count (`Machine.uptime_seconds`, from `/proc/uptime`)."""
    if seconds is None:
        return "—"
    days, remainder = divmod(int(seconds), 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


templates.env.filters["format_uptime"] = format_uptime


def from_epoch(value: int | float | None) -> datetime | None:
    """Epoch seconds (as Proxmox VE reports task times) -> an aware UTC
    datetime for `local_time`; None stays None."""
    if value is None:
        return None
    return datetime.fromtimestamp(value, UTC)


templates.env.filters["from_epoch"] = from_epoch


def from_iso(value: str | None) -> datetime | None:
    """An ISO 8601 string kept in a JSON column (a tune-up step's times)
    -> an aware datetime for `local_time`; empty or unreadable is None."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


templates.env.filters["from_iso"] = from_iso

templates.env.filters["os_badge"] = badge_for


def iso_list(timestamps: list[datetime]) -> list[str]:
    """`[t.isoformat() for t in timestamps]` — Jinja's `map` filter can read
    an attribute but not call a method, so this is the plain way to turn a
    list of datetimes into JS-parseable strings for `tojson` below (used by
    the Monitoring tab's hover-chart data attributes)."""
    return [t.isoformat() for t in timestamps]


templates.env.filters["iso_list"] = iso_list


def _chart(*args: Any, **kwargs: Any) -> charts.Chart:
    """`chart(...)` in a template: `app.web.charts.build_chart` with time
    labels rendered in the configured display zone."""
    kwargs.setdefault("time_label", local_time)
    return charts.build_chart(*args, **kwargs)


template_globals["chart"] = _chart
template_globals["sudo_command_list"] = SUDO_COMMAND_LIST
template_globals["level_for"] = fleet_overview.level_for


def _cert_days(expires_at: datetime) -> int:
    """Whole days until a certificate's `notAfter` (negative once expired)."""
    value = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)
    return int((value - datetime.now(UTC)).total_seconds() // 86400)


template_globals["cert_days"] = _cert_days
template_globals["chart_palette"] = charts.PALETTE
template_globals["ack_active"] = acknowledgements.is_active
template_globals["ack_durations"] = acknowledgements.DURATION_CHOICES


def strategy_label(request: Request, value: str | None) -> str:
    """An update run's strategy the way the forms name it."""
    key = f"updates.strategy.{value}"
    label = t(request, key)
    if label == key:
        return value or ""
    return label


template_globals["strategy_label"] = strategy_label


def short_duration(seconds: float | int | None) -> str:
    """`{{ seconds | short_duration }}` — "45 s", "12 min", "2 h 5 min"."""
    if seconds is None:
        return ""
    total = int(seconds)
    if total < 60:
        return f"{total} s"
    minutes = total // 60
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


templates.env.filters["short_duration"] = short_duration
template_globals["reboot_hint_packages"] = reboot_hint_packages
template_globals["noise_interfaces"] = charts.noise_interfaces
template_globals["display_zone_name"] = lambda: get_settings().tz or "UTC"
template_globals["secondary_sensors"] = charts.secondary_sensors


def proxmox_summary(machine: Any) -> dict[str, Any] | None:
    """The Proxmox VE / Backup Server / Mail Gateway / ZFS headline for a
    machine's Overview — None when it has none of them
    (`app.ssh.proxmox`)."""
    if not machine.has_proxmox_tab:
        return None
    running, total = proxmox.guest_counts(machine.pve_guests)
    backups = machine.pve_backups or {}
    cluster = machine.pve_cluster or {}
    pbs = machine.pbs_data or {}
    pmg = machine.pmg_data or {}
    stats = pmg.get("stats") or {}
    datastores = pbs.get("datastores") or []
    fullest = max(
        (d for d in datastores if d.get("used_percent") is not None),
        key=lambda d: d["used_percent"],
        default=None,
    )
    return {
        "product": machine.proxmox_product,
        "cluster_name": cluster.get("name"),
        "quorate": cluster.get("quorate"),
        "pbs": bool(machine.pbs_version),
        "pbs_fullest": fullest,
        "pbs_failures": len(proxmox.pbs_failures(machine.pbs_data)),
        "pmg": bool(machine.pmg_version),
        "pmg_mail": stats.get("count"),
        "pmg_spam": (stats.get("spamcount_in") or 0) if stats else None,
        "pmg_virus": (stats.get("viruscount_in") or 0) if stats else None,
        "pmg_backlog": proxmox.mail_queue_backlog(machine.pmg_data),
        "pmg_backlog_warn": proxmox.MAIL_QUEUE_WARN,
        "version": machine.pve_version,
        "has_guests": machine.pve_guests is not None,
        "guests_running": running,
        "guests_total": total,
        "pools": len(machine.zfs_pools or []),
        "unhealthy_pools": proxmox.unhealthy_pools(machine.zfs_pools),
        "last_backup": proxmox.last_backup(machine.pve_backups),
        # Guests marked as deliberately not backed up are not counted.
        "not_backed_up": len(
            proxmox.split_not_backed_up(
                backups, machine.pve_backup_exempt, machine.pve_guests
            )[0]
        ),
    }


template_globals["proxmox_summary"] = proxmox_summary
templates.env.filters["chart_value"] = charts.format_value
templates.env.filters["bytes"] = charts.format_bytes


def tojson_filter(value: object) -> Markup:
    """A minimal `tojson`, since plain `jinja2.Environment` (unlike Flask's)
    doesn't ship one. Escapes the characters that would otherwise break out
    of an HTML attribute or a `<script>` block — same character set Flask's
    own `tojson` escapes — so the result is safe inside a `<script
    type="application/json">` block or a *single*-quoted attribute, e.g.
    `data-series='{{ x | tojson }}'`. Never a double-quoted one: JSON's own
    `"` is left as is.
    """
    raw = json.dumps(value, default=str)
    escaped = (
        raw.replace("&", "\\u0026")
        .replace("'", "\\u0027")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return Markup(escaped)  # noqa: S704 - hand-escaped above, not raw interpolation


templates.env.filters["tojson"] = tojson_filter


# Deliberately NOT the `mistune.html` module-level convenience callable —
# that preset has `escape=False` (raw HTML in the source passes straight
# through unescaped), the opposite of what a stored-content renderer
# needs. `escape=True` here is what actually escapes a `<script>` in the
# source to inert text rather than executing it.
_markdown = mistune.create_markdown(escape=True)


def markdown_filter(text: str | None) -> Markup:
    """Renders `text` as Markdown to HTML — used for a machine's runbook
    (`Machine.runbook`). Raw HTML in the source is escaped to plain text,
    not passed through — a runbook is admin-authored (only
    `machine.manage` accounts can edit one) but there's no reason to trust
    it with markup injection just because of that; `javascript:`-scheme
    links are likewise stripped by mistune's own default link-safety
    check. `None`/empty renders as an empty string rather than an error,
    so a template can call this unconditionally."""
    if not text:
        return Markup("")
    html = _markdown(text)
    assert isinstance(html, str)
    return Markup(html)  # noqa: S704 - escape=True above, not raw interpolation


templates.env.filters["markdown"] = markdown_filter

# The AI assistant's answers: the same escaping renderer, plus the GitHub
# extras models habitually write (tables, ~~strikethrough~~). Raw HTML in
# a reply is escaped like everywhere else — a model's text is untrusted (it
# may quote command output from a machine), and a link can only point
# where mistune's link-safety check allows (no `javascript:`).
_markdown_rich = mistune.create_markdown(escape=True, plugins=["table", "strikethrough"])


def markdown_rich_filter(text: str | None) -> Markup:
    if not text:
        return Markup("")
    html = _markdown_rich(text)
    assert isinstance(html, str)
    return Markup(html)  # noqa: S704 - escape=True above, not raw interpolation


templates.env.filters["markdown_rich"] = markdown_rich_filter


def t(request: Request, key: str, **kwargs: object) -> str:
    """`{{ t(request, "nav.dashboard") }}` — the current request's language
    (`request.state.locale`, set by `app.auth.middleware` on every request,
    public or not) applied to `key`. See `app.i18n`'s module docstring for
    the lookup/fallback rules and the file format a new language file
    needs. `getattr(..., None)` rather than a direct attribute read: a
    handful of error-page renders (e.g. a raised `HTTPException` before the
    middleware runs, or a test hitting a route through a bare ASGI call)
    have no `request.state.locale` at all, and this should degrade to
    English then, not throw."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    return _translate(locale, key, **kwargs)


template_globals["t"] = t


def _ago_words(request: Request | None, value: datetime) -> str:
    """"5 min ago" in the reader's language; the date once it is over a
    month old. Kept true on an open page by static/js/relative-time.js."""
    locale = getattr(getattr(request, "state", None), "locale", None) or get_locale(None)
    minutes = int((datetime.now(UTC) - value).total_seconds() // 60)
    if minutes < 1:
        return _translate(locale, "time.ago.now")
    if minutes < 60:
        key, count = "minutes", minutes
    elif minutes < 60 * 24:
        key, count = "hours", minutes // 60
    else:
        count = minutes // (60 * 24)
        if count > 30:
            return local_time(value, "%Y-%m-%d")
        key = "day" if count == 1 else "days"
    return _translate(locale, f"time.ago.{key}", count=count)


def _ago_markup(request: Request | None, value: datetime | None) -> Markup:
    if value is None:
        return Markup("—")
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return Markup('<time datetime="{}" title="{}" data-ago>{}</time>').format(
        value.isoformat(), local_time(value, "%Y-%m-%d %H:%M:%S %Z"), _ago_words(request, value)
    )


@pass_context
def ago(context: Context, value: datetime | None) -> Markup:
    """`{{ x | ago }}`: how long ago, with the exact time in a tooltip."""
    return _ago_markup(context.get("request"), value)


def t_ago(request: Request, key: str, when: datetime | None, **kwargs: object) -> Markup:
    """`t(request, key, when=...)` with the time as `ago` shows it. The
    sentence itself is escaped like any other text."""
    before, _, after = t(request, key, when="\0", **kwargs).partition("\0")
    return escape(before) + _ago_markup(request, when) + escape(after)


templates.env.filters["ago"] = ago


@pass_context
def amount(context: Context, value: float | None, decimals: int = 0) -> str:
    """`{{ x | amount(2) }}`: a number as the reader's language writes it
    (1,234.50 or 1 234,50), a dash for None."""
    if value is None:
        return "—"
    request = context.get("request")
    text = f"{value:,.{decimals}f}"
    if request is None:
        return text
    thousands, point = t(request, "number.thousands"), t(request, "number.decimal")
    return text.replace(",", "\0").replace(".", point).replace("\0", thousands)


templates.env.filters["amount"] = amount
template_globals["t_ago"] = t_ago
template_globals["snooze_choices_all"] = machine_health.SNOOZE_CHOICES


def audit_text(
    request: Request,
    action: str,
    summary: str,
    target_label: str | None = None,
    details: Any = None,
) -> str:
    """`{{ audit_text(request, entry.action, entry.summary) }}` — an audit
    entry's one-line description in the reader's language.

    `summary` is written in English when the event is recorded (it also
    goes to exports, syslog and the API, which stay English), so it's what
    an English reader sees — it's the more specific text. Any other
    language shows the translated label for the action code instead —
    `audit.action_label.<action>`, else the label of its parent code
    (`machine.power.reboot` -> `machine.power`), else the English summary
    when neither is translated. The label describes *what* happened; the
    table row still shows who and the outcome next to it; pass
    `target_label` where no separate target column shows it, and it's
    appended to a translated label (`Zobrazení journalu: prx`). Pass
    `details` (the entry's own, or a subject already taken from them) where
    they are not listed next to it: what the action was about — a guest
    id, a package — follows in brackets, so three "Proxmox guest action"
    rows are not three identical rows."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    if locale.code == DEFAULT_LOCALE_CODE:
        return summary
    code = action
    while code:
        label = locale.strings.get(f"audit.action_label.{code}")
        if label is not None:
            text = f"{label}: {target_label}" if target_label else label
            about = details if isinstance(details, str) else audit_subject.subject(details)
            return f"{text} ({about})" if about else text
        code = code.rpartition(".")[0]
    return summary


template_globals["audit_text"] = audit_text


def smart_attr_label(request: Request, name: str) -> str:
    """A S.M.A.R.T. attribute's readable name in the reader's language —
    `smartctl` reports ATA attributes as `Reallocated_Sector_Ct` and the
    NVMe health log as `CriticalWarning` (see `app.ssh.smart`); both
    normalize to one `smart.attr.<lowercase letters and digits>` key. An
    attribute without a translation keeps its original name."""
    key = "smart.attr." + "".join(ch for ch in name.lower() if ch.isalnum())
    label = t(request, key)
    return name if label == key else label


template_globals["smart_attr_label"] = smart_attr_label


def _permitted_for(permission: str, user: User) -> bool:
    """`{{ perms | select('permitted_for', user) }}` — Jinja test form of
    `User.has_permission`, for a nav link gated on any of several."""
    return user.has_permission(Permission(permission))


templates.env.tests["permitted_for"] = _permitted_for


def _net_units(request: Request) -> str:
    return network_units.of(getattr(request.state, "user", None))


def _net_rate(value: float | None, request: Request) -> str:
    """`{{ bytes_per_second | net_rate(request) }}` — in the viewer's unit."""
    return network_units.format_rate(value, _net_units(request))


def _net_format(request: Request) -> str:
    """The chart format for network rates, for the viewer."""
    return network_units.chart_format(_net_units(request))


def _net_series(values: list[float | None], request: Request) -> list[float | None]:
    return network_units.series(values, _net_units(request))


template_globals["level_of"] = live_overview.level
templates.env.filters["net_rate"] = _net_rate
templates.env.filters["net_series"] = _net_series
template_globals["net_format"] = _net_format


def message_text(request: Request, message: object) -> str:
    """An error made in English somewhere without a request at hand (form
    validation, a background job), in the reader's language: see
    `app.i18n.translate_message`."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    return translate_message(locale, str(message))


template_globals["message_text"] = message_text


def _ui_theme(request: Request) -> str:
    """`dark`, `light` or `system` for this viewer (`app.services.ui_theme`)."""
    return ui_theme.resolve(getattr(request.state, "user", None), request.cookies.get("theme"))


template_globals["ui_theme"] = _ui_theme
template_globals["ui_theme_next"] = ui_theme.NEXT


STATIC_DIR = Path(__file__).resolve().parent / "static"


@lru_cache(maxsize=256)
def _static_fingerprint(path: str) -> str:
    try:
        return hashlib.sha256((STATIC_DIR / path).read_bytes()).hexdigest()[:12]
    except OSError:
        return "missing"


def static_url(path: str) -> str:
    """`/static/<path>?v=<content hash>` — every page references its CSS/JS
    through this, so a new release's files get a new URL and a browser
    never keeps rendering new HTML with a stale cached stylesheet (which
    silently breaks every layout added since). The hash is computed once per
    file per process, and `app.main` serves such versioned URLs as
    immutable."""
    return f"/static/{path}?v={_static_fingerprint(path)}"


template_globals["static_url"] = static_url


def t_or(request: Request, key: str, fallback: str, **kwargs: object) -> str:
    """`t()`, but `fallback` (usually the English text a Python registry
    already carries, e.g. a scheduled action's `label`) instead of the bare
    key when no locale — English included — has `key`. For strings whose
    source of truth lives in code rather than `en.json`."""
    text = t(request, key, **kwargs)
    return fallback if text == key else text


template_globals["t_or"] = t_or
template_globals["flash"] = read_flash
template_globals["logo_src"] = logo_src
template_globals["favicon_href"] = favicon_href
# A container's state group and exit code (Docker pages' state badges).
template_globals["docker_row_state"] = docker_overview.row_state
template_globals["docker_exit_code"] = docker_overview.exit_code

# Footer (base.html) — same values settings/_general.html's "Version" panel
# used to show before that panel was removed in favor of the footer.
template_globals["app_version"] = APP_VERSION
template_globals["git_commit"] = get_git_commit
