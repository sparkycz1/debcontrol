"""Finding a setting by its name: the search box on the Settings page, and
the settings among the results of the search in the header and the command
palette (`app.services.global_search`).

One entry per section and field of the Settings tabs. A field's `anchor` is
its `id` on the page, so a result leads to the field itself; the labels are
the page's own translation keys. `tests/test_settings_search.py` fails when
a tab gets a field that is missing here.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass

from app.core.config import get_settings
from app.db.models.role import Permission
from app.db.models.user import User
from app.i18n import get_locale, translate


@dataclass(frozen=True)
class Option:
    anchor: str
    label: str
    # More English words it is found by.
    words: str = ""


@dataclass(frozen=True)
class Section:
    tab: str
    anchor: str
    label: str
    words: str = ""
    options: tuple[Option, ...] = ()


@dataclass(frozen=True)
class Page:
    """Settings that have a page of their own."""

    label: str
    href: str
    words: str
    permission: Permission


@dataclass(frozen=True)
class Found:
    label: str
    # Where it is: "Integrations · E-mail".
    place: str
    href: str


SECTIONS: tuple[Section, ...] = (
    Section(
        "general",
        "ssh-key",
        "settings.general.ssh_identity",
        words="private public rotate",
    ),
    Section(
        "general",
        "ssh-ca",
        "settings.ssh_ca.heading",
        words="certificate authority",
    ),
    Section(
        "checks",
        "reachability",
        "settings.checks.category_reachability",
        words="ping offline online",
        options=(
            Option("ssh_connect_timeout", "settings.checks.ssh_connect_timeout"),
            Option("ssh_connection_reuse_minutes", "settings.checks.ssh_connection_reuse"),
            Option("reachability_check_interval_seconds", "settings.checks.reachability_check"),
            Option("reachability_check_concurrency", "settings.checks.reachability_concurrency"),
        ),
    ),
    Section(
        "checks",
        "monitoring",
        "settings.checks.category_monitoring",
        options=(
            Option("monitoring_interval_seconds", "settings.checks.monitoring_sample"),
            Option("monitoring_history_retention_days", "settings.checks.keep_monitoring_days"),
            Option("monitoring_downsample_after_days", "settings.checks.downsample_after_days"),
            Option(
                "monitoring_downsample_interval_minutes",
                "settings.checks.downsample_interval_minutes",
            ),
            Option("connectivity_checks_enabled", "settings.checks.connectivity.enabled"),
            Option(
                "connectivity_internet_target",
                "settings.checks.connectivity.connectivity_internet_target",
            ),
            Option("connectivity_dns_name", "settings.checks.connectivity.connectivity_dns_name"),
        ),
    ),
    Section(
        "checks",
        "health-thresholds",
        "settings.checks.category_health",
        options=(
            Option("health_cpu_warn_percent", "settings.checks.health.cpu_warn"),
            Option("health_cpu_critical_percent", "settings.checks.health.cpu_critical"),
            Option("health_memory_warn_percent", "settings.checks.health.memory_warn"),
            Option("health_memory_critical_percent", "settings.checks.health.memory_critical"),
            Option("health_disk_warn_percent", "settings.checks.health.disk_warn"),
            Option("health_disk_critical_percent", "settings.checks.health.disk_critical"),
            Option("health_temperature_warn_celsius", "settings.checks.health.temperature_warn"),
            Option(
                "health_temperature_critical_celsius",
                "settings.checks.health.temperature_critical",
            ),
            Option("health_latency_warn_ms", "settings.checks.health.latency_warn"),
            Option("health_latency_critical_ms", "settings.checks.health.latency_critical"),
            Option("health_disk_full_warn_days", "settings.checks.health.disk_full_warn"),
            Option("health_disk_full_critical_days", "settings.checks.health.disk_full_critical"),
            Option(
                "health_disk_temp_hdd_warn_celsius",
                "settings.checks.health.disk_temp_hdd_warn",
            ),
            Option(
                "health_disk_temp_hdd_critical_celsius",
                "settings.checks.health.disk_temp_hdd_critical",
            ),
            Option(
                "health_disk_temp_ssd_warn_celsius",
                "settings.checks.health.disk_temp_ssd_warn",
            ),
            Option(
                "health_disk_temp_ssd_critical_celsius",
                "settings.checks.health.disk_temp_ssd_critical",
            ),
            Option(
                "health_disk_temp_nvme_warn_celsius",
                "settings.checks.health.disk_temp_nvme_warn",
            ),
            Option(
                "health_disk_temp_nvme_critical_celsius",
                "settings.checks.health.disk_temp_nvme_critical",
            ),
            Option("health_disk_wear_warn_percent", "settings.checks.health.disk_wear_warn"),
            Option(
                "health_disk_wear_critical_percent",
                "settings.checks.health.disk_wear_critical",
            ),
            Option(
                "disk_test_short_days", "settings.checks.disk_tests.short", "smart self-test"
            ),
            Option("disk_test_long_days", "settings.checks.disk_tests.long", "smart self-test"),
            Option("health_anomaly_detection", "settings.checks.health.anomaly_detection"),
            Option("health_anomaly_mute_usual", "settings.checks.health.anomaly_mute_usual"),
            Option("health_anomaly_deviations", "settings.checks.health.anomaly_deviations"),
        ),
    ),
    Section(
        "checks",
        "notifications",
        "settings.checks.category_notifications",
        options=(
            Option(
                "notification_condition_check_interval_seconds",
                "settings.checks.condition_check_interval",
            ),
            Option("notification_log_retention_days", "settings.checks.keep_notification_log_days"),
        ),
    ),
    Section(
        "checks",
        "updates",
        "settings.checks.category_updates",
        options=(
            Option("update_timeout_seconds", "settings.checks.update_timeout"),
            Option("facts_refresh_interval_seconds", "settings.checks.facts_refresh"),
            Option("docker_image_check_interval_hours", "settings.checks.docker_image_check"),
            Option("docker_endpoint_checks", "settings.checks.docker_endpoint_checks"),
            Option("machine_update_run_retention_days", "settings.checks.keep_update_run_days"),
        ),
    ),
    Section(
        "checks",
        "machine-access",
        "settings.checks.access.heading",
        words="ssh login key account sudo timer cron",
        options=(
            Option("access_checks_enabled", "settings.checks.access.enabled"),
            Option("ssh_login_retention_days", "settings.checks.access.keep"),
        ),
    ),
    Section(
        "checks",
        "electricity",
        "settings.checks.electricity.heading",
        words="power energy cost kwh watt",
        options=(
            Option("electricity_price", "settings.checks.electricity.price"),
            Option("electricity_currency", "settings.checks.electricity.currency"),
        ),
    ),
    Section(
        "checks",
        "dashboard-trends",
        "settings.checks.category_dashboard",
        words="retention history",
        options=(
            Option("dashboard_trends_retention_days", "settings.checks.keep_snapshots_days"),
        ),
    ),
    Section(
        "security",
        "sign-in",
        "settings.security.sign_in",
        words="session login password lockout",
        options=(
            Option("session_idle_timeout_minutes", "settings.security.idle_timeout"),
            Option("session_absolute_max_hours", "settings.security.absolute_max"),
            Option("login_max_failed_attempts", "settings.security.max_failed_attempts"),
            Option("login_lockout_minutes", "settings.security.lockout_minutes"),
            Option(
                "login_allowed_networks",
                "settings.security.allowed_networks",
                "ip allowlist whitelist",
            ),
        ),
    ),
    Section(
        "security",
        "second-factor",
        "settings.security.second_factor",
        words="2fa totp passkey",
    ),
    Section(
        "security",
        "audit-log",
        "settings.security.audit_log",
        words="retention history",
        options=(
            Option("retention_days", "settings.security.keep_audit_days"),
        ),
    ),
    Section(
        "security",
        "terminal-recording",
        "settings.recording.heading",
        words="session replay",
        options=(
            Option("terminal_recording_enabled", "settings.recording.enable"),
            Option("terminal_recording_retention_days", "settings.recording.keep_days"),
        ),
    ),
    Section(
        "integrations",
        "syslog",
        "settings.integrations.syslog",
        words="siem log forwarding",
        options=(
            Option("syslog_host", "settings.integrations.server_host"),
            Option("syslog_port", "settings.integrations.port"),
            Option("syslog_protocol", "settings.integrations.protocol"),
        ),
    ),
    Section(
        "integrations",
        "smtp",
        "settings.integrations.smtp",
        words="email mail",
        options=(
            Option("smtp_host", "settings.integrations.server_host"),
            Option("smtp_port", "settings.integrations.port"),
            Option("smtp_encryption", "settings.integrations.encryption"),
            Option("smtp_username", "settings.integrations.smtp_username"),
            Option("smtp_password", "settings.integrations.smtp_password"),
            Option("smtp_from_address", "settings.integrations.smtp_from_address"),
            Option("smtp_from_name", "settings.integrations.smtp_from_name"),
        ),
    ),
    Section(
        "integrations",
        "ldap",
        "settings.integrations.ldap",
        words="active directory",
        options=(
            Option("ldap_server_uri", "settings.integrations.server_uri"),
            Option("ldap_use_starttls", "settings.integrations.use_starttls"),
            Option("ldap_tls_verify", "settings.integrations.tls_verify"),
            Option("ldap_bind_dn", "settings.integrations.bind_dn"),
            Option("ldap_bind_password", "settings.integrations.bind_password"),
            Option("ldap_user_search_base", "settings.integrations.user_search_base"),
            Option("ldap_user_search_filter", "settings.integrations.user_search_filter"),
            Option("ldap_connect_timeout_seconds", "settings.integrations.connect_timeout"),
        ),
    ),
    Section(
        "integrations",
        "oidc",
        "settings.integrations.oidc",
        words="sso single sign-on openid entra google",
        options=(
            Option("oidc_provider_name", "settings.integrations.provider_name"),
            Option("oidc_issuer_url", "settings.integrations.issuer_url"),
            Option("oidc_expected_issuer", "settings.integrations.expected_issuer"),
            Option("oidc_client_id", "settings.integrations.client_id"),
            Option("oidc_client_secret", "settings.integrations.client_secret"),
            Option("oidc_username_claim", "settings.integrations.username_claim"),
            Option("oidc_scopes", "settings.integrations.scopes"),
        ),
    ),
    Section(
        "integrations",
        "geoip",
        "settings.security.geoip",
        words="maxmind country location",
        options=(
            Option("geoip_primary_url", "settings.security.geoip_primary_url"),
            Option("geoip_backup_url", "settings.security.geoip_backup_url"),
            Option("geoip_refresh_interval_hours", "settings.security.geoip_refresh_interval"),
        ),
    ),
    Section(
        "ai",
        "ai-providers",
        "ai.title",
        words="openai claude anthropic gemini openrouter ollama llm key",
        options=(
            Option("ai_daily_token_limit", "settings.ai.tokens_daily"),
            Option("ai_weekly_token_limit", "settings.ai.tokens_weekly"),
            Option("ai_monthly_token_limit", "settings.ai.tokens_monthly"),
            Option("fleet_summary_frequency", "settings.ai.frequency"),
            Option("fleet_summary_model", "ai.model"),
        ),
    ),
    Section(
        "ai",
        "external-ai",
        "settings.mcp.heading",
        words="mcp model context protocol claude code cursor token",
        options=(Option("mcp_enabled", "settings.mcp.enabled"),),
    ),
    Section(
        "update",
        "app-update",
        "settings.update.title",
        words="upgrade version release",
    ),
)

PAGES: tuple[Page, ...] = (
    Page(
        "settings.search.docker",
        "/docker/settings",
        "docker scan vulnerability update window",
        Permission.SETTINGS_VIEW,
    ),
    Page(
        "config_backup.title",
        "/backup/machines",
        "restic repository retention etc",
        Permission.MACHINE_VIEW,
    ),
    Page(
        "status_page.title",
        "/checks/status-page",
        "public uptime",
        Permission.MACHINE_MANAGE,
    ),
    Page(
        "maintenance.title",
        "/scheduling/maintenance",
        "window silence mute",
        Permission.NOTIFICATION_VIEW,
    ),
)


def plain(text: str) -> str:
    """Lower case without diacritics: "přidat" is found as "pridat"."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _entries(user: User) -> Iterator[tuple[str, tuple[str, ...], str, str]]:
    """(label key, keys of where it is, address, more words) of everything
    this account may open."""
    if user.has_permission(Permission.SETTINGS_VIEW):
        for section in SECTIONS:
            tab = f"settings.tab.{section.tab}"
            page = f"/settings?tab={section.tab}#"
            yield section.label, (tab,), page + section.anchor, section.words
            for option in section.options:
                yield option.label, (tab, section.label), page + option.anchor, option.words
    for own in PAGES:
        if user.has_permission(own.permission):
            yield own.label, (), own.href, own.words


def find(user: User, query: str) -> list[Found]:
    """The settings whose name (in the account's language or English), section
    or extra words contain every word of `query`; matches in the name first."""
    words = plain(query).split()
    if not words:
        return []
    locale = get_locale(user.locale, default=get_settings().default_locale)
    english = get_locale("en")
    ranked: list[tuple[int, Found]] = []
    for label_key, place_keys, href, extra in _entries(user):
        label = translate(locale, label_key)
        place = " · ".join(translate(locale, key) for key in place_keys)
        name = plain(f"{label} {translate(english, label_key)}")
        # Not the tab's name: it would match everything on the tab. The
        # field's own name in the API and the database is its anchor.
        section = " ".join(translate(locale, key) for key in place_keys[1:])
        haystack = plain(f"{name} {section} {extra} {href.partition('#')[2]}")
        if all(word in haystack for word in words):
            rank = 0 if all(word in name for word in words) else 1
            ranked.append((rank, Found(label, place, href)))
    ranked.sort(key=lambda item: item[0])
    return [found for _rank, found in ranked]
