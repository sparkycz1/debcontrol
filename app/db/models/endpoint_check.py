"""One endpoint check (HTTP, TLS certificate, ping, TCP, DNS, SMTP, SSH,
a domain name's registration, or a push heartbeat), run from the debcontrol
server itself or, with `source_machine_id`, from a managed machine — see
`app.services.endpoint_checks` for the probes and the notification
transitions, `app.tasks.endpoint_check_jobs.run_due_endpoint_checks` for scheduling.

The `last_*` columns are the latest result — "is it up right now, and
when does its certificate expire" for the list page. Every probe is also
kept as an `EndpointCheckResult` row (uptime/latency history).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, Float, ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.models.machine import Machine

CHECK_KINDS = ("http", "tls", "ping", "tcp", "dns", "smtp", "ssh", "domain", "push")
# Kinds that cannot be run from a managed machine (`source_machine_id`):
# SMTP talks the protocol itself, a domain's registry is asked over the
# internet, and a push check is not probed at all.
SERVER_ONLY_KINDS = ("smtp", "domain", "push")


class EndpointCheck(Base):
    __tablename__ = "endpoint_checks"
    __table_args__ = (
        Index("uq_endpoint_checks_auto_key", "source_machine_id", "auto_key", unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    # "http" — a GET against `target` (a full http(s):// URL); an https URL
    # also reports its certificate's expiry. "tls" — a TLS handshake with
    # `target` as `host:port` (443 when no port), certificate expiry only.
    # "ping" (a host), "tcp" (`host:port`), "dns" (`name` or `name@server`,
    # `expected_body` = an address it must resolve to) — see
    # app.services.network_probes. "smtp" (`host[:port]`, 25 by default;
    # 465 = implicit TLS) — the greeting, EHLO and STARTTLS, reporting the
    # certificate's expiry like "tls". "ssh" (`host[:port]`, 22 by default)
    # — the server's `SSH-` banner, `expected_body` = text it must contain.
    # "domain" (`example.com`) — when the name's registration runs out, asked
    # once a day (app.services.domain_expiry).
    # "push" (no target) — a heartbeat: something else calls
    # `/push/<push_token>` at least every `interval_seconds`, and the check
    # is down when it doesn't (see `app.services.endpoint_checks.push_overdue`).
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    # HTTP only: the exact status code that counts as up; None = any < 400.
    expected_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # HTTP only: text that must appear in the response body (case-sensitive,
    # searched in the first `app.services.endpoint_checks.MAX_BODY_BYTES`);
    # None = the status code alone decides. Catches "200 OK, but it's the
    # maintenance page".
    expected_body: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # HTTP only: text that must NOT appear in the body (same search window)
    # — "Internal Server Error", "maintenance", a stack-trace marker.
    unexpected_body: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # HTTP only: a JSON assertion on the response — `json_path` is a dotted
    # path into the parsed body (`status`, `checks.db.ok`, `items.0.state`),
    # `json_expected` the value it must equal, compared as JSON text
    # (`true`, `42`, `ok`); no expected value = the path just has to exist
    # and not be null/false. See `app.services.endpoint_checks.evaluate_json_path`.
    json_path: Mapped[str | None] = mapped_column(String(200), nullable=True)
    json_expected: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # Slower than this counts as a failure ("up, but unusably slow");
    # None = no latency limit. HTTP and TLS alike.
    max_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The availability this check promises, e.g. 99.9 — only used by the
    # monthly SLA report (`app.services.endpoint_sla`); None = no target.
    sla_target_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Where the probe runs. None = from the debcontrol server. A machine =
    # over SSH from that machine (`app.services.remote_probes`), for what
    # only it can reach. Deleting the machine deletes the checks that ran
    # from it: such a check means nothing run from anywhere else.
    source_machine_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=True, index=True
    )
    source_machine: Mapped[Machine | None] = relationship(lazy="selectin")
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    # Warn this many days before the certificate (or the domain) expires.
    cert_warn_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Push checks only: the secret in the address that reports a heartbeat
    # (`/push/<token>`); None for every other kind. Replaceable at any time.
    push_token: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    # Push checks only: when the last heartbeat arrived.
    last_push_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Latest result ---
    last_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    last_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    cert_expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # Domain checks only: when the registration runs out, and the date typed
    # in by hand for a registry that doesn't publish it.
    domain_expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    domain_expires_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # --- Notification state ---
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Whether a "down" notification went out for the current outage, so
    # recovery is announced only after an announced outage.
    down_notified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # The `cert_expires_at` (or `domain_expires_at`) value an "expiring"
    # notification was already sent for — one warning per certificate, a renewed one warns again.
    cert_warned_for: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Acknowledged problem (app.services.acknowledgements) ---
    # Set by a person ("I know about this"): notifications about this
    # check are withheld until it recovers, `acknowledged_until` passes
    # (NULL = no end time) or someone clears it.
    acknowledged_at: Mapped[datetime | None] = mapped_column(nullable=True)
    acknowledged_until: Mapped[datetime | None] = mapped_column(nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    acknowledged_note: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # Made by debcontrol from a container's web links
    # (`app.services.docker_endpoint_checks`): "<container>|<url>", unique
    # per source machine. None = made by a person. Such a check is removed
    # again when its container no longer runs or offers that link.
    auto_key: Mapped[str | None] = mapped_column(String(500), nullable=True)

    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"EndpointCheck(name={self.name!r}, kind={self.kind!r}, target={self.target!r})"
