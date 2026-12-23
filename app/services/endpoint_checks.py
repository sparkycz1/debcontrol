"""TLS certificate and HTTP endpoint checks, run from the debcontrol
server (Celery worker), plus the pure state machine that turns each result
into notification events.

Probes:
- `probe_http` — GET with redirects followed; up when the status matches
  `expected_status` (or is < 400 when none is set) and the body assertions
  hold, all checked against the first `MAX_BODY_BYTES` of the response
  (read streamed, so a huge response is never loaded whole): the
  `expected_body` text appears, the `unexpected_body` text doesn't, and the
  `json_path` assertion (`evaluate_json_path`) passes. An https URL also
  gets a `probe_tls` of its host so the certificate expiry is known.
- `probe_tls` — a TLS handshake; the certificate's `notAfter` is read even
  when verification fails (expired/self-signed), via a second, unverified
  handshake, so an expired certificate still reports *when* it expired.

- `probe_smtp` — an SMTP conversation up to STARTTLS (or implicit TLS on
  port 465): the greeting and EHLO must be answered, and when the server
  offers TLS its certificate's expiry is reported like a TLS check's.
  Nothing is sent beyond EHLO, STARTTLS and QUIT.

Plus ICMP ping, TCP port, DNS and SSH banner checks
(`app.services.network_probes`). Every kind also fails when it answered
slower than `max_latency_ms`.

A **push** check is the one kind nothing probes: something else (a backup
script, a cron job) calls `/push/<token>` (`app/web/routes/check_push.py`)
at least every `interval_seconds`, and `push_overdue` says when it hasn't —
`app.tasks.endpoint_check_jobs` then records a failure, once per interval, and a single
missed heartbeat is already an outage (`failures_before_down`).

A **domain** check asks the registry when the name's registration runs out
(`app.services.domain_expiry`), once a day; it is down when the name is not
registered, has expired, or when nothing says when it will.

Targets are admin-configured (`machine.manage`) and requested from the
debcontrol host, the same trust level as a notification webhook URL.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from datetime import time as clock
from typing import Any
from urllib.parse import urlsplit

import httpx2
from cryptography import x509

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.notification_rule import NotificationEventType
from app.services import acknowledgements, domain_expiry, network_probes

# A single failed probe is often a blip; announce an outage after this many
# consecutive failures.
FAILURES_BEFORE_DOWN = 2

# How much of a response body `expected_body` is searched in.
MAX_BODY_BYTES = 1024 * 1024


@dataclass
class BodyAssertions:
    """What an HTTP check's response body has to satisfy — all optional."""

    expected: str | None = None
    unexpected: str | None = None
    json_path: str | None = None
    json_expected: str | None = None

    @property
    def needs_body(self) -> bool:
        return bool(self.expected or self.unexpected or self.json_path)


@dataclass
class ProbeResult:
    ok: bool
    error: str | None = None
    status_code: int | None = None
    latency_ms: float | None = None
    cert_expires_at: datetime | None = None
    domain_expires_at: datetime | None = None
    # A failure that asking once more would not change.
    is_final: bool = False


def parse_tls_target(target: str) -> tuple[str, int]:
    """`host:port` (or bare `host`, port 443; `[v6]:port` for IPv6)."""
    value = target.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port else 443
    host, sep, port = value.rpartition(":")
    if sep and port.isdecimal() and host:
        return host, int(port)
    return value, 443


def validate_target(kind: str, target: str) -> str | None:
    """An error message, or None if `target` fits `kind`."""
    value = target.strip()
    if kind == "push":
        return None  # no target: the check is told, not probed
    if not value:
        return "Target is required."
    if kind == "http":
        try:
            url = httpx2.URL(value)
            parts = urlsplit(value)
            port = parts.port
        except (httpx2.InvalidURL, ValueError):
            return "This isn't a valid URL."
        if url.scheme not in ("http", "https") or not parts.hostname:
            return "An HTTP check needs a full http:// or https:// URL."
        if port == 0:
            return "Invalid port."
        return None
    if kind == "tls":
        if "://" in value or "/" in value:
            return "A TLS check needs host or host:port, not a URL."
        try:
            host, port = parse_tls_target(value)
        except ValueError:
            return "Invalid port."
        if not host or not 0 < port < 65536:
            return "Invalid host or port."
        return None
    if kind == "domain":
        if domain_expiry.normalize(value) is None:
            return "A domain check needs a registered domain name, such as example.com."
        return None
    if kind in ("ping", "tcp", "dns", "ssh", "smtp"):
        return network_probes.validate_target(kind, value)
    return "Unknown check type."


def _not_after(der: bytes | None) -> datetime | None:
    if not der:
        return None
    return x509.load_der_x509_certificate(der).not_valid_after_utc


async def _handshake(host: str, port: int, timeout_seconds: float, verify: bool) -> bytes | None:
    context = _tls_context(verify)
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=context, server_hostname=host), timeout_seconds
    )
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        return ssl_object.getpeercert(binary_form=True) if ssl_object else None
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def probe_tls(target: str, timeout_seconds: float, verify: bool = True) -> ProbeResult:
    host, port = parse_tls_target(target)
    started = time.perf_counter()
    try:
        der = await _handshake(host, port, timeout_seconds, verify)
        latency = (time.perf_counter() - started) * 1000
        return ProbeResult(ok=True, latency_ms=round(latency, 1), cert_expires_at=_not_after(der))
    except ssl.SSLCertVerificationError as exc:
        expires: datetime | None = None
        with contextlib.suppress(Exception):
            expires = _not_after(await _handshake(host, port, timeout_seconds, verify=False))
        return ProbeResult(
            ok=False, error=f"Certificate: {exc.verify_message}", cert_expires_at=expires
        )
    except TimeoutError:
        return ProbeResult(ok=False, error="Timed out.")
    except (OSError, ssl.SSLError, ValueError) as exc:
        return ProbeResult(ok=False, error=str(exc) or exc.__class__.__name__)


# --- SMTP ---------------------------------------------------------------------

# Port 465 is SMTP over TLS from the first byte ("submissions"); every other
# port starts in plain text and may offer STARTTLS.
SMTP_IMPLICIT_TLS_PORT = 465
_SMTP_MAX_REPLY_LINES = 100


async def _smtp_reply(reader: asyncio.StreamReader) -> tuple[int, list[str]]:
    """One (possibly multi-line) SMTP reply: its code and the text of each
    line."""
    lines: list[str] = []
    while len(lines) < _SMTP_MAX_REPLY_LINES:
        raw = await reader.readline()
        if not raw:
            raise ConnectionError("The server closed the connection.")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if len(line) < 3 or not line[:3].isdecimal():
            raise ValueError(f"Not an SMTP reply: {line[:100]}")
        lines.append(line[4:])
        if len(line) == 3 or line[3] != "-":
            return int(line[:3]), lines
    raise ValueError("The SMTP reply is too long.")


async def _smtp_command(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, command: str
) -> tuple[int, list[str]]:
    writer.write(command.encode() + b"\r\n")
    await writer.drain()
    return await _smtp_reply(reader)


def _tls_context(verify: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _peer_der(writer: asyncio.StreamWriter) -> bytes | None:
    ssl_object = writer.get_extra_info("ssl_object")
    return ssl_object.getpeercert(binary_form=True) if ssl_object else None


async def _smtp_session(
    host: str, port: int, timeout_seconds: float, verify: bool
) -> tuple[bytes | None, str | None]:
    """(the certificate, if the server offered TLS; a problem, or None).
    Raises on a connection or TLS failure."""
    implicit = port == SMTP_IMPLICIT_TLS_PORT
    context = _tls_context(verify)
    async with asyncio.timeout(timeout_seconds):
        reader, writer = await asyncio.open_connection(
            host,
            port,
            ssl=context if implicit else None,
            server_hostname=host if implicit else None,
        )
        try:
            code, lines = await _smtp_reply(reader)
            if code != 220:
                return None, f"SMTP greeting {code} {lines[-1][:200]}".strip()
            code, lines = await _smtp_command(reader, writer, "EHLO debcontrol")
            if code != 250:
                return None, f"EHLO answered {code} {lines[-1][:200]}".strip()
            der: bytes | None = None
            if implicit:
                der = _peer_der(writer)
            elif any(line.strip().upper() == "STARTTLS" for line in lines[1:]):
                code, lines = await _smtp_command(reader, writer, "STARTTLS")
                if code != 220:
                    return None, f"STARTTLS answered {code} {lines[-1][:200]}".strip()
                await writer.start_tls(context, server_hostname=host)
                der = _peer_der(writer)
            with contextlib.suppress(Exception):
                await _smtp_command(reader, writer, "QUIT")
            return der, None
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


async def probe_smtp(target: str, timeout_seconds: float, verify: bool = True) -> ProbeResult:
    host, port = network_probes.host_and_port("smtp", target)
    started = time.perf_counter()
    try:
        der, problem = await _smtp_session(host, port, timeout_seconds, verify)
    except ssl.SSLCertVerificationError as exc:
        expires: datetime | None = None
        with contextlib.suppress(Exception):
            expires = _not_after((await _smtp_session(host, port, timeout_seconds, False))[0])
        return ProbeResult(
            ok=False, error=f"Certificate: {exc.verify_message}", cert_expires_at=expires
        )
    except TimeoutError:
        return ProbeResult(ok=False, error="Timed out.")
    except (OSError, ssl.SSLError, ValueError) as exc:
        return ProbeResult(ok=False, error=str(exc) or exc.__class__.__name__)
    latency = round((time.perf_counter() - started) * 1000, 1)
    return ProbeResult(
        ok=problem is None, error=problem, latency_ms=latency, cert_expires_at=_not_after(der)
    )


# --- Domain registration --------------------------------------------------------


async def probe_domain(check: EndpointCheck, now: datetime) -> ProbeResult:
    """The registry's date, else the one typed in. While the registry can't
    be asked, the date known from last time still counts: one bad day at
    the registry is not an expired domain."""
    by_hand = (
        datetime.combine(check.domain_expires_on, clock.min, UTC)
        if check.domain_expires_on is not None
        else None
    )
    problem = "The registry doesn't publish when this domain expires. Enter the date in the check."
    try:
        expires = await domain_expiry.lookup(
            domain_expiry.normalize(check.target) or "", check.timeout_seconds
        )
    except domain_expiry.NotRegisteredError:
        return ProbeResult(
            ok=False,
            error="No such domain is registered. Enter it without www, such as example.com.",
            is_final=True,
        )
    except domain_expiry.DomainLookupError as exc:
        known = check.domain_expires_at
        expires = _aware(known) if known is not None else None
        problem = str(exc)
    expires = expires or by_hand
    if expires is None:
        return ProbeResult(ok=False, error=problem)
    if expires <= now:
        return ProbeResult(
            ok=False,
            error=f"The registration ran out on {expires:%Y-%m-%d}.",
            domain_expires_at=expires,
            is_final=True,
        )
    return ProbeResult(ok=True, domain_expires_at=expires)


# --- Push (heartbeat) ----------------------------------------------------------

# How late a heartbeat may be before the check is down: a tenth of the
# interval, at least a minute — a job that runs every 5 minutes and took a
# little longer this time is not an outage.
PUSH_MIN_GRACE_SECONDS = 60


def new_push_token() -> str:
    return secrets.token_urlsafe(24)


def update_check(check: EndpointCheck, values: dict[str, Any]) -> bool:
    """Write the form's (or the API's) `values`; whether it now looks at
    something else, so that it should be asked right away. What was learned
    about the previous target is forgotten."""
    moved = any(getattr(check, name) != values[name] for name in ("kind", "target"))
    redated = check.domain_expires_on != values["domain_expires_on"]
    for name, value in values.items():
        setattr(check, name, value)
    sync_push_token(check)
    if moved:
        check.cert_expires_at = None
        check.cert_warned_for = None
    if moved or redated:
        check.domain_expires_at = None
    return (moved or redated) and check.kind != "push"


def sync_push_token(check: EndpointCheck) -> None:
    """A push check has a token; every other kind has none (and forgets
    its heartbeats when it stops being a push check)."""
    if check.kind == "push":
        if not check.push_token:
            check.push_token = new_push_token()
    else:
        check.push_token = None
        check.last_push_at = None


def push_grace_seconds(check: EndpointCheck) -> int:
    return max(PUSH_MIN_GRACE_SECONDS, check.interval_seconds // 10)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def push_overdue(check: EndpointCheck, now: datetime) -> bool:
    """Whether the next heartbeat should have arrived by `now` — counted
    from the last one, or from when the check was created."""
    last = check.last_push_at or check.created_at
    if last is None:
        return False
    limit = timedelta(seconds=check.interval_seconds + push_grace_seconds(check))
    return now - _aware(last) > limit


def evaluate_push(check: EndpointCheck, now: datetime) -> ProbeResult | None:
    """A push check's state at `now`: a failure when a heartbeat is
    overdue, the last heartbeat's own verdict while it is still fresh, or
    None when none has arrived yet and none is due — nothing to record."""
    if push_overdue(check, now):
        if check.last_push_at is None:
            return ProbeResult(ok=False, error="No heartbeat has arrived yet.")
        since = _aware(check.last_push_at).strftime("%Y-%m-%d %H:%M UTC")
        return ProbeResult(ok=False, error=f"No heartbeat since {since}.")
    if check.last_push_at is None:
        return None
    if check.last_ok is False:
        return ProbeResult(ok=False, error=check.last_error)
    return ProbeResult(ok=True)


def push_result(ok: bool, message: str | None) -> ProbeResult:
    """What one heartbeat reports: up, or down with its own message."""
    text = (message or "").strip()[:200]
    if ok:
        return ProbeResult(ok=True)
    return ProbeResult(ok=False, error=f"Reported down: {text}" if text else "Reported down.")


def failures_before_down(check: EndpointCheck) -> int:
    """A missed or failed heartbeat is not a blip to wait out — the job
    either ran or it didn't."""
    return 1 if check.kind == "push" else FAILURES_BEFORE_DOWN


async def _read_body_prefix(response: httpx2.Response) -> str:
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size >= MAX_BODY_BYTES:
            break
    return b"".join(chunks)[:MAX_BODY_BYTES].decode(response.encoding or "utf-8", "replace")


def _json_text(value: object) -> str:
    """A JSON value as the text `json_expected` is compared with: strings
    bare (`ok`, not `"ok"`), everything else as JSON (`true`, `42`, `null`)."""
    return value if isinstance(value, str) else json.dumps(value)


_LIST_INDEX = re.compile(r"-?[0-9]{1,9}")


def evaluate_json_path(body: str, path: str, expected: str | None) -> str | None:
    """An error message, or None when the assertion holds. `path` is a
    dotted path (`status`, `checks.db.ok`, `items.0.state`; a leading `$.`
    is accepted), a number indexing into a list. With `expected` the value
    must equal it as JSON text (see `_json_text`); without, it must exist
    and not be null or false."""
    try:
        value: object = json.loads(body)
    except ValueError:
        return "The response isn't valid JSON."
    clean = path.strip().removeprefix("$").lstrip(".")
    for part in [p for p in clean.split(".") if p] if clean else []:
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif (
            isinstance(value, list)
            and _LIST_INDEX.fullmatch(part)
            and -len(value) <= int(part) < len(value)
        ):
            value = value[int(part)]
        else:
            return f'JSON path "{path}" not found in the response'
    if expected is None:
        if value is None or value is False:
            return f'JSON path "{path}" is {_json_text(value)}'
        return None
    actual = _json_text(value)
    if actual != expected.strip():
        return f'JSON path "{path}" is {actual[:100]}, expected {expected.strip()}'
    return None


def _check_body(body: str, assertions: BodyAssertions) -> str | None:
    if assertions.expected and assertions.expected not in body:
        return f'the response doesn\'t contain "{assertions.expected}"'
    if assertions.unexpected and assertions.unexpected in body:
        return f'the response contains "{assertions.unexpected}"'
    if assertions.json_path:
        return evaluate_json_path(body, assertions.json_path, assertions.json_expected)
    return None


async def probe_http(
    url: str,
    timeout_seconds: float,
    expected_status: int | None,
    verify: bool = True,
    expected_body: str | None = None,
    assertions: BodyAssertions | None = None,
) -> ProbeResult:
    """`expected_body` is shorthand for `assertions=BodyAssertions(expected=...)`
    (kept for existing callers)."""
    body_rules = assertions or BodyAssertions(expected=expected_body)
    started = time.perf_counter()

    async def fetch() -> tuple[int, str]:
        async with (
            httpx2.AsyncClient(
                timeout=timeout_seconds, verify=verify, follow_redirects=True
            ) as client,
            client.stream("GET", url, headers={"User-Agent": "debcontrol-check"}) as response,
        ):
            body = await _read_body_prefix(response) if body_rules.needs_body else ""
            return response.status_code, body

    try:
        # The client's own timeout starts again with every redirect and every
        # piece of the body; a server that sends one byte at a time would
        # never reach it.
        code, body = await asyncio.wait_for(fetch(), timeout_seconds * 3)
    except (httpx2.TimeoutException, TimeoutError):
        result = ProbeResult(ok=False, error="Timed out.")
    except (httpx2.HTTPError, httpx2.InvalidURL, ValueError) as exc:
        result = ProbeResult(ok=False, error=str(exc) or exc.__class__.__name__)
    else:
        latency = round((time.perf_counter() - started) * 1000, 1)
        status_ok = code == expected_status if expected_status is not None else code < 400
        body_error = _check_body(body, body_rules) if status_ok else None
        error = None
        if not status_ok:
            error = f"HTTP {code}"
        elif body_error:
            error = f"HTTP {code}, but {body_error}"
        result = ProbeResult(
            ok=status_ok and body_error is None,
            status_code=code,
            latency_ms=latency,
            error=error,
        )
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        tls_target = f"{parts.hostname}:{parts.port or 443}"
        tls = await probe_tls(tls_target, timeout_seconds, verify=verify)
        result.cert_expires_at = tls.cert_expires_at
    return result


def apply_latency_limit(result: ProbeResult, max_latency_ms: int | None) -> ProbeResult:
    """Turn an otherwise-successful but too-slow probe into a failure."""
    if (
        result.ok
        and max_latency_ms
        and result.latency_ms is not None
        and result.latency_ms > max_latency_ms
    ):
        result.ok = False
        result.error = f"Too slow: {result.latency_ms:.0f} ms (limit {max_latency_ms} ms)"
    return result


async def run_probe(check: EndpointCheck) -> ProbeResult:
    if check.kind == "http":
        result = await probe_http(
            check.target,
            check.timeout_seconds,
            check.expected_status,
            check.verify_tls,
            assertions=BodyAssertions(
                expected=check.expected_body,
                unexpected=check.unexpected_body,
                json_path=check.json_path,
                json_expected=check.json_expected,
            ),
        )
    elif check.kind == "tls":
        result = await probe_tls(check.target, check.timeout_seconds, check.verify_tls)
    elif check.kind == "smtp":
        result = await probe_smtp(check.target, check.timeout_seconds, check.verify_tls)
    elif check.kind == "domain":
        return await probe_domain(check, datetime.now(UTC))
    elif check.kind == "push":
        # Not probed; "Run now" re-evaluates the heartbeat instead.
        result = evaluate_push(check, datetime.now(UTC)) or ProbeResult(
            ok=False, error="No heartbeat has arrived yet."
        )
    else:
        if check.kind == "ping":
            ok, error, latency = await network_probes.probe_ping(
                check.target, check.timeout_seconds
            )
        elif check.kind == "tcp":
            ok, error, latency = await network_probes.probe_tcp(check.target, check.timeout_seconds)
        elif check.kind == "ssh":
            ok, error, latency = await network_probes.probe_ssh(
                check.target, check.timeout_seconds, check.expected_body
            )
        else:
            ok, error, latency = await network_probes.probe_dns(
                check.target, check.timeout_seconds, check.expected_body
            )
        result = ProbeResult(ok=ok, error=error, latency_ms=latency)
    return apply_latency_limit(result, check.max_latency_ms)


def apply_result(
    check: EndpointCheck, result: ProbeResult, now: datetime
) -> list[tuple[NotificationEventType, dict[str, str]]]:
    """Store `result` on `check` and return the notification events it
    triggers: ENDPOINT_DOWN on reaching `failures_before_down` consecutive
    failures (or one that is final), ENDPOINT_RECOVERED on the first success after an announced
    outage, CERT_EXPIRING once per certificate (DOMAIN_EXPIRING once per
    registration period) when it's within `cert_warn_days` of expiry (or
    already expired)."""
    check.last_checked_at = now
    check.last_ok = result.ok
    check.last_error = (result.error or None) and result.error[:500]
    check.last_status_code = result.status_code
    check.last_latency_ms = result.latency_ms
    if result.cert_expires_at is not None:
        check.cert_expires_at = _aware(result.cert_expires_at)
    if check.kind == "domain":
        check.domain_expires_at = result.domain_expires_at

    context = {
        "endpoint_name": check.name,
        "endpoint_target": check.target,
        "details": result.error or "",
    }
    events: list[tuple[NotificationEventType, dict[str, str]]] = []
    if result.ok:
        if check.down_notified:
            events.append((NotificationEventType.ENDPOINT_RECOVERED, context))
        check.consecutive_failures = 0
        check.down_notified = False
        # Up again: whatever was acknowledged is over.
        acknowledgements.clear(check)
    else:
        check.consecutive_failures += 1
        enough = 1 if result.is_final else failures_before_down(check)
        if check.consecutive_failures >= enough and not check.down_notified:
            check.down_notified = True
            events.append((NotificationEventType.ENDPOINT_DOWN, context))

    expires = check.domain_expires_at if check.kind == "domain" else check.cert_expires_at
    if expires is not None:
        expires_utc = _aware(expires)
        days_left = (expires_utc - now).total_seconds() / 86400
        # Both aware: a naive time never equals an aware one, and the warning
        # would be sent again with every check.
        warned = check.cert_warned_for
        if days_left <= check.cert_warn_days and (
            warned is None or _aware(warned) != expires_utc
        ):
            check.cert_warned_for = expires_utc
            events.append(
                (
                    NotificationEventType.DOMAIN_EXPIRING
                    if check.kind == "domain"
                    else NotificationEventType.CERT_EXPIRING,
                    {
                        **context,
                        "days": str(max(0, int(days_left))),
                        "expires_at": expires_utc.strftime("%Y-%m-%d %H:%M UTC"),
                    },
                )
            )
    return events


def is_due(check: EndpointCheck, now: datetime) -> bool:
    if not check.enabled:
        return False
    if check.kind == "push" and not push_overdue(check, now):
        # Nothing to look at while heartbeats arrive on time; an overdue
        # one is recorded once per interval for as long as it stays away.
        return False
    if check.last_checked_at is None:
        return True
    last = check.last_checked_at.replace(tzinfo=UTC)
    return now - last >= timedelta(seconds=max(check.interval_seconds, 30))
