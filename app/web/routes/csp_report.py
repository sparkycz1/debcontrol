"""`POST /csp-report`: where browsers report Content-Security-Policy
violations (`report-uri` and the Reporting API's `report-to`, both set by
`app.main`'s security headers).

A CSP violation is otherwise silent on the server: the route answered 200,
and only a browser console shows the widget that stayed blank. Each report
lands on **Health → Problems** as a problem of no machine with the source
`csp:<directive>` (`app.services.background_problems`; one row per
directive, bumped by repeats, closed after a quiet week), so a blocked script or style —
a bug of ours or an injection attempt — shows up where the operator looks.

Public on purpose (the login page reports too, and the Reporting API sends
no cookies), so it trusts nothing it is sent:

- the body is capped at `MAX_BODY_BYTES` and must be JSON;
- a client IP may send `RATE_LIMIT` reports per minute, the rest are
  dropped (always 204, so a sender learns nothing);
- only reports about a page of this very host are kept, and of that page
  only its path, with the token of a `/status/`, `/push/` or
  `/hooks/docker/` address cut off;
- every field is cut to a short length before it is stored.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response, status

from app.audit import client_ip
from app.auth.rate_limit import check_rate_limit
from app.db import session as db_session
from app.services import background_problems

logger = logging.getLogger(__name__)

router = APIRouter()

PATH = "/csp-report"
MAX_BODY_BYTES = 16 * 1024
RATE_LIMIT = 20
_RATE_WINDOW_SECONDS = 60
# Addresses whose last part is a secret token: keep only the prefix.
_TOKEN_PREFIXES = ("/status/", "/push/", "/hooks/docker/")
_FIELD_LENGTH = 200


def _short(value: object) -> str:
    return str(value or "").replace("\n", " ").strip()[:_FIELD_LENGTH]


def _page_path(document_uri: str, host: str) -> str | None:
    """The reported page's path when it is a page of `host`, else None."""
    try:
        parts = urlsplit(document_uri)
    except ValueError:
        return None
    if parts.netloc.lower() != host.lower():
        return None
    path = parts.path or "/"
    for prefix in _TOKEN_PREFIXES:
        if path.startswith(prefix):
            return prefix + "…"
    return path[:_FIELD_LENGTH]


def _blocked(value: str) -> str:
    """The blocked resource without its query string ("inline", "eval" and
    the like are kept as they are)."""
    if "://" not in value:
        return value
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc}{parts.path}"[:_FIELD_LENGTH]


def parse_reports(payload: Any) -> list[dict[str, str]]:
    """The violations in a `report-uri` body (`{"csp-report": {...}}`) or a
    Reporting API body (a list of `{"type": "csp-violation", "body": {...}}`),
    each as {document, directive, blocked, source, disposition}."""
    raw: list[dict[str, Any]] = []
    if isinstance(payload, dict) and isinstance(payload.get("csp-report"), dict):
        report = payload["csp-report"]
        raw.append(
            {
                "document": report.get("document-uri"),
                "directive": report.get("effective-directive")
                or report.get("violated-directive"),
                "blocked": report.get("blocked-uri"),
                "source": report.get("source-file"),
                "disposition": report.get("disposition"),
                "sample": report.get("script-sample"),
            }
        )
    elif isinstance(payload, list):
        for item in payload[:10]:
            if not isinstance(item, dict) or item.get("type") != "csp-violation":
                continue
            body = item.get("body")
            if not isinstance(body, dict):
                continue
            raw.append(
                {
                    "document": body.get("documentURL") or item.get("url"),
                    "directive": body.get("effectiveDirective"),
                    "blocked": body.get("blockedURL"),
                    "source": body.get("sourceFile"),
                    "disposition": body.get("disposition"),
                    "sample": body.get("sample"),
                }
            )
    entries = [{key: _short(value) for key, value in entry.items()} for entry in raw]
    for entry in entries:
        entry["sample"] = _sink(entry["directive"], entry.pop("sample"))
    return entries


def _sink(directive: str, sample: str) -> str:
    """For a Trusted Types report, the sink it names ("Element innerHTML"),
    never the HTML or script sample after it — that could be page data."""
    if not directive.lower().startswith(("require-trusted-types-for", "trusted-types")):
        return ""
    name = sample.split("|", 1)[0].strip()[:60]
    return name if name and all(c.isalnum() or c in " ._-" for c in name) else ""


def _directive(value: str) -> str:
    """A directive name as reported, or "other" for anything that isn't
    one (letters and dashes only, as every CSP directive is)."""
    name = value.strip().lower()[:40]
    return name if name and all(c.isalpha() or c == "-" for c in name) else "other"


def describe(report: dict[str, str], page: str) -> str:
    """One line for the Problems page."""
    blocked = report.get("sample") or _blocked(report["blocked"]) or "?"
    text = f"{report['directive'] or '?'} blocked {blocked} on {page}"
    if report["disposition"] == "report":
        text += " (report only)"
    return text


@router.post(PATH, include_in_schema=False, status_code=status.HTTP_204_NO_CONTENT)
async def csp_report(request: Request) -> Response:
    done = Response(status_code=status.HTTP_204_NO_CONTENT)
    redis = request.app.state.redis
    key = f"rate_limit:csp_report:{client_ip(request) or 'unknown'}"
    try:
        within = await check_rate_limit(
            redis, key, limit=RATE_LIMIT, window_seconds=_RATE_WINDOW_SECONDS
        )
    except Exception:
        # No Redis, no reports: never let reporting cost anything else.
        logger.warning("CSP report dropped: rate limit unavailable", exc_info=True)
        return done
    if not within:
        return done
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            return done
    try:
        payload = json.loads(body or b"null")
    except ValueError:
        return done
    host = request.headers.get("host", "")
    reports: list[tuple[str, str]] = []
    for report in parse_reports(payload):
        page = _page_path(report["document"], host)
        if page is not None:
            source = background_problems.CSP_SOURCE_PREFIX + _directive(report["directive"])
            reports.append((source, describe(report, page)))
    if not reports:
        return done
    try:
        async with db_session.AsyncSessionLocal() as db:
            for source, message in reports:
                await background_problems.record(db, None, source, message, kind="csp")
    except Exception:
        logger.warning("Could not record a CSP report", exc_info=True)
    return done
