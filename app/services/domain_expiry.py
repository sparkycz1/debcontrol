"""When a domain name's registration runs out — the "domain" kind of
endpoint check.

Asked over RDAP, the registries' own JSON service (RFC 9082/9083): IANA's
list says which server answers for a top-level domain, and that server's
answer carries the date. Some registries (`.eu`, `.de`) publish none; for
those the date typed into the check is used.

Only `https://` servers from IANA's list are asked, redirects are not
followed, and an answer is read up to `MAX_ANSWER_BYTES`.
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx2

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP_SECONDS = 24 * 3600
MAX_ANSWER_BYTES = 2 * 1024 * 1024

_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

# (when it was read, {top-level domain: server}) — per worker process.
_servers: tuple[float, dict[str, str]] | None = None


class DomainLookupError(Exception):
    """The registry could not be asked: try again later."""


class NotRegisteredError(Exception):
    """The registry knows no such domain."""


def normalize(name: str) -> str | None:
    """`name` in the form registries use (lower case, punycode), or None
    when it is no domain name."""
    text = name.strip().rstrip(".").lower()
    try:
        ascii_name = text.encode("idna").decode("ascii") if not text.isascii() else text
    except UnicodeError:
        return None
    labels = ascii_name.split(".")
    if len(labels) < 2 or len(ascii_name) > 253 or labels[-1].isdecimal():
        return None
    return ascii_name if all(_LABEL_RE.fullmatch(label) for label in labels) else None


async def _get_json(client: httpx2.AsyncClient, url: str) -> tuple[int, Any]:
    try:
        async with client.stream("GET", url) as response:
            if response.status_code != 200:
                return response.status_code, None
            body = b""
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_ANSWER_BYTES:
                    raise DomainLookupError("The registry's answer is too long.")
        return 200, json.loads(body)
    except (httpx2.TimeoutException, TimeoutError) as exc:
        raise DomainLookupError("The registry did not answer in time.") from exc
    except (httpx2.HTTPError, httpx2.InvalidURL) as exc:
        raise DomainLookupError(f"The registry can't be asked: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise DomainLookupError("The registry's answer can't be read.") from exc


def parse_servers(data: Any) -> dict[str, str]:
    """IANA's list (RFC 9224) as {top-level domain: https server}."""
    servers: dict[str, str] = {}
    for entry in (data.get("services") if isinstance(data, dict) else None) or []:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        names, urls = entry[0], entry[1]
        if not isinstance(names, list) or not isinstance(urls, list):
            continue
        secure = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
        for name in names:
            if secure and isinstance(name, str):
                servers[name.lower()] = secure[0].rstrip("/")
    return servers


async def _server_for(client: httpx2.AsyncClient, domain: str) -> str | None:
    global _servers
    if _servers is None or time.monotonic() - _servers[0] > _BOOTSTRAP_SECONDS:
        status, data = await _get_json(client, BOOTSTRAP_URL)
        found = parse_servers(data) if status == 200 else {}
        if not found:
            raise DomainLookupError("IANA's list of registries can't be read.")
        _servers = (time.monotonic(), found)
    return _servers[1].get(domain.rpartition(".")[2])


def parse_expiry(data: Any) -> datetime | None:
    """The `expiration` event of an RDAP answer."""
    for event in (data.get("events") if isinstance(data, dict) else None) or []:
        if not isinstance(event, dict) or event.get("eventAction") != "expiration":
            continue
        try:
            when = datetime.fromisoformat(str(event.get("eventDate")))
            return (when if when.tzinfo else when.replace(tzinfo=UTC)).astimezone(UTC)
        except (ValueError, OverflowError):
            continue
    return None


async def lookup(domain: str, timeout_seconds: float) -> datetime | None:
    """When `domain` (`normalize`d) expires; None when its registry doesn't
    say. Raises `NotRegisteredError` and `DomainLookupError`."""
    async with httpx2.AsyncClient(
        timeout=timeout_seconds,
        headers={"Accept": "application/rdap+json", "User-Agent": "debcontrol-check"},
    ) as client:
        server = await _server_for(client, domain)
        if server is None:
            return None
        status, data = await _get_json(client, f"{server}/domain/{domain}")
    if status == 404:
        raise NotRegisteredError
    if status != 200:
        raise DomainLookupError(f"The registry answered HTTP {status}.")
    return parse_expiry(data)
