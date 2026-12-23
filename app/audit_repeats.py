"""Merging what a stranger can repeat without end in the audit log.

A refused sign-in or a self-registration with a bad token needs no account,
so anybody could fill the log (and the database under it) with one line per
request. Per address and action, the first `LISTED` entries of a window are
written as they are; after that only the milestones of 1-2-5 series (50,
100, 200, 500, ...), each saying how many there have been.

`LISTED` equals the per-address sign-in limit of the same length
(`app.web.routes.auth`), so every password actually tried is still listed,
and nobody can hide a guess behind a flood of their own.
"""

from __future__ import annotations

import ipaddress
import logging

from fastapi import Request

from app.auth.rate_limit import count_in_window

logger = logging.getLogger(__name__)

LISTED = 30
WINDOW_SECONDS = 300


def source_of(address: str | None) -> str:
    """The address to count under: an IPv6 client has a whole /64 to pick
    addresses from, so that is one source."""
    try:
        parsed = ipaddress.ip_address(address or "")
    except ValueError:
        return "unknown"
    if parsed.version == 6:
        return str(ipaddress.ip_network((parsed, 64), strict=False))
    return str(parsed)


def is_milestone(count: int) -> bool:
    digits = str(count)
    return digits[0] in "125" and not digits[1:].strip("0")


async def seen(request: Request, address: str | None, action: str) -> int | None:
    """How many times this has happened in the current window, this time
    included; None when it can't be told (then everything is written: an
    audit log with too much in it beats one with a gap)."""
    redis = getattr(request.app.state, "redis", None)
    if redis is None:
        return None
    try:
        return await count_in_window(
            redis, f"audit:repeat:{action}:{source_of(address)}", window_seconds=WINDOW_SECONDS
        )
    except Exception:
        logger.warning("Could not count a repeated audit entry", exc_info=True)
        return None


def note(count: int) -> str:
    return (
        f" ({count} times from this address within {WINDOW_SECONDS // 60} minutes; "
        "not every one is listed)"
    )
