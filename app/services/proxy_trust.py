"""Whether anybody who reaches the web port can choose the address debcontrol
believes they come from.

That is so with `TRUST_FORWARDED_FOR=true` (the shipped .env has it) and
`TRUSTED_PROXY_IPS=*` while the port is published beyond this host: a forged
`X-Forwarded-For` then gets around the per-address sign-in limit and the
network allowlist, and lands in the audit log. Shown on Health → Problems
and in "Needs attention", with the value to set.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from app.core.config import Settings, get_settings
from app.core.proxy_headers import forwarding_peers


@dataclass(frozen=True)
class OpenTrust:
    # The address most forwarded requests came from since the start; None
    # when there was none yet. A proposal: only the operator knows whether
    # that is their proxy.
    suggested: str | None


def _only_this_host(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.strip("[] ")).is_loopback
    except ValueError:
        return address.strip().lower() == "localhost"


def find(settings: Settings | None = None) -> OpenTrust | None:
    settings = settings or get_settings()
    if (
        not settings.trust_forwarded_for
        or not settings.trust_all_proxies
        or _only_this_host(settings.app_bind_address)
    ):
        return None
    seen = forwarding_peers.most_common(1)
    return OpenTrust(suggested=seen[0][0] if seen else None)
