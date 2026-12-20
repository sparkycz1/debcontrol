"""`Server-Timing` for a signed-in browser: how long a page took on the
server and how much of that was the database, readable in the browser's
developer tools (Network → Timing) — so a slow page can be told apart
from a slow network, and a database-bound one from a template-bound one.

    Server-Timing: app;dur=84.2, db;dur=31.7;desc="12 queries"

Shown only to a signed-in account (`app.main` adds it once the session
middleware has put `request.state.user` there): timings are harmless but
nothing an anonymous visitor needs. The database share is measured with
SQLAlchemy's cursor events on every engine, into a per-request
`RequestTiming` held in a context variable — SQLAlchemy's async layer runs
the driver in a greenlet that inherits the caller's context, so the
events of a request's own queries land in that request's object.
"""

from __future__ import annotations

import time
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine


@dataclass
class RequestTiming:
    started: float
    db_seconds: float = 0.0
    queries: int = 0

    def header(self) -> str:
        total_ms = (time.perf_counter() - self.started) * 1000
        return (
            f"app;dur={total_ms:.1f}, "
            f'db;dur={self.db_seconds * 1000:.1f};desc="{self.queries} queries"'
        )


current: ContextVar[RequestTiming | None] = ContextVar("server_timing", default=None)
_QUERY_STARTED = "server_timing_started"


def start() -> RequestTiming:
    timing = RequestTiming(started=time.perf_counter())
    current.set(timing)
    return timing


def _before(conn: Any, cursor: Any, statement: Any, params: Any, context: Any, many: Any) -> None:
    if current.get() is not None:
        conn.info.setdefault(_QUERY_STARTED, []).append(time.perf_counter())


def _after(conn: Any, cursor: Any, statement: Any, params: Any, context: Any, many: Any) -> None:
    timing = current.get()
    stack = conn.info.get(_QUERY_STARTED)
    if timing is None or not stack:
        return
    timing.db_seconds += time.perf_counter() - stack.pop()
    timing.queries += 1


def install() -> None:
    """Listen on every engine (idempotent)."""
    if not event.contains(Engine, "before_cursor_execute", _before):
        event.listen(Engine, "before_cursor_execute", _before)
        event.listen(Engine, "after_cursor_execute", _after)
