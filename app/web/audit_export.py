"""The audit log as a CSV or JSON download, for `/audit/export` and its API
twin: read and sent in batches. An unfiltered log can have hundreds of
thousands of entries; building one string out of them took most of a
minute, during which the server answered nobody else.
"""

from __future__ import annotations

import csv
import io
import json
import textwrap
from collections.abc import AsyncGenerator, Sequence
from datetime import UTC, datetime
from typing import Any

from fastapi import Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql import Select

from app.audit import log_event
from app.db.models.audit_log import AuditLogEntry
from app.web.audit_search import apply_audit_filters

_BATCH = 500

EXPORT_FIELDS = (
    "sequence",
    "created_at",
    "actor",
    "ip_address",
    "geo_country",
    "geo_city",
    "action",
    "outcome",
    "summary",
    "target_type",
    "target_id",
    "target_label",
    "details",
    "prev_hash",
    "entry_hash",
)

# Spreadsheet apps (Excel, LibreOffice, Google Sheets) treat a cell starting
# with one of these characters as a formula, not text — a machine/group/role
# name or a username (all attacker-influenceable, end up in `summary`/
# `target_label`/`details`) crafted like `=cmd|'/c calc'!A0` would otherwise
# execute when an admin opens the exported CSV. Prefixing with a single quote
# forces spreadsheet apps to treat it as plain text while leaving the actual
# audit data (and the JSON export, never opened by a spreadsheet app) intact.
_FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(_FORMULA_TRIGGER_CHARS):
        return f"'{value}"
    return value


def _row(entry: AuditLogEntry) -> dict[str, Any]:
    return {
        "sequence": entry.sequence,
        "created_at": entry.created_at.isoformat(),
        "actor": entry.actor,
        "ip_address": entry.ip_address,
        "geo_country": entry.geo_country,
        "geo_city": entry.geo_city,
        "action": entry.action,
        "outcome": entry.outcome.value,
        "summary": entry.summary,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "target_label": entry.target_label,
        "details": json.dumps(entry.details) if entry.details is not None else None,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


def _csv_text(rows: Sequence[dict[str, Any]], *, header: bool = False) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=EXPORT_FIELDS)
    if header:
        writer.writeheader()
    writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in rows)
    return buffer.getvalue()


def _json_text(rows: Sequence[dict[str, Any]]) -> str:
    return ",\n".join(textwrap.indent(json.dumps(row, indent=2), "  ") for row in rows)


async def _content(
    db_session_factory: async_sessionmaker[AsyncSession],
    query: Select[AuditLogEntry],
    *,
    as_json: bool,
) -> AsyncGenerator[str]:
    # Each batch in a short session of its own, closed before it is sent: a
    # slow (or stalled) download must not hold a database connection.
    yield "[" if as_json else _csv_text((), header=True)
    query = query.order_by(AuditLogEntry.created_at, AuditLogEntry.id).limit(_BATCH)
    page = query
    first = True
    while True:
        async with db_session_factory() as db:
            batch = (await db.scalars(page)).all()
        if not batch:
            break
        rows = [_row(entry) for entry in batch]
        if as_json:
            yield ("\n" if first else ",\n") + _json_text(rows)
        else:
            yield _csv_text(rows)
        first = False
        last = batch[-1]
        page = query.where(
            tuple_(AuditLogEntry.created_at, AuditLogEntry.id) > (last.created_at, last.id)
        )
    if as_json:
        yield "]" if first else "\n]"


async def export_response(
    request: Request,
    db: AsyncSession,
    *,
    q: str,
    outcome: str,
    target_type: str,
    target_id: str,
    format: str,
) -> Response:
    """The matching entries, oldest first, as a download; the export itself
    is logged, and is not part of what it exports."""
    until = datetime.now(UTC)
    matching = apply_audit_filters(
        select(AuditLogEntry), q=q, outcome=outcome, target_type=target_type, target_id=target_id
    ).where(AuditLogEntry.created_at <= until)
    count = (
        await db.scalar(
            select(func.count()).select_from(matching.with_only_columns(AuditLogEntry.id).subquery())
        )
        or 0
    )
    await log_event(
        db,
        request=request,
        action="audit_log.export",
        summary=f"Exported {count} audit log entry/entries as {format}",
        details={"count": count, "format": format, "q": q, "outcome": outcome},
    )
    as_json = format == "json"
    suffix, media_type = ("json", "application/json") if as_json else ("csv", "text/csv")
    return StreamingResponse(
        _content(
            request.app.state.db_session_factory,
            matching,
            as_json=as_json,
        ),
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="audit-log-{until:%Y%m%dT%H%M%SZ}.{suffix}"'
            )
        },
    )
