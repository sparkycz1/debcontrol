from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update

from app.audit import FIRST_KEPT, PURGE_ACTION, log_event, verify_chain
from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.audit_log import AuditLogEntry
from app.tasks import retention_jobs
from app.web import audit_export


async def test_log_event_chains_sequential_entries(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test.one", summary="first")
        await log_event(session, action="test.two", summary="second")
        await log_event(session, action="test.three", summary="third")

    async with db_session_factory() as session:
        result = await session.execute(select(AuditLogEntry).order_by(AuditLogEntry.sequence))
        entries = list(result.scalars().all())

    assert [e.sequence for e in entries] == [1, 2, 3]
    assert entries[0].prev_hash is None
    assert entries[1].prev_hash == entries[0].entry_hash
    assert entries[2].prev_hash == entries[1].entry_hash
    # Every hash is populated and distinct.
    hashes = {e.entry_hash for e in entries}
    assert len(hashes) == 3
    assert all(h and len(h) == 64 for h in hashes)


async def test_verify_chain_empty_log_is_ok(db_session_factory):
    async with db_session_factory() as session:
        result = await verify_chain(session)

    assert result.ok is True
    assert result.checked == 0


async def test_verify_chain_ok_on_untampered_log(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test.one", summary="first")
        await log_event(session, action="test.two", summary="second")

    async with db_session_factory() as session:
        result = await verify_chain(session)

    assert result.ok is True
    assert result.checked == 2


async def test_verify_chain_detects_altered_entry_content(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test.one", summary="first")
        await log_event(session, action="test.two", summary="second")

    async with db_session_factory() as session:
        result = await session.execute(select(AuditLogEntry).where(AuditLogEntry.sequence == 1))
        entry = result.scalar_one()
        entry.summary = "tampered!"
        await session.commit()

    async with db_session_factory() as session:
        result = await verify_chain(session)

    assert result.ok is False
    assert result.broken_at_sequence == 1


async def test_verify_chain_detects_deleted_most_recent_entry(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test.one", summary="first")
        await log_event(session, action="test.two", summary="second")

    async with db_session_factory() as session:
        result = await session.execute(select(AuditLogEntry).where(AuditLogEntry.sequence == 2))
        entry = result.scalar_one()
        await session.delete(entry)
        await session.commit()

    async with db_session_factory() as session:
        result = await verify_chain(session)

    # Entry #1 alone is internally consistent, but its hash no longer
    # matches the chain's recorded tip — the deletion is still caught.
    assert result.ok is False
    assert "tip" in result.message


async def test_verify_chain_detects_gap_from_deleted_middle_entry(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test.one", summary="first")
        await log_event(session, action="test.two", summary="second")
        await log_event(session, action="test.three", summary="third")

    async with db_session_factory() as session:
        result = await session.execute(select(AuditLogEntry).where(AuditLogEntry.sequence == 2))
        entry = result.scalar_one()
        await session.delete(entry)
        await session.commit()

    async with db_session_factory() as session:
        result = await verify_chain(session)

    assert result.ok is False
    assert result.broken_at_sequence == 2


async def test_verify_chain_accepts_a_log_shortened_by_retention(db_session_factory, monkeypatch):
    """The purge deletes from the oldest end; the first entry left still
    links to one that is gone, which used to be reported as tampering."""
    monkeypatch.setattr(db_session, "AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as session:
        settings = await get_or_create_app_settings(session)
        settings.audit_log_retention_days = 30
        for name in ("one", "two", "three", "four"):
            await log_event(session, action="test", summary=name)
        await session.execute(
            update(AuditLogEntry)
            .where(AuditLogEntry.sequence == 1)
            .values(created_at=datetime.now(UTC) - timedelta(days=60))
        )
        await session.commit()
        await retention_jobs._purge_old_audit_log_entries()
        result = await verify_chain(session)
        assert result.ok is True
        assert result.checked == 4  # two, three, four and the purge's own
        assert "#2" in result.message

        # One more removed by hand is not the purge's doing.
        await session.execute(delete(AuditLogEntry).where(AuditLogEntry.sequence == 2))
        await session.commit()
        result = await verify_chain(session)
        assert result.ok is False
        assert result.broken_at_sequence == 2


async def test_verify_chain_notices_a_missing_start_without_a_purge(db_session_factory):
    async with db_session_factory() as session:
        for name in ("one", "two", "three"):
            await log_event(session, action="test", summary=name)
        await session.execute(delete(AuditLogEntry).where(AuditLogEntry.sequence == 1))
        await session.commit()
        result = await verify_chain(session)
        assert result.ok is False
        assert result.broken_at_sequence == 1


async def test_verify_chain_after_a_purge_that_emptied_the_log(db_session_factory):
    async with db_session_factory() as session:
        await log_event(session, action="test", summary="one")
        await session.execute(delete(AuditLogEntry))
        await session.commit()
        await log_event(
            session, action=PURGE_ACTION, summary="Purged", details={FIRST_KEPT: None}
        )
        assert (await verify_chain(session)).ok


async def test_an_export_in_batches_has_every_entry_once(client, db_session_factory, monkeypatch):
    monkeypatch.setattr(audit_export, "_BATCH", 3)
    async with db_session_factory() as session:
        for number in range(10):
            await log_event(session, action="test", summary=f"entry {number}")
    rows = (await client.get("/audit/export?format=json&q=entry+")).json()
    assert [row["summary"] for row in rows] == [f"entry {number}" for number in range(10)]


async def test_an_entry_too_long_or_unprintable_is_kept(db_session_factory):
    """PostgreSQL refuses both; the entry used to be dropped with only a
    line in the server log — a way to try passwords unseen."""
    async with db_session_factory() as session:
        await log_event(
            session, action="test", summary="x" * 5000, target_label="a\0b", actor="y" * 400,
            ip_address="fe80::1%" + "z" * 200,
        )
        entry = (await session.execute(select(AuditLogEntry))).scalar_one()
        assert len(entry.summary) == 500
        assert entry.summary.endswith("…")
        assert entry.target_label == "a\ufffdb"
        assert len(entry.actor or "") == 255
        assert (await verify_chain(session)).ok
