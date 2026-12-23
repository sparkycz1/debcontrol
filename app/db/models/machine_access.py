"""Who gets onto the machines and what runs there on a schedule
(`app.services.machine_access`, collected by `app.tasks.access`).

- `MachineAccess` — one row per machine: its accounts with their SSH keys
  and sudo, its timers and cron jobs, and how far its journal was read.
- `SshLogin` — one row per login over SSH. Kept for
  `AppSettings.ssh_login_retention_days`.
- `SshFailedLogin` — failed attempts, added up per machine, day and source
  address: a server on the internet gets thousands a day.
- `SshKeyRemoval` — a key someone had debcontrol take out of a machine's
  `authorized_keys`, and how that went.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class MachineAccess(Base):
    __tablename__ = "machine_access"

    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), primary_key=True
    )
    checked_at: Mapped[datetime] = mapped_column(nullable=False)
    # Whether sshd's journal could be read: True, False (not allowed to),
    # None (the machine has none).
    logins_readable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # The newest sshd line taken in, as Unix time (journal precision), and
    # since when logins are followed at all.
    logins_until: Mapped[float | None] = mapped_column(Float, nullable=True)
    logins_since: Mapped[datetime | None] = mapped_column(nullable=True)
    # `app.ssh.accounts.parse`; None until read once.
    accounts: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    # False: other accounts' keys or the sudoers files could not be read.
    accounts_complete: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    # `app.ssh.timers`; None until read once.
    jobs: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    cron_readable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Since when cron's journal was read without a gap.
    cron_covered_from: Mapped[datetime | None] = mapped_column(nullable=True)


class SshLogin(Base):
    __tablename__ = "ssh_logins"
    __table_args__ = (
        Index("ix_ssh_logins_machine_id_at", "machine_id", "at"),
        # "Was this address here before?"
        Index("ix_ssh_logins_machine_id_network", "machine_id", "network"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=False
    )
    at: Mapped[datetime] = mapped_column(nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    address: Mapped[str] = mapped_column(String(64), nullable=False)
    # `app.ssh.logins.network_of(address)`: what "a new address" compares.
    network: Mapped[str] = mapped_column(String(64), nullable=False)
    # "publickey", "password", "keyboard-interactive/pam", ...
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    key_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The first login from there since the machine is followed.
    new_address: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )


class SshFailedLogin(Base):
    __tablename__ = "ssh_failed_logins"
    __table_args__ = (UniqueConstraint("machine_id", "day", "address"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=False
    )
    # The UTC day.
    day: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    # "" adds up the addresses past the ones kept one by one.
    address: Mapped[str] = mapped_column(String(64), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
    last_at: Mapped[datetime] = mapped_column(nullable=False)
    # The account names it tried most, for showing.
    usernames: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)


class SshKeyRemoval(Base):
    __tablename__ = "ssh_key_removals"
    __table_args__ = (Index("ix_ssh_key_removals_fingerprint", "fingerprint", "requested_at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    comment: Mapped[str | None] = mapped_column(String(200), nullable=True)
    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=False
    )
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # "pending", "removed", "not_there", "no_access", "write_failed",
    # "protected" (debcontrol's own key) or "unreachable".
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
