"""One run of the apt update/upgrade/autoremove/autoclean sequence on a
machine — see `app.ssh.updates` for the actual commands and `app.tasks.update_run_jobs`
for the background job that executes and records it.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text, false, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.models.machine import Machine
from app.db.pg_enum import pg_enum


class UpgradeStrategy(enum.StrEnum):
    """How an update run upgrades apt packages (`app.ssh.updates`):

    - `upgrade` — `apt-get upgrade`: never removes a package or installs a
      new one; an upgrade that would need either is held back.
    - `full_upgrade` — `apt-get full-upgrade`: may install new dependencies
      and remove conflicting packages (what Proxmox VE recommends).
    - `dist_upgrade` — `apt-get dist-upgrade`, the older name of exactly the
      same thing as `full-upgrade`; kept so existing scheduled tasks, API
      calls and stored runs keep working, no longer offered in the forms.
    - `security` — only packages with a pending update from a `*-security`
      suite, via `apt-get install --only-upgrade`.
    """

    DIST_UPGRADE = "dist_upgrade"
    FULL_UPGRADE = "full_upgrade"
    UPGRADE = "upgrade"
    SECURITY = "security"



class UpdateRunStatus(enum.StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class MachineUpdateRun(Base):
    """A single update attempt, always: `apt-get update`, then the chosen
    upgrade strategy, then `autoremove` and `autoclean` unconditionally
    (see `app.ssh.updates.build_update_command`)."""

    __tablename__ = "machine_update_runs"
    __table_args__ = (
        Index("ix_machine_update_runs_batch_id", "batch_id"),
        Index("ix_machine_update_runs_created_at", "created_at"),
        # The few runs not over yet — what `_reconcile_update_runs` looks
        # at every minute, however long the history grows.
        Index(
            "ix_machine_update_runs_open",
            "status",
            postgresql_where=text("status IN ('pending', 'running')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)

    machine_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("machines.id", ondelete="CASCADE"), nullable=False, index=True
    )
    machine: Mapped[Machine] = relationship(foreign_keys=[machine_id])

    # Shared across every run triggered together from a group/"All machines"
    # action, so they can be listed as one batch. NULL for a single-machine
    # trigger. Not a foreign key to anything — it's just a grouping key.
    batch_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)

    strategy: Mapped[UpgradeStrategy] = mapped_column(
        pg_enum(UpgradeStrategy, name="upgrade_strategy"), nullable=False
    )
    status: Mapped[UpdateRunStatus] = mapped_column(
        pg_enum(UpdateRunStatus, name="update_run_status"),
        nullable=False,
        default=UpdateRunStatus.PENDING,
    )

    output: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(String(1024), nullable=True)

    # Reboot the machine afterwards — only when the update left it needing
    # one (app.tasks.update_run_jobs._finish_update_run).
    reboot_if_required: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    # "not_needed" / "rebooted" (and back within the wait) / "not_back"
    # (rebooted, but never answered again) / "failed" (the reboot command
    # itself failed). None = no reboot was asked for.
    reboot_outcome: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # A rolling batch runs in this order — the runs of the next position
    # start only once every run of this one succeeded and, if it rebooted,
    # came back (and passed the health gate, if asked). One run per position
    # = one machine at a time; a canary batch puts one machine at 0 and the
    # rest together at 1 (app.services.machine_actions.trigger_updates).
    # None = runs in parallel with the rest of its batch.
    rollout_position: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Set on the runs of a parallel batch that must wait for all the others:
    # the machine debcontrol runs on (1), then the hypervisor under it (2) —
    # see app.services.self_host and app.tasks.update_run_jobs._release_held_runs.
    hold_order: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Take a Proxmox snapshot of the guest first, when the machine is a
    # recognised guest of a managed Proxmox host (app.services.update_snapshots).
    snapshot_before: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    # Health gate (app.services.update_health_gate): compare failed systemd
    # units, running containers and the machine's endpoint checks before and
    # after the update; a run that made things worse stops its rollout.
    health_gate: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    # {"failed_units": [...], "containers": [...] | None, "checks": {...}}
    health_before: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    health_after: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # "same" / "worse" / "unknown" (a picture could not be taken). None =
    # no gate asked for, or not evaluated yet.
    health_outcome: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # The snapshot that was taken, and where: enough to roll back to it
    # later without guessing. All NULL when none was taken.
    snapshot_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    snapshot_host_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("machines.id", ondelete="SET NULL"), nullable=True
    )
    snapshot_node: Mapped[str | None] = mapped_column(String(63), nullable=True)
    snapshot_type: Mapped[str | None] = mapped_column(String(8), nullable=True)
    snapshot_vmid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Why a requested snapshot was not taken ("not_a_guest").
    snapshot_note: Mapped[str | None] = mapped_column(String(32), nullable=True)
    snapshot_rolled_back_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # A JSON object of {package_name: installed_version}, captured via
    # `dpkg-query` right before the upgrade step of a real (non-rollback)
    # run — the basis for "Roll back this update" (see
    # `app.ssh.updates.capture_package_snapshot` /
    # `app.tasks.update_run_jobs._rollback_machine_update`). NULL for a run whose
    # snapshot capture itself failed (logged, never fatal to the update
    # itself) or one predating this feature — "Roll back" simply isn't
    # offered for those. Never populated on a rollback run itself, since a
    # rollback isn't something you roll back further (see
    # `rollback_of_run_id` below).
    package_snapshot: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Set only on a rollback run, pointing at the original update run whose
    # `package_snapshot` it was rolled back to. `ON DELETE SET NULL` rather
    # than CASCADE: the retention purge (`app.tasks.retention_jobs.
    # purge_old_machine_update_runs`) or a machine deletion may remove the
    # source run first — the rollback run's own history (what it did, to
    # which machine) stays meaningful without it, it just loses the
    # "rollback of run X" cross-reference.
    rollback_of_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("machine_update_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # The update's detached job on the machine (app.ssh.detached_updates),
    # named after this run — set right before it is started, so a run
    # whose task stopped can read how its job ended. NULL for a run started
    # before updates ran detached, or stopped before its job started.
    remote_job: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Refreshed every few seconds by the task following the run; one gone
    # quiet is resumed by app.tasks.update_run_jobs._reconcile_update_runs.
    heartbeat_at: Mapped[datetime | None] = mapped_column(nullable=True)

    started_at: Mapped[datetime | None] = mapped_column(nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return (
            f"MachineUpdateRun(id={self.id!r}, machine_id={self.machine_id!r}, "
            f"status={self.status!r})"
        )
