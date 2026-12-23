"""The security audit of a machine (`app.services.security_audit`)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime

from app.core.app_settings import get_or_create_app_settings
from app.db import session as db_session
from app.db.models.machine import Machine
from app.db.models.security_audit import SecurityAudit, SecurityAuditStatus
from app.services import machine_health, security_audit
from app.services.live_updates import KIND_AUDIT, publish_machine_event
from app.ssh.credentials import resolve_machine_credential
from app.ssh.exceptions import SSHConnectionError
from app.ssh.lynis import AuditRunError
from app.ssh.lynis import run_audit as run_lynis_audit
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


async def _run_security_audit(audit_id: str) -> None:
    """Run one pending `SecurityAudit`: debcontrol's own checks and Lynis
    on its machine (`app.ssh.lynis`), installing or updating Lynis first
    when the audit asks to, then keep the parsed report and drop the
    machine's oldest audits beyond `security_audit.KEEP_PER_MACHINE`.
    Either half is enough for a successful audit; `error` then says what
    the other one couldn't do."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        audit = await session.get(SecurityAudit, uuid.UUID(audit_id))
        if audit is None or audit.status != SecurityAuditStatus.PENDING:
            return
        machine = await session.get(Machine, audit.machine_id)
        if machine is None:
            return
        audit.status = SecurityAuditStatus.RUNNING
        started_at = audit.started_at = datetime.now(UTC)
        await session.commit()
        await publish_machine_event(str(machine.id), KIND_AUDIT)

        error: str | None = None
        succeeded = False
        console = logfile = stderr = ""
        try:
            secret = await resolve_machine_credential(machine, session)
            result = await run_lynis_audit(
                machine,
                secret,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
                run_timeout_seconds=security_audit.RUN_TIMEOUT_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            error = str(exc) or type(exc).__name__
            if isinstance(exc, AuditRunError):
                console = exc.partial_log
        else:
            console, logfile, stderr = result.console, result.logfile, result.stderr
            audit.lynis_version = result.version
            audit.privileged = result.privileged
            audit.hardening_index = result.hardening_index
            audit.tests_done = result.tests_done
            audit.warnings = result.warnings
            audit.suggestions = result.suggestions
            audit.details = result.details
            audit.facts = result.facts
            audit.checks = result.checks
            if result.cisofy_failed:
                logger.info(
                    "Security audit of %s: CISOfy's Lynis repository could not be added",
                    machine.name,
                )
            if result.missing:
                error = (
                    "Lynis could not be installed on this machine."
                    if result.install_failed
                    else "Lynis is not installed on this machine."
                )
                if result.cisofy_failed:
                    error += " CISOfy's repository (packages.cisofy.com) was not reachable."
            elif not result.usable:
                error = (
                    f"Lynis exited with status {result.exit_status} without a report: "
                    f"{result.output[-500:]}"
                ).strip()
            # debcontrol's own checks stand on their own: with them the
            # audit succeeded, and `error` says what Lynis couldn't do.
            succeeded = result.usable or bool(result.checks)
        audit.error = error[:1024] if error else None
        audit.status = (
            SecurityAuditStatus.SUCCEEDED
            if error is None or succeeded
            else SecurityAuditStatus.FAILED
        )
        finished_at = audit.finished_at = datetime.now(UTC)
        audit.run_log = security_audit.build_run_log(
            machine_name=machine.name,
            started_at=started_at,
            finished_at=finished_at,
            started_by=audit.started_by,
            checks=audit.checks,
            console=console,
            logfile=logfile,
            stderr=stderr,
            error=error,
        )
        await session.flush()
        await security_audit.prune(session, machine.id)
        await session.commit()
        await publish_machine_event(str(machine.id), KIND_AUDIT)
        await machine_health.refresh(session, machine)


@celery_app.task(
    name="app.tasks.jobs.run_security_audit",
    time_limit=security_audit.TASK_TIME_LIMIT_SECONDS,
)
def run_security_audit(audit_id: str) -> None:
    asyncio.run(_run_security_audit(audit_id))
