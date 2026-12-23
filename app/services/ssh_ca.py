"""debcontrol's SSH certificate authority, for the Settings page, a
machine's Settings tab and the REST API alike (`app.ssh.certificates`
for how signing works, `app.tasks.ssh_access_jobs._enable_ssh_certificate` for
switching a machine over)."""

from __future__ import annotations

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.machine import Machine
from app.db.models.ssh_identity import SSHIdentity
from app.ssh import certificates
from app.ssh.identity import get_or_create_identity


class CertificateAuthorityInUseError(Exception):
    """Machines still sign in with certificates from this CA."""

    def __init__(self, count: int) -> None:
        super().__init__(count)
        self.count = count


async def machines_using(db: AsyncSession) -> int:
    """Machines that sign in with a certificate from the CA or have a host
    certificate it signed (which it renews)."""
    return int(
        (
            await db.execute(
                select(func.count())
                .select_from(Machine)
                .where(
                    or_(
                        Machine.ssh_certificate.is_(True),
                        Machine.host_certificate_path.is_not(None),
                    )
                )
            )
        ).scalar_one()
    )


async def create(db: AsyncSession) -> SSHIdentity:
    """Create the CA; `ValueError` when one exists."""
    identity = await get_or_create_identity(db)
    certificates.create(identity)
    await db.commit()
    return identity


async def remove(db: AsyncSession) -> None:
    """Delete the CA — refused while a machine still uses it, since that
    machine could no longer sign in with a certificate."""
    count = await machines_using(db)
    if count:
        raise CertificateAuthorityInUseError(count)
    identity = await get_or_create_identity(db)
    certificates.remove(identity)
    await db.commit()


async def stop_using(db: AsyncSession, machine: Machine) -> None:
    """Back to the plain key for `machine` (it must still be in the
    machine's `authorized_keys`). The machine keeps trusting the CA until
    someone removes `TrustedUserCAKeys` there."""
    machine.ssh_certificate = False
    await db.commit()
