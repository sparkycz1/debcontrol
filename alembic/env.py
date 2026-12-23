"""Alembic environment — async engine, URL comes from the application config."""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context
from app.core.config import get_settings
from app.db.base import Base
from app.db.models import (  # noqa: F401 - registers models with metadata
    AiAttachment,
    AppSettings,
    AuditChainState,
    AuditLogEntry,
    BackgroundProblem,
    ConfigBackupRun,
    Disk,
    DiskEvent,
    DiskSample,
    DockerBackup,
    DockerContainerSetting,
    DockerImageScan,
    DockerJob,
    DockerRegistry,
    DockerRegistryLogin,
    DockerStack,
    DockerStackVersion,
    DockerVariable,
    EndpointCheck,
    EndpointCheckResult,
    FleetSnapshot,
    FleetSummary,
    Machine,
    MachineAccess,
    MachineBaseline,
    MachineChange,
    MachineGroup,
    MachineHealthSnooze,
    MachineNote,
    MachinePowerDay,
    MachineReachabilitySample,
    MachineUpdateRun,
    MaintenanceWindow,
    PendingMachine,
    Role,
    RolePermission,
    SavedAuditView,
    SavedLogView,
    SavedMachineView,
    ScheduledTask,
    ScheduledTaskRun,
    SSHIdentity,
    Tag,
    TemporaryPermissionGrant,
    TotpRecoveryCode,
    TuneUpRun,
    User,
    UserSession,
    WebAuthnCredential,
)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# The single source of truth for the DB URL is the app config (.env), not alembic.ini.
config.set_main_option("sqlalchemy.url", get_settings().database_url)


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
