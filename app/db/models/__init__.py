from app.db.models.ai_attachment import AiAttachment
from app.db.models.ai_conversation import AiConversation
from app.db.models.ai_message import AiMessage, AiMessageRole, PendingActionStatus
from app.db.models.ai_model import AiModel
from app.db.models.ai_provider import AiProviderConfig, AiProviderKind
from app.db.models.ai_usage import AiUsageRecord
from app.db.models.api_token import ApiToken
from app.db.models.app_settings import AppSettings, FleetSummaryFrequency
from app.db.models.audit_log import AuditChainState, AuditLogEntry, AuditOutcome
from app.db.models.background_problem import BackgroundProblem
from app.db.models.config_backup import ConfigBackupRun
from app.db.models.disk import Disk, DiskEvent, DiskSample
from app.db.models.docker import (
    DockerBackup,
    DockerContainerSetting,
    DockerImageFinding,
    DockerImagePackage,
    DockerImageScan,
    DockerJob,
    DockerJobKind,
    DockerJobStatus,
    DockerRegistry,
    DockerRegistryLogin,
    DockerStack,
    DockerStackVersion,
    DockerVariable,
    DockerVulnerabilityAcceptance,
    StackSource,
    UpdatePolicy,
    VulnerabilityGate,
)
from app.db.models.endpoint_check import EndpointCheck
from app.db.models.endpoint_check_result import EndpointCheckResult
from app.db.models.fleet_snapshot import FleetSnapshot
from app.db.models.fleet_summary import FleetSummary
from app.db.models.geoip_database import GeoipDatabase
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_access import (
    MachineAccess,
    SshFailedLogin,
    SshKeyRemoval,
    SshLogin,
)
from app.db.models.machine_baseline import MachineBaseline
from app.db.models.machine_change import MachineChange
from app.db.models.machine_group import MachineGroup
from app.db.models.machine_health_snooze import MachineHealthSnooze
from app.db.models.machine_monitoring_sample import MachineMonitoringSample
from app.db.models.machine_note import MachineNote
from app.db.models.machine_package import MachinePackage
from app.db.models.machine_power_day import MachinePowerDay
from app.db.models.machine_reachability_sample import MachineReachabilitySample
from app.db.models.machine_service import MachineService
from app.db.models.machine_tag import Tag
from app.db.models.machine_update_run import MachineUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.db.models.machine_watched_file import MachineWatchedFile
from app.db.models.maintenance_window import MaintenanceWindow
from app.db.models.notification_condition import NotificationCondition, NotificationConditionState
from app.db.models.notification_log import (
    NotificationDeliveryChannel,
    NotificationDeliveryStatus,
    NotificationHeldItem,
    NotificationLog,
)
from app.db.models.notification_rule import (
    NotificationCustomTemplate,
    NotificationEventType,
    NotificationRule,
    NotificationTemplate,
)
from app.db.models.pending_machine import PendingMachine
from app.db.models.role import Permission, Role, RolePermission
from app.db.models.runbook import Runbook, RunbookRun, RunbookRunStatus
from app.db.models.saved_audit_view import SavedAuditView
from app.db.models.saved_log_view import SavedLogView
from app.db.models.saved_machine_view import SavedMachineView
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from app.db.models.scheduled_task_run import ScheduledTaskRun, ScheduledTaskRunStatus
from app.db.models.security_audit import (
    SecurityAudit,
    SecurityAuditStatus,
    SecurityAuditSuppression,
)
from app.db.models.ssh_identity import SSHIdentity
from app.db.models.temporary_permission_grant import TemporaryPermissionGrant
from app.db.models.terminal_recording import TerminalRecording
from app.db.models.totp_recovery_code import TotpRecoveryCode
from app.db.models.tune_up import TuneUpRun
from app.db.models.user import AuthProvider, User
from app.db.models.user_machine_group_access import UserMachineGroupAccess
from app.db.models.user_session import UserSession
from app.db.models.webauthn_credential import WebAuthnCredential

__all__ = [
    "AiAttachment",
    "AiConversation",
    "AiMessage",
    "AiMessageRole",
    "AiModel",
    "AiProviderConfig",
    "AiProviderKind",
    "AiUsageRecord",
    "ApiToken",
    "AppSettings",
    "AuditChainState",
    "AuditLogEntry",
    "AuditOutcome",
    "AuthMethod",
    "AuthProvider",
    "BackgroundProblem",
    "ConfigBackupRun",
    "Disk",
    "DiskEvent",
    "DiskSample",
    "DockerBackup",
    "DockerContainerSetting",
    "DockerImageFinding",
    "DockerImagePackage",
    "DockerImageScan",
    "DockerJob",
    "DockerJobKind",
    "DockerJobStatus",
    "DockerRegistry",
    "DockerRegistryLogin",
    "DockerStack",
    "DockerStackVersion",
    "DockerVariable",
    "DockerVulnerabilityAcceptance",
    "EndpointCheck",
    "EndpointCheckResult",
    "FleetSnapshot",
    "FleetSummary",
    "FleetSummaryFrequency",
    "GeoipDatabase",
    "Machine",
    "MachineAccess",
    "MachineBaseline",
    "MachineChange",
    "MachineGroup",
    "MachineHealthSnooze",
    "MachineMonitoringSample",
    "MachineNote",
    "MachinePackage",
    "MachinePowerDay",
    "MachineReachabilitySample",
    "MachineService",
    "MachineUpdateRun",
    "MachineWatchedFile",
    "MaintenanceWindow",
    "NotificationCondition",
    "NotificationConditionState",
    "NotificationCustomTemplate",
    "NotificationDeliveryChannel",
    "NotificationDeliveryStatus",
    "NotificationEventType",
    "NotificationHeldItem",
    "NotificationLog",
    "NotificationRule",
    "NotificationTemplate",
    "PendingActionStatus",
    "PendingMachine",
    "Permission",
    "Role",
    "RolePermission",
    "Runbook",
    "RunbookRun",
    "RunbookRunStatus",
    "SSHIdentity",
    "SavedAuditView",
    "SavedLogView",
    "SavedMachineView",
    "ScheduleTargetType",
    "ScheduledTask",
    "ScheduledTaskRun",
    "ScheduledTaskRunStatus",
    "SecurityAudit",
    "SecurityAuditStatus",
    "SecurityAuditSuppression",
    "SshFailedLogin",
    "SshKeyRemoval",
    "SshLogin",
    "StackSource",
    "Tag",
    "TemporaryPermissionGrant",
    "TerminalRecording",
    "TotpRecoveryCode",
    "TuneUpRun",
    "UpdatePolicy",
    "UpdateRunStatus",
    "UpgradeStrategy",
    "User",
    "UserMachineGroupAccess",
    "UserSession",
    "VulnerabilityGate",
    "WebAuthnCredential",
]
