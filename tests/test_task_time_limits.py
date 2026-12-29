"""No task is killed before what it waits for could give up by itself: the
worker's default limit (60 s) is shorter than an SSH connect time-out plus
the command's own, and ends the whole worker process without a reason."""

from __future__ import annotations

import pytest

from app.tasks.celery_app import celery_app
from app.tasks.common import (
    MAINTENANCE_TASK_TIME_LIMIT_SECONDS,
    SSH_TASK_TIME_LIMIT_SECONDS,
)

_JOBS = "app.tasks.jobs."


@pytest.mark.parametrize(
    ("name", "limit"),
    [
        ("refresh_machine_facts", SSH_TASK_TIME_LIMIT_SECONDS),
        ("refresh_machine_packages", SSH_TASK_TIME_LIMIT_SECONDS),
        ("refresh_machine_services", SSH_TASK_TIME_LIMIT_SECONDS),
        ("check_debcontrol_snapshots", SSH_TASK_TIME_LIMIT_SECONDS),
        ("purge_old_monitoring_samples", MAINTENANCE_TASK_TIME_LIMIT_SECONDS),
        ("downsample_old_monitoring_samples", MAINTENANCE_TASK_TIME_LIMIT_SECONDS),
        ("purge_old_audit_log_entries", MAINTENANCE_TASK_TIME_LIMIT_SECONDS),
        ("refresh_geoip_database", MAINTENANCE_TASK_TIME_LIMIT_SECONDS),
        ("run_due_app_backup", 540),
    ],
)
def test_long_tasks_have_a_limit_of_their_own(name: str, limit: int) -> None:
    celery_app.loader.import_default_modules()
    assert celery_app.tasks[_JOBS + name].time_limit == limit
