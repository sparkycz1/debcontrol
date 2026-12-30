"""app.core.tempdir: big temporary files go to the data volume."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

from app.core import tempdir
from app.services import full_backup


def test_creates_tmpdir_and_tempfile_uses_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "data" / "tmp"
    monkeypatch.setenv("TMPDIR", str(target))
    monkeypatch.setattr(tempfile, "tempdir", "/somewhere/else")
    tempdir.ensure()
    assert target.is_dir()
    assert Path(tempfile.gettempdir()) == target
    monkeypatch.setattr(tempfile, "tempdir", None)


def test_nothing_without_tmpdir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TMPDIR", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", "/kept")
    tempdir.ensure()
    assert tempfile.tempdir == "/kept"


def test_removes_only_its_own_old_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", None)
    two_days_ago = time.time() - 2 * 24 * 60 * 60
    leftover, running, foreign = (
        tmp_path / f"{tempdir.PREFIX}backup-old",
        tmp_path / f"{tempdir.PREFIX}backup-running",
        tmp_path / "somebody-elses",
    )
    for path in (leftover, running, foreign):
        path.write_bytes(b"x")
    for path in (leftover, foreign):
        os.utime(path, (two_days_ago, two_days_ago))
    tempdir.ensure()
    assert not leftover.exists()
    assert running.exists()
    assert foreign.exists()


def test_a_full_backup_is_among_its_own_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert full_backup.temporary_path().name.startswith(tempdir.PREFIX)


def test_compose_runs_app_read_only_with_data_volume_tmp() -> None:
    compose = (Path(__file__).resolve().parent.parent / "docker-compose.yml").read_text()
    assert "read_only: ${DEBCONTROL_READ_ONLY:-true}" in compose
    assert "TMPDIR: /app/data/tmp" in compose
    assert "--schedule=/app/data/celerybeat-schedule" in compose
