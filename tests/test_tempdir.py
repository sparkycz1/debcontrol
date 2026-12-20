"""app.core.tempdir: big temporary files go to the data volume."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from app.core import tempdir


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


def test_compose_runs_app_read_only_with_data_volume_tmp() -> None:
    compose = (Path(__file__).resolve().parent.parent / "docker-compose.yml").read_text()
    assert "read_only: ${DEBCONTROL_READ_ONLY:-true}" in compose
    assert "TMPDIR: /app/data/tmp" in compose
    assert "--schedule=/app/data/celerybeat-schedule" in compose
