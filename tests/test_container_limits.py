"""The container limits: every service has one, `.env.example` documents the
defaults docker-compose.yml really uses, and the upgrade warns when `.env`
does not fit them."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from scripts.env_sync import limit_warnings

ROOT = Path(__file__).parent.parent
COMPOSE_FILES = sorted(ROOT.glob("docker-compose*.yml"))
_DEFAULT = re.compile(r"\$\{([A-Z0-9_]+):-([^}]*)\}")
_EXAMPLE = re.compile(r"^#? ?([A-Z0-9_]+)=(.*)$", re.MULTILINE)


def test_every_service_has_a_memory_and_cpu_limit() -> None:
    for path in COMPOSE_FILES:
        # Compose's own merge tags (!override, !reset) mean nothing here.
        text = re.sub(r"!(override|reset)\b", "", path.read_text(encoding="utf-8"))
        for name, service in (yaml.safe_load(text).get("services") or {}).items():
            if "image" not in service or name in _limited_in_the_base_file():
                continue
            assert "mem_limit" in service, f"{path.name}: {name}"
            assert "cpus" in service, f"{path.name}: {name}"


def _limited_in_the_base_file() -> set[str]:
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return {name for name, service in services["services"].items() if "mem_limit" in service}


def test_base_file_limits_every_service() -> None:
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert set(services["services"]) == _limited_in_the_base_file()


def test_env_example_shows_the_defaults_compose_uses() -> None:
    example = dict(_EXAMPLE.findall((ROOT / ".env.example").read_text(encoding="utf-8")))
    tuned = re.compile(r"_(MEM_LIMIT|CPUS|MAXMEMORY)$|^POSTGRES_.*(MEM|BUFFERS|SIZE)$|^CELERY_")
    for path in COMPOSE_FILES:
        for key, default in _DEFAULT.findall(path.read_text(encoding="utf-8")):
            if tuned.search(key):
                assert example.get(key) == default, f"{path.name}: {key}"


def test_defaults_fit_the_limits() -> None:
    assert limit_warnings("") == []
    assert limit_warnings((ROOT / ".env.example").read_text(encoding="utf-8")) == []


def test_warns_about_an_env_from_before_the_limits() -> None:
    warnings = limit_warnings("CELERY_WORKER_CONCURRENCY=10\nPOSTGRES_SHARED_BUFFERS=1GB\n")
    assert len(warnings) == 2
    assert "DB_MEM_LIMIT to at least 4096m" in warnings[0]
    assert "WORKER_MEM_LIMIT to at least 1700m" in warnings[1]


def test_warns_about_the_buffers_older_versions_shipped() -> None:
    """256 MB was in `.env.example` before the database had a limit."""
    assert len(limit_warnings("POSTGRES_SHARED_BUFFERS=256MB\n")) == 1
    assert limit_warnings("POSTGRES_SHARED_BUFFERS=256MB\nDB_MEM_LIMIT=1g\n") == []


def test_no_warning_without_a_limit_or_when_commented_out() -> None:
    assert limit_warnings("DB_MEM_LIMIT=0\nPOSTGRES_SHARED_BUFFERS=8GB\n") == []
    assert limit_warnings("# CELERY_WORKER_CONCURRENCY=50\n") == []
    assert limit_warnings('WORKER_MEM_LIMIT="2g"  # big\nCELERY_WORKER_CONCURRENCY=10\n') == []
