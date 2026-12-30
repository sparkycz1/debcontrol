"""Password checks run in a few threads of their own (app.auth.security)."""

from __future__ import annotations

import threading

import pytest

from app.auth import security


async def test_password_checks_use_the_small_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each takes 64 MB: many at once would exceed the web container's limit."""
    names: list[str] = []

    def check(_hash: str, _password: str) -> bool:
        names.append(threading.current_thread().name)
        return True

    monkeypatch.setattr(security, "verify_password", check)
    assert await security.verify_password_async("hash", "password")
    await security.verify_against_nobody("password")
    assert len(names) == 2
    assert all(name.startswith("argon2") for name in names)
    assert security._hashing_pool._max_workers <= 4
