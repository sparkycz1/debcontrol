"""A webhook's URL is its secret: it must never reach the container log."""

from __future__ import annotations

import logging
from collections.abc import Iterator

import httpx2
import pytest

from app.core.logging import configure_logging


@pytest.fixture
def _restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.mark.parametrize("level", ["INFO", "DEBUG"])
@pytest.mark.usefixtures("_restore_logging")
async def test_outgoing_request_urls_are_not_logged(
    level: str, capsys: pytest.CaptureFixture[str]
) -> None:
    configure_logging(level)
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200))
    async with httpx2.AsyncClient(transport=transport) as client:
        await client.post("https://hooks.example.com/services/secret-part")
    assert "secret-part" not in capsys.readouterr().out
