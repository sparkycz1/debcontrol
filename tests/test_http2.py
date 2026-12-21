"""Experimental HTTP/2 (UVICORN_HTTP=zttp, UVICORN_HTTP2=true in .env):
the image carries what uvicorn needs for it, and the switch is the two
variables documented in .env.example, read by uvicorn's own CLI."""

from __future__ import annotations

from pathlib import Path

from uvicorn.config import Config

ROOT = Path(__file__).resolve().parent.parent


async def _app(scope: dict[str, object], receive: object, send: object) -> None:
    raise AssertionError("never called")


def test_uvicorn_can_serve_http2_with_zttp() -> None:
    config = Config(_app, http="zttp", http2=True)
    config.load()
    assert config.http_protocol_class.__name__ == "AutoZttpProtocol"


def test_http2_stays_off_unless_asked_for() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert 'CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]' in dockerfile
    example = (ROOT / ".env.example").read_text()
    assert "#UVICORN_HTTP=zttp\n#UVICORN_HTTP2=true\n" in example


def test_uvicorn_reads_its_options_from_the_environment() -> None:
    from click.testing import CliRunner

    seen: dict[str, object] = {}

    def fake_run(app: str, **kwargs: object) -> None:
        seen.update(kwargs)

    import importlib
    from unittest import mock

    cli = importlib.import_module("uvicorn.main")
    with mock.patch.object(cli, "run", fake_run):
        result = CliRunner().invoke(
            cli.main,
            ["app.main:app"],
            env={"UVICORN_HTTP": "zttp", "UVICORN_HTTP2": "true"},
        )
    assert result.exit_code == 0, result.output
    assert seen["http"] == "zttp"
    assert seen["http2"] is True
