"""`POST /csp-report` (app.web.routes.csp_report): browsers' CSP violation
reports land on Health -> Problems, trusting nothing they are sent."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx2 import AsyncClient
from sqlalchemy import select

from app.db.models.background_problem import BackgroundProblem
from app.main import CONTENT_SECURITY_POLICY
from app.services import background_problems
from app.web.routes import csp_report


@pytest.fixture(autouse=True)
def _sessions(monkeypatch: pytest.MonkeyPatch, db_session_factory: Any) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)


async def _problems(db_session_factory: Any) -> list[BackgroundProblem]:
    async with db_session_factory() as db:
        return list((await db.execute(select(BackgroundProblem))).scalars())


def _legacy(document: str, **extra: str) -> dict[str, Any]:
    return {
        "csp-report": {
            "document-uri": document,
            "effective-directive": "script-src-elem",
            "blocked-uri": "https://evil.example/x.js?token=secret",
            "disposition": "enforce",
            **extra,
        }
    }


async def test_every_page_names_the_report_endpoint(anonymous_client: AsyncClient) -> None:
    response = await anonymous_client.get("/login")
    assert "report-uri /csp-report" in response.headers["content-security-policy"]
    assert "report-to csp" in CONTENT_SECURITY_POLICY
    assert response.headers["reporting-endpoints"] == 'csp="/csp-report"'


async def test_legacy_report_is_recorded_without_query_or_token(
    anonymous_client: AsyncClient, db_session_factory: Any
) -> None:
    response = await anonymous_client.post(
        "/csp-report",
        json=_legacy("http://testserver/status/abc123secret?x=1"),
        headers={"content-type": "application/csp-report"},
    )
    assert response.status_code == 204
    [problem] = await _problems(db_session_factory)
    assert problem.machine_id is None
    assert problem.source == "csp:script-src-elem"
    assert problem.kind == "csp"
    assert "https://evil.example/x.js" in problem.message
    assert "secret" not in problem.message
    assert "abc123secret" not in problem.message
    assert "/status/…" in problem.message


async def test_reporting_api_body_and_repeats_bump_one_row(
    anonymous_client: AsyncClient, db_session_factory: Any
) -> None:
    body = [
        {
            "type": "csp-violation",
            "url": "http://testserver/machines",
            "body": {
                "documentURL": "http://testserver/machines",
                "effectiveDirective": "style-src-attr",
                "blockedURL": "inline",
                "disposition": "enforce",
            },
        }
    ]
    for _ in range(2):
        response = await anonymous_client.post(
            "/csp-report", json=body, headers={"content-type": "application/reports+json"}
        )
        assert response.status_code == 204
    [problem] = await _problems(db_session_factory)
    assert problem.source == "csp:style-src-attr"
    assert problem.count == 2
    assert problem.message == "style-src-attr blocked inline on /machines"


@pytest.mark.parametrize(
    "payload",
    [
        _legacy("https://other.example/page"),  # someone else's page
        {"csp-report": "not an object"},
        [{"type": "deprecation", "body": {}}],
        "just a string",
    ],
)
async def test_foreign_or_malformed_reports_are_dropped(
    anonymous_client: AsyncClient, db_session_factory: Any, payload: Any
) -> None:
    response = await anonymous_client.post("/csp-report", json=payload)
    assert response.status_code == 204
    assert await _problems(db_session_factory) == []


async def test_not_json_and_too_big_are_dropped(
    anonymous_client: AsyncClient, db_session_factory: Any
) -> None:
    assert (await anonymous_client.post("/csp-report", content=b"{nope")).status_code == 204
    big = b'{"csp-report": {"document-uri": "' + b"a" * (csp_report.MAX_BODY_BYTES + 1) + b'"}}'
    assert (await anonymous_client.post("/csp-report", content=big)).status_code == 204
    assert await _problems(db_session_factory) == []


async def test_rate_limited_per_client(
    anonymous_client: AsyncClient, db_session_factory: Any
) -> None:
    for index in range(csp_report.RATE_LIMIT + 5):
        await anonymous_client.post(
            "/csp-report",
            json=_legacy(
                "http://testserver/x",
                **{"effective-directive": f"img-src-{chr(97 + index // 26)}{chr(97 + index % 26)}"},
            ),
        )
    assert len(await _problems(db_session_factory)) == csp_report.RATE_LIMIT


def test_odd_directive_names_collapse_to_other() -> None:
    [report] = csp_report.parse_reports(
        _legacy("http://h/", **{"effective-directive": "script-src; drop table"})
    )
    assert csp_report._directive(report["directive"]) == "other"


async def test_quiet_csp_problems_close_on_purge(db_session_factory: Any) -> None:
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        await background_problems.record(
            db, None, "csp:img-src", "old", now - timedelta(days=8), kind="csp"
        )
        await background_problems.record(
            db, None, "csp:font-src", "fresh", now - timedelta(days=1), kind="csp"
        )
        await background_problems.purge(db, now)
    by_source = {p.source: p for p in await _problems(db_session_factory)}
    assert by_source["csp:img-src"].resolved_at is not None
    assert by_source["csp:font-src"].resolved_at is None


async def test_problems_page_labels_csp_rows(client: AsyncClient, db_session_factory: Any) -> None:
    async with db_session_factory() as db:
        await background_problems.record(
            db, None, "csp:script-src-elem", "script-src-elem blocked inline on /", kind="csp"
        )
    response = await client.get("/health/problems")
    assert response.status_code == 200
    assert "Browser security policy (CSP)" in response.text
    assert "script-src-elem blocked inline on /" in response.text


async def test_trusted_types_are_enforced(client: AsyncClient) -> None:
    page = await client.get("/dashboard")
    policy = page.headers["content-security-policy"]
    assert "require-trusted-types-for 'script'" in policy
    assert "trusted-types default;" in policy and "report-to csp" in policy
    assert "content-security-policy-report-only" not in page.headers
    # The default policy loads first, before htmx and its hardening.
    assert page.text.index("js/trusted-types.js") < page.text.index("js/htmx.min.js")
    assert page.text.index("js/htmx.min.js") < page.text.index("js/htmx-hardening.js")
    # Not on Swagger UI's page (a third party's innerHTML), which keeps the
    # rest of the policy.
    api_docs = await client.get("/api")
    assert "trusted-types" not in api_docs.headers["content-security-policy"]
    assert "script-src 'self'" in api_docs.headers["content-security-policy"]


async def test_a_trusted_types_report_names_the_sink_not_the_html(
    anonymous_client: AsyncClient, db_session_factory: Any
) -> None:
    body = [
        {
            "type": "csp-violation",
            "url": "http://testserver/machines",
            "body": {
                "documentURL": "http://testserver/machines",
                "effectiveDirective": "require-trusted-types-for",
                "blockedURL": "trusted-types-sink",
                "disposition": "report",
                "sample": "Element innerHTML|<b>secret machine data</b>",
            },
        }
    ]
    response = await anonymous_client.post("/csp-report", json=body)
    assert response.status_code == 204
    [problem] = await _problems(db_session_factory)
    assert problem.source == "csp:require-trusted-types-for"
    assert problem.message == (
        "require-trusted-types-for blocked Element innerHTML on /machines (report only)"
    )
    assert "secret" not in problem.message
