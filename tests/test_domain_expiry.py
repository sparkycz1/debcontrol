"""Domain checks: the registry's answer (`app.services.domain_expiry`), the
check itself and its warning."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx2
import pytest

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.notification_rule import NotificationEventType
from app.services import domain_expiry
from app.services.endpoint_checks import ProbeResult, apply_result, probe_domain, validate_target
from tests.test_api_v1_extended import _api_token

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
BOOTSTRAP = {"services": [[["cz", "Com"], ["http://old.example", "https://rdap.example/"]]]}


def _answer(when: str) -> dict[str, Any]:
    return {"events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
                       {"eventAction": "expiration", "eventDate": when}]}


@pytest.fixture
def registry(monkeypatch):
    """`registry(status, json)` answers for every domain."""
    asked: list[str] = []
    answers: dict[str, tuple[int, object]] = {}
    monkeypatch.setattr(domain_expiry, "_servers", None)

    def handle(request: httpx2.Request) -> httpx2.Response:
        asked.append(str(request.url))
        if str(request.url) == domain_expiry.BOOTSTRAP_URL:
            return httpx2.Response(200, json=BOOTSTRAP)
        status, body = answers["any"]
        return httpx2.Response(status, json=body)

    real = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2, "AsyncClient",
        lambda **kwargs: real(transport=httpx2.MockTransport(handle), **kwargs),
    )

    def answer(status: int, body: object = None) -> list[str]:
        answers["any"] = (status, body or {})
        return asked

    return answer


@pytest.mark.parametrize(
    ("typed", "domain"),
    [("Example.COM.", "example.com"), ("háčky.cz", "xn--hky-ela4t.cz"), ("a.co.uk", "a.co.uk")],
)
def test_a_domain_as_typed(typed: str, domain: str) -> None:
    assert domain_expiry.normalize(typed) == domain


@pytest.mark.parametrize("typed", ["", "localhost", "https://a.cz/x", "a b.cz", "-a.cz", "1.2.3.4"])
def test_not_a_domain(typed: str) -> None:
    assert domain_expiry.normalize(typed) is None
    assert validate_target("domain", typed) is not None


async def test_the_registry_is_asked_once_for_the_list(registry):
    asked = registry(200, _answer("2027-03-01T10:00:00Z"))
    assert await domain_expiry.lookup("a.cz", 5) == datetime(2027, 3, 1, 10, tzinfo=UTC)
    await domain_expiry.lookup("b.cz", 5)
    assert asked == [domain_expiry.BOOTSTRAP_URL, "https://rdap.example/domain/a.cz",
                     "https://rdap.example/domain/b.cz"]
    assert await domain_expiry.lookup("a.eu", 5) is None


def _check(**values: Any) -> EndpointCheck:
    return EndpointCheck(**{
        "name": "web", "kind": "domain", "target": "a.cz", "cert_warn_days": 30, "enabled": True,
        "timeout_seconds": 5, "interval_seconds": 86400, "consecutive_failures": 0,
        "down_notified": False, **values,
    })


async def test_what_a_check_says(registry):
    registry(200, _answer("2027-01-05T00:00:00Z"))
    assert (await probe_domain(_check(), NOW)).ok
    registry(200, _answer("2026-12-01T00:00:00Z"))
    expired = await probe_domain(_check(), NOW)
    assert not expired.ok and "2026-12-01" in (expired.error or "")
    registry(404)
    assert "without www" in ((await probe_domain(_check(), NOW)).error or "")


async def test_a_date_by_hand_and_a_silent_registry(registry):
    registry(200, {"events": []})
    assert "Enter the date" in ((await probe_domain(_check(), NOW)).error or "")
    by_hand = await probe_domain(_check(domain_expires_on=date(2027, 5, 1)), NOW)
    assert by_hand.ok and by_hand.domain_expires_at == datetime(2027, 5, 1, tzinfo=UTC)
    # One bad day at the registry is not an outage.
    registry(503)
    known = _check(domain_expires_at=datetime(2027, 2, 1, tzinfo=UTC))
    assert (await probe_domain(known, NOW)).ok
    assert not (await probe_domain(_check(), NOW)).ok


def test_one_warning_for_each_registration_period() -> None:
    check = _check()
    soon = NOW + timedelta(days=10)
    events = apply_result(check, ProbeResult(ok=True, domain_expires_at=soon), NOW)
    assert [e for e, _ in events] == [NotificationEventType.DOMAIN_EXPIRING]
    assert events[0][1]["days"] == "10"
    assert apply_result(check, ProbeResult(ok=True, domain_expires_at=soon), NOW) == []
    renewed = soon + timedelta(days=365)
    assert apply_result(check, ProbeResult(ok=True, domain_expires_at=renewed), NOW) == []


def test_a_certificate_warning_is_not_repeated_after_a_reload() -> None:
    """PostgreSQL hands back aware times; comparing them with a naive one
    sent the warning again with every check."""
    check = _check(kind="tls", target="a:443")
    soon = NOW + timedelta(days=3)
    assert len(apply_result(check, ProbeResult(ok=True, cert_expires_at=soon), NOW)) == 1
    check.cert_expires_at = check.cert_warned_for = soon.astimezone(UTC)
    assert apply_result(check, ProbeResult(ok=True, cert_expires_at=soon), NOW) == []


async def test_through_the_page_and_the_api(client):
    await client.get("/checks/new")
    form = {
        "csrf_token": client.cookies.get("csrftoken"), "name": "my domain", "kind": "domain",
        "target": "Example.EU", "interval_seconds": "300", "timeout_seconds": "10",
        "cert_warn_days": "30", "enabled": "1", "domain_expires_on": "2099-05-01",
    }
    assert (await client.post("/checks/new", data=form)).status_code == 303
    bad = await client.post("/checks/new", data={**form, "domain_expires_on": "soon"})
    assert bad.status_code != 303
    headers = await _api_token(client)
    (check,) = (await client.get("/api/v1/checks", headers=headers)).json()
    assert (check["target"], check["domain_expires_on"]) == ("example.eu", "2099-05-01")
    assert check["interval_seconds"] == 86400
    edit = await client.get(f"/checks/{check['id']}/edit")
    assert 'value="2099-05-01"' in edit.text


async def _saved(factory: Any, **values: Any) -> str:
    async with factory() as db:
        check = _check(**values)
        db.add(check)
        await db.commit()
        return str(check.id)


@pytest.mark.parametrize("change", [
    {"target": "other.org"}, {"domain_expires_on": "2031-01-01"},
    {"kind": "http", "target": "https://example.com"},
])
async def test_another_domain_forgets_the_old_date(
    client, db_session_factory, celery_calls, change
):
    check_id = await _saved(db_session_factory, domain_expires_at=NOW)
    headers = await _api_token(client)
    before = len(celery_calls)
    body = {"name": "x", "kind": "domain", "target": "example.com", **change}
    changed = await client.put(f"/api/v1/checks/{check_id}", json=body, headers=headers)
    assert changed.status_code == 200, changed.text
    assert changed.json()["domain_expires_at"] is None
    # Asked at once, not with the next day's round.
    assert celery_calls.names[before:] == ["app.tasks.jobs.run_endpoint_check"]
    renamed = await client.put(
        f"/api/v1/checks/{check_id}", json={**body, "name": "y"}, headers=headers
    )
    assert renamed.status_code == 200
    assert len(celery_calls.names) == before + 1


def test_a_lost_domain_is_reported_the_same_day() -> None:
    lost = ProbeResult(ok=False, error="The registration ran out", is_final=True)
    assert [e for e, _ in apply_result(_check(), lost, NOW)] == [
        NotificationEventType.ENDPOINT_DOWN
    ]
    maybe = ProbeResult(ok=False, error="The registry did not answer")
    assert apply_result(_check(), maybe, NOW) == []
