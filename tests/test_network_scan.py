"""Finding machines nobody manages yet (`app.services.network_scan`)."""

from __future__ import annotations

import asyncio
from ipaddress import IPv4Network
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.audit_log import AuditLogEntry
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.role import Permission
from app.services import network_scan
from tests.test_api_v1_extended import _api_token

SCAN = "app.tasks.network_scan.scan_network"
FOUND = [
    {"address": "192.168.1.5", "software": "OpenSSH_10.0", "name": "web1.lan"},
    {"address": "192.168.1.9", "software": "OpenSSH_10.0", "name": "nas.lan"},
    {"address": "192.168.1.10", "software": "dropbear", "name": None},
    {"address": "192.168.1.20", "software": "OpenSSH_9.9", "name": "<i>x</i>.lan"},
]


@pytest.mark.parametrize(
    ("typed", "network"),
    [("192.168.1.7/24", "192.168.1.0/24"), (" 10.0.0.0/22 ", "10.0.0.0/22"),
     ("172.31.5.5", "172.31.5.5/32"), ("100.64.0.0/24", "100.64.0.0/24")],
)
def test_allowed_networks(typed: str, network: str) -> None:
    assert str(network_scan.parse_network(typed)) == network


@pytest.mark.parametrize(
    ("typed", "code"),
    [("8.8.8.0/24", "not_private"), ("0.0.0.0/0", "not_private"), ("127.0.0.0/24", "not_private"),
     ("169.254.169.254", "not_private"), ("172.32.0.0/24", "not_private"),
     ("192.0.0.0/8", "not_private"), ("10.0.0.0/8", "too_big"), ("10.0.0.0/21", "too_big"),
     ("fd00::/120", "invalid"), ("nas.lan", "invalid"), ("", "invalid")],
)
def test_refused_networks(typed: str, code: str) -> None:
    with pytest.raises(network_scan.NetworkNotAllowedError) as refused:
        network_scan.parse_network(typed)
    assert refused.value.code == code


async def _serve(greeting: bytes) -> tuple[asyncio.Server, int]:
    async def talk(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(greeting)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(talk, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


@pytest.mark.parametrize(
    ("greeting", "software"),
    [(b"SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n", "OpenSSH_10.0p2 Debian-7"),
     (b"HTTP/1.1 400 Bad Request\r\n", None), (b"SSH-" + b"x" * 5000, None), (b"", None)],
)
async def test_only_an_ssh_server_counts(greeting: bytes, software: str | None) -> None:
    server, port = await _serve(greeting)
    async with server:
        found = await network_scan.scan(IPv4Network("127.0.0.1/32"), port)
    assert [row["software"] for row in found] == ([software] if software else [])


async def test_nobody_listens() -> None:
    server, port = await _serve(b"")
    server.close()
    await server.wait_closed()
    assert await network_scan.scan(IPv4Network("127.0.0.1/32"), port) == []


async def _seed(factory: Any) -> Any:
    def machine(name: str, address: str, **values: Any) -> Machine:
        return Machine(name=name, ip_address=address, username="root",
                       auth_method=AuthMethod.PASSWORD, **values)

    async with factory() as db:
        group = MachineGroup(name="mine")
        db.add(group)
        await db.flush()
        web = machine("web1", "web1.lan", group_id=group.id)
        # Reached at another address; the scanned one is its second.
        nas = machine("nas", "10.0.0.9", network_interfaces=[
            {"interface": "eth0", "address": "192.168.1.9/24"},
            {"interface": "docker0", "address": "172.17.0.1/16"},
        ])
        db.add_all([web, nas])
        await db.commit()
        return group.id, web.id


async def test_what_is_managed(client, db_session_factory):
    await _seed(db_session_factory)
    calls = client._transport.app.state.celery_calls
    calls.result_for[SCAN] = FOUND
    form = await client.get("/machines/discover")
    assert 'value="192.168.1.0/24"' in form.text and "172.17.0.0/16" not in form.text
    csrf = client.cookies.get("csrftoken")
    page = await client.post(
        "/machines/discover", data={"csrf_token": csrf, "network": "192.168.1.0/24", "port": "22"}
    )
    assert calls[-1][:2] == (SCAN, ("192.168.1.0/24", 22))
    # The unmanaged ones first, each with a link that fills the form in.
    assert page.text.index("192.168.1.10") < page.text.index("192.168.1.5<")
    assert "name=192.168.1.10&amp;ip_address=192.168.1.10&amp;port=22" in page.text
    assert "<i>x</i>" not in page.text
    assert ">web1</a>" in page.text and ">nas</a>" in page.text
    new = await client.get("/machines/new?name=a&ip_address=192.168.1.10&port=2222")
    assert 'value="2222"' in new.text
    async with db_session_factory() as db:
        entry = (
            await db.scalars(select(AuditLogEntry).where(AuditLogEntry.action == "network.scan"))
        ).one()
    assert entry.details == {"network": "192.168.1.0/24", "port": 22}


async def test_refusals_ask_nobody(client):
    await client.get("/machines/discover")
    csrf = client.cookies.get("csrftoken")
    for data in ({"network": "8.8.8.0/24", "port": "22"}, {"network": "10.0.0.0/24", "port": "0"},
                 {"network": "10.0.0.0/24", "port": "x"}):
        refused = await client.post("/machines/discover", data={"csrf_token": csrf, **data})
        assert refused.status_code == 400 and 'role="alert"' in refused.text
    assert SCAN not in client._transport.app.state.celery_calls.names


async def test_the_api_and_whose_machines(client, db_session_factory, login_as):
    group_id, web_id = await _seed(db_session_factory)
    calls = client._transport.app.state.celery_calls
    calls.result_for[SCAN] = FOUND
    await login_as(
        client, permissions={Permission.MACHINE_MANAGE, Permission.MACHINE_VIEW},
        group_ids={group_id}, api_access_enabled=True,
    )
    headers = await _api_token(client)
    api = "/api/v1/network-scan"
    data = (await client.post(api, json={"network": "192.168.1.0/24"}, headers=headers)).json()
    rows = {row["address"]: row for row in data["found"]}
    assert rows["192.168.1.5"]["machine_id"] == str(web_id)
    # Managed, but in nobody's group this account sees: no name.
    assert rows["192.168.1.9"]["managed"] is True
    assert rows["192.168.1.9"]["machine_name"] is None
    assert rows["192.168.1.10"]["managed"] is False
    for bad in ({"network": "1.1.1.0/24"}, {"network": "10.0.0.0/24", "port": 70000}, {}):
        assert (await client.post(api, json=bad, headers=headers)).status_code == 422
    await login_as(client, permissions={Permission.MACHINE_VIEW}, username="viewer")
    assert (await client.get("/machines/discover")).status_code == 403
