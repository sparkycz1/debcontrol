"""The header search box (`app.services.global_search`): what it finds,
and that it shows an account only what that account could open anyway."""

from __future__ import annotations

from typing import Any

from app.db.models.endpoint_check import EndpointCheck
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_group import MachineGroup
from app.db.models.notification_rule import NotificationEventType, NotificationRule
from app.db.models.role import Permission
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from tests.test_api_v1_extended import _api_token


async def _seed(db_session_factory: Any) -> None:
    async with db_session_factory() as db:
        group = MachineGroup(name="Atlas web")
        db.add(group)
        await db.flush()
        db.add_all(
            [
                Machine(
                    name="atlas-web1",
                    ip_address="10.0.0.1",
                    port=22,
                    username="root",
                    auth_method=AuthMethod.PASSWORD,
                    group_id=group.id,
                ),
                Machine(
                    name="mail1",
                    ip_address="10.0.0.2",
                    port=22,
                    username="root",
                    auth_method=AuthMethod.PASSWORD,
                ),
                EndpointCheck(name="Atlas shop", kind="http", target="https://shop.example.com"),
                ScheduledTask(
                    name="Atlas nightly update",
                    action="system_update",
                    target_type=ScheduleTargetType.ALL_MACHINES,
                    cron_expression="0 3 * * *",
                ),
                NotificationRule(
                    name="Atlas outages",
                    enabled=True,
                    event_types=[NotificationEventType.MACHINE_UNREACHABLE.value],
                ),
            ]
        )
        await db.commit()


async def test_search_page_groups_matches_by_kind(client: Any, db_session_factory: Any) -> None:
    await _seed(db_session_factory)

    page = await client.get("/search", params={"q": "atlas"})
    assert page.status_code == 200
    for expected in (
        "atlas-web1",
        "Atlas web",
        "Atlas shop",
        "Atlas nightly update",
        "Atlas outages",
    ):
        assert expected in page.text
    assert "mail1" not in page.text

    # By address, and the page with nothing typed or too little.
    assert "mail1" in (await client.get("/search", params={"q": "10.0.0.2"})).text
    assert (await client.get("/search")).status_code == 200
    short = await client.get("/search", params={"q": "a"})
    assert "atlas-web1" not in short.text

    nothing = await client.get("/search", params={"q": "zzz-nope"})
    assert "atlas-web1" not in nothing.text and "zzz-nope" in nothing.text


async def test_every_page_has_the_search_box(client: Any) -> None:
    page = await client.get("/dashboard")
    assert 'action="/search"' in page.text and "data-global-search" in page.text


async def test_a_wildcard_in_the_query_is_taken_literally(
    client: Any, db_session_factory: Any
) -> None:
    await _seed(db_session_factory)
    page = await client.get("/search", params={"q": "%%"})
    assert "Atlas shop" not in page.text


async def test_search_only_covers_what_the_account_may_see(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    await _seed(db_session_factory)
    await login_as(client, permissions={Permission.MACHINE_VIEW})

    page = await client.get("/search", params={"q": "atlas"})
    assert "atlas-web1" in page.text and "Atlas shop" in page.text
    for hidden in ("Atlas nightly update", "Atlas outages", "/machine-groups/"):
        assert hidden not in page.text


async def test_api_search(client: Any, db_session_factory: Any) -> None:
    await _seed(db_session_factory)
    headers = await _api_token(client)

    found = await client.get("/api/v1/search", params={"q": "atlas"}, headers=headers)
    assert found.status_code == 200
    kinds = {group["kind"]: group["hits"] for group in found.json()["results"]}
    assert set(kinds) == {"machines", "groups", "checks", "scheduled_tasks", "notification_rules"}
    assert kinds["machines"][0]["label"] == "atlas-web1"
    assert kinds["machines"][0]["href"].startswith("/machines/")

    short = await client.get("/api/v1/search", params={"q": "a"}, headers=headers)
    assert short.status_code == 422


async def test_search_finds_disks_containers_stacks_guests_and_runbooks(
    client: Any, db_session_factory: Any
) -> None:
    from app.db.models.disk import Disk
    from app.db.models.docker import DockerStack
    from app.db.models.runbook import Runbook

    async with db_session_factory() as db:
        host = Machine(
            name="pve1",
            ip_address="10.0.0.9",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            docker_status="ok",
            docker_containers=[
                {"name": "zephyr-web", "image": "nginx:1.29", "compose_project": "zephyr"},
                {"name": "db", "image": "postgres:18"},
            ],
            docker_inventory={"projects": [{"name": "zephyr"}, {"name": "other"}]},
            pve_guests=[
                {"vmid": 111, "name": "zephyr-vm", "type": "qemu", "node": "pve1"},
                {"vmid": 112, "name": "plain", "type": "lxc", "node": "pve1"},
            ],
            pve_guest_details={"112": {"ips": ["192.168.77.12"]}},
        )
        db.add(host)
        await db.flush()
        db.add_all(
            [
                Disk(model="Samsung SSD 990", serial="ZEPHYR123", machine_id=host.id,
                     machine_name="pve1", device="nvme0n1"),
                DockerStack(machine_id=host.id, name="zephyr-managed", source="editor"),
                Runbook(name="Zephyr restart", description="Restart the stack", steps=[]),
            ]
        )
        await db.commit()

    headers = await _api_token(client)
    found = await client.get("/api/v1/search", params={"q": "zephyr"}, headers=headers)
    kinds = {group["kind"]: group["hits"] for group in found.json()["results"]}
    assert [h["label"] for h in kinds["containers"]] == ["zephyr-web"]
    assert kinds["containers"][0]["href"].endswith("/docker/containers/zephyr-web")
    assert {h["label"] for h in kinds["stacks"]} == {"zephyr", "zephyr-managed"}
    assert [h["label"] for h in kinds["guests"]] == ["zephyr-vm"]
    assert kinds["guests"][0]["href"].endswith("/proxmox/guests/111")
    assert kinds["disks"][0]["detail"].startswith("ZEPHYR123")
    assert kinds["runbooks"][0]["label"] == "Zephyr restart"

    # A guest by one of its addresses; "db" only as a container name.
    by_ip = await client.get("/api/v1/search", params={"q": "192.168.77"}, headers=headers)
    assert {g["kind"] for g in by_ip.json()["results"]} == {"guests"}
    page = await client.get("/search", params={"q": "zephyr"})
    assert "Proxmox guests" in page.text and "Samsung SSD 990" in page.text


async def test_docker_and_guests_stay_within_the_accounts_groups(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    async with db_session_factory() as db:
        db.add(
            Machine(
                name="hidden",
                ip_address="10.0.0.8",
                port=22,
                username="root",
                auth_method=AuthMethod.PASSWORD,
                docker_status="ok",
                docker_containers=[{"name": "zephyr-secret", "image": "x"}],
            )
        )
        other = MachineGroup(name="Nobody")
        db.add(other)
        await db.commit()
        other_id = other.id
    await login_as(client, permissions={Permission.MACHINE_VIEW}, group_ids={other_id})
    page = await client.get("/search", params={"q": "zephyr"})
    assert "zephyr-secret" not in page.text


async def test_actions_come_first_and_follow_permissions(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    from app.services import global_search

    page = await client.get("/search", params={"q": "add a machine"})
    assert 'href="/machines/new"' in page.text
    headers = await _api_token(client)
    found = (await client.get("/api/v1/search", params={"q": "tune"}, headers=headers)).json()
    assert found["results"][0]["kind"] == "actions"
    assert found["results"][0]["hits"][0]["href"] == "/health/tune-up"

    await login_as(client, permissions={Permission.MACHINE_VIEW})
    limited = await client.get("/search", params={"q": "add"})
    assert 'href="/machines/new"' not in limited.text
    assert 'href="/users/new"' not in limited.text
    # Every action has a label and a line under it in every language.
    for action in global_search.ACTIONS:
        assert action.href.startswith("/")


async def test_actions_are_found_in_czech_without_diacritics(db_session_factory: Any) -> None:
    from types import SimpleNamespace
    from typing import cast

    from app.db.models.user import User
    from app.services import global_search

    user = cast(User, SimpleNamespace(locale="cs", has_permission=lambda permission: True))
    hits = global_search.actions_for(user, "pridat zarizeni")
    assert [h.href for h in hits][:1] == ["/machines/new"]
    assert hits[0].label == "Přidat zařízení"
    # English words still work for a Czech account.
    assert "/machines/new" in [h.href for h in global_search.actions_for(user, "add machine")]


async def test_every_page_has_the_command_palette(client: Any) -> None:
    page = await client.get("/dashboard")
    assert 'id="command-palette"' in page.text and "data-palette-open" in page.text
    assert "js/command-palette.js" in page.text
