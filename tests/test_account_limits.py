"""Forced password change, what an account manager may hand out, and the
address a stranger can claim (0.165.0)."""

from __future__ import annotations

import uuid
from typing import Any, cast

import pytest
from sqlalchemy import func, select

from app import audit_repeats
from app.audit import log_event
from app.auth.api_tokens import create_api_token
from app.auth.sessions import (
    SESSION_COOKIE_NAME,
    create_webauthn_challenge_ticket,
    take_webauthn_challenge,
)
from app.auth.websocket import signed_in_user
from app.core import proxy_headers
from app.core.config import Settings
from app.db.models.audit_log import AuditLogEntry, AuditOutcome
from app.db.models.role import Permission, Role, RolePermission
from app.db.models.user import User
from app.services import attention, proxy_trust, role_grants
from tests.conftest import ADMIN_USERNAME, FakeRedis, create_local_user
from tests.test_terminal import _FakeWebSocket

EVERYWHERE = "0.0.0.0"  # noqa: S104 - a setting under test, nothing binds to it
MANAGER = {Permission.USER_MANAGE, Permission.MACHINE_VIEW}
OLD = "handed-out-password-1"
NEW = "my-own-password-2345"


async def _role(db_session_factory: Any, name: str, *permissions: Permission) -> uuid.UUID:
    async with db_session_factory() as db:
        role = Role(name=name)
        role.permission_grants = [RolePermission(permission=p) for p in permissions]
        db.add(role)
        await db.commit()
        return role.id


async def _api(db_session_factory: Any, username: str) -> dict[str, str]:
    async with db_session_factory() as db:
        user = (await db.scalars(select(User).where(User.username == username))).one()
        user.api_access_enabled = True
        _, raw = await create_api_token(db, user, name="test", expires_at=None)
    return {"Authorization": f"Bearer {raw}"}


async def _denied(db_session_factory: Any) -> int:
    async with db_session_factory() as db:
        return int(
            await db.scalar(
                select(func.count()).where(AuditLogEntry.action == "user.permission_limit")
            )
        )


# --- A password somebody else chose ------------------------------------------


async def _signed_in(client: Any, username: str) -> str:
    await client.get("/login")
    csrf = str(client.cookies.get("csrftoken"))
    answer = await client.post(
        "/login", data={"username": username, "password": OLD, "csrf_token": csrf}
    )
    assert answer.headers["location"] == "/account"
    return csrf


async def test_nothing_but_the_password_form_until_it_is_changed(
    anonymous_client, db_session_factory
):
    client = anonymous_client
    await create_local_user(
        db_session_factory,
        username="fresh",
        password=OLD,
        permissions={Permission.MACHINE_VIEW},
        must_change_password=True,
    )
    csrf = await _signed_in(client, "fresh")

    for path in ("/dashboard", "/machines", "/account/totp/enroll"):
        answer = await client.get(path)
        assert (answer.status_code, answer.headers.get("location")) == (303, "/account"), path
    panel = await client.get("/machines", headers={"HX-Request": "true"})
    assert panel.headers["hx-redirect"] == "/account"
    named = await client.post("/account/display-name", data={"csrf_token": csrf})
    assert named.headers["location"] == "/account"

    page = (await client.get("/account")).text
    assert 'action="/account/password"' in page
    assert 'action="/account/display-name"' not in page

    def change(new: str) -> Any:
        return client.post(
            "/account/password",
            data={
                "current_password": OLD,
                "new_password": new,
                "confirm_password": new,
                "csrf_token": csrf,
            },
        )

    # Whoever set the old one knows it, so it doesn't count as changed.
    assert "whoever set this one" in (await change(OLD)).text
    assert (await client.get("/machines")).status_code == 303
    assert (await change(NEW)).status_code == 303
    assert (await client.get("/machines")).status_code == 200


async def test_the_password_comes_before_the_second_factor(anonymous_client, db_session_factory):
    client = anonymous_client
    user = await create_local_user(
        db_session_factory, username="both", password=OLD, must_change_password=True
    )
    async with db_session_factory() as db:
        (await db.get(Role, user.role_id)).require_totp = True
        await db.commit()
    csrf = await _signed_in(client, "both")
    assert (await client.get("/account")).status_code == 200
    await client.post(
        "/account/password",
        data={
            "current_password": OLD,
            "new_password": NEW,
            "confirm_password": NEW,
            "csrf_token": csrf,
        },
    )
    assert (await client.get("/dashboard")).headers["location"] == "/account/totp/enroll"


async def test_api_and_websockets_wait_for_the_change_too(
    anonymous_client, db_session_factory, login_as
):
    user = await login_as(
        anonymous_client,
        username="fresh-api",
        permissions={Permission.MACHINE_VIEW},
        must_change_password=True,
    )
    headers = await _api(db_session_factory, "fresh-api")
    answer = await anonymous_client.get("/api/v1/machines", headers=headers)
    assert answer.status_code == 403
    assert "change it" in answer.json()["detail"]

    socket = _FakeWebSocket(
        db_session_factory, token=anonymous_client.cookies[SESSION_COOKIE_NAME]
    )
    assert await signed_in_user(cast("Any", socket)) is None

    async with db_session_factory() as db:
        (await db.get(User, user.id)).must_change_password = False
        await db.commit()
    assert (
        await anonymous_client.get("/api/v1/machines", headers=headers)
    ).status_code == 200


async def test_an_impersonated_account_is_not_asked(client, db_session_factory):
    user = await create_local_user(
        db_session_factory,
        username="target",
        password=OLD,
        permissions={Permission.MACHINE_VIEW},
        must_change_password=True,
    )
    await client.get("/users")
    csrf = client.cookies.get("csrftoken")
    started = await client.post(f"/users/{user.id}/impersonate", data={"csrf_token": csrf})
    assert started.status_code == 303
    assert (await client.get("/machines")).status_code == 200


# --- What an account manager may hand out ------------------------------------


@pytest.fixture
async def manager(client, db_session_factory, login_as):
    """`client` signed in as somebody with `user.manage` and little else,
    next to the full administrator the fixture made."""
    async with db_session_factory() as db:
        admin = (await db.scalars(select(User).where(User.username == ADMIN_USERNAME))).one()
    await login_as(client, username="manager", permissions=MANAGER)
    await client.get("/users")
    return client, client.cookies.get("csrftoken"), admin


async def test_a_manager_cannot_create_or_promote_beyond_their_role(manager, db_session_factory):
    client, csrf, _admin = manager
    strong = await _role(db_session_factory, "strong", Permission.ACTION_TERMINAL)
    weak = await _role(db_session_factory, "weak", Permission.MACHINE_VIEW)
    form = {"auth_provider": "ldap", "csrf_token": csrf}

    page = (await client.get("/users/new")).text
    assert str(weak) in page
    assert str(strong) not in page

    refused = await client.post(
        "/users", data={**form, "username": "helper", "role_id": str(strong)}
    )
    assert refused.status_code == 403
    assert "action.terminal" in refused.text
    made = await client.post("/users", data={**form, "username": "helper", "role_id": str(weak)})
    assert made.status_code == 303

    async with db_session_factory() as db:
        helper = (await db.scalars(select(User).where(User.username == "helper"))).one()
    edit = {**form, "username": "helper", "is_active": "1"}
    url = f"/users/{helper.id}"
    promote = await client.post(f"{url}/edit", data={**edit, "role_id": str(strong)})
    assert promote.status_code == 403
    assert (await client.post(f"{url}/edit", data={**edit, "role_id": str(weak)})).is_redirect
    bulk = {"user_ids": [str(helper.id)], "role_id": str(strong), "csrf_token": csrf}
    assert (await client.post("/users/bulk/role", data=bulk)).status_code == 403
    lend = {"permission": "action.terminal", "hours": "1", "csrf_token": csrf}
    assert (await client.post(f"{url}/temporary-permissions", data=lend)).status_code == 403
    async with db_session_factory() as db:
        assert (await db.get(User, helper.id)).role_id == weak
    assert await _denied(db_session_factory) == 4


async def test_a_manager_cannot_take_over_a_stronger_account(manager, db_session_factory):
    client, csrf, admin = manager
    data = {"csrf_token": csrf}
    url = f"/users/{admin.id}"
    assert (await client.get(f"{url}/edit")).status_code == 403
    assert f"{url}/edit" not in (await client.get("/users")).text
    for path, extra in (
        (f"{url}/reset-password", {"new_password": NEW}),
        (f"{url}/delete", {}),
        (f"{url}/sessions/revoke-all", {}),
        ("/users/bulk/deactivate", {"user_ids": [str(admin.id)]}),
        ("/users/bulk/sign-out", {"user_ids": [str(admin.id)]}),
    ):
        assert (await client.post(path, data={**data, **extra})).status_code == 403, path
    async with db_session_factory() as db:
        kept = await db.get(User, admin.id)
        assert kept.is_active
        assert kept.password_hash is None


async def test_impersonation_stops_at_the_own_role(client, db_session_factory, login_as):
    strong = await create_local_user(
        db_session_factory, username="root", password=OLD, permissions={Permission.ACTION_TERMINAL}
    )
    await login_as(
        client, username="mimic", permissions={Permission.USER_IMPERSONATE, Permission.USER_MANAGE}
    )
    await client.get("/users")
    csrf = client.cookies.get("csrftoken")
    answer = await client.post(f"/users/{strong.id}/impersonate", data={"csrf_token": csrf})
    assert answer.status_code == 403


async def test_a_manager_cannot_write_a_stronger_role(manager, db_session_factory):
    client, csrf, _admin = manager
    strong = await _role(db_session_factory, "strong", Permission.ACTION_TERMINAL)
    weak = await _role(db_session_factory, "weak", Permission.MACHINE_VIEW)
    form = {"name": "r", "permissions": ["action.terminal"], "csrf_token": csrf}
    assert (await client.post("/roles", data=form)).status_code == 403
    assert (await client.post(f"/roles/{weak}/edit", data=form)).status_code == 403
    assert (await client.get(f"/roles/{strong}/edit")).status_code == 403
    assert (await client.post(f"/roles/{strong}/delete", data=form)).status_code == 403
    pasted = '{"roles": [{"name": "x", "permissions": ["action.terminal"]}]}'
    imported = await client.post(
        "/roles/config/import", data={"json_text": pasted, "csrf_token": csrf}
    )
    assert imported.status_code == 403
    form["permissions"] = ["machine.view"]
    assert (await client.post(f"/roles/{weak}/edit", data=form)).status_code == 303


async def test_the_api_has_the_same_limits(manager, db_session_factory):
    client, _csrf, admin = manager
    headers = await _api(db_session_factory, "manager")
    strong = str(await _role(db_session_factory, "strong", Permission.ACTION_TERMINAL))
    user = {"username": "via-api", "auth_provider": "ldap", "role_id": strong}
    grant = {"permission": "machine.view", "hours": 1}
    role = {"name": "r", "permissions": ["action.terminal"]}
    base = f"/api/v1/users/{admin.id}"
    calls: list[tuple[str, str, Any]] = [
        ("POST", "/api/v1/users", user),
        ("PUT", base, {**user, "is_active": True}),
        ("POST", f"{base}/deactivate", None),
        ("POST", f"{base}/reset-password", {"new_password": NEW}),
        ("POST", f"{base}/sessions/revoke-all", None),
        ("POST", f"{base}/temporary-permissions", grant),
        ("DELETE", base, {"confirm_username": admin.username}),
        ("POST", "/api/v1/users/bulk/role", {"user_ids": [str(admin.id)], "role_id": strong}),
        ("POST", "/api/v1/users/bulk/deactivate", {"user_ids": [str(admin.id)]}),
        ("POST", "/api/v1/users/bulk/sessions/revoke-all", {"user_ids": [str(admin.id)]}),
        ("POST", "/api/v1/roles", role),
        ("PUT", f"/api/v1/roles/{strong}", {**role, "permissions": []}),
        ("DELETE", f"/api/v1/roles/{strong}", None),
        ("POST", "/api/v1/roles/config/import", {"roles": [role]}),
    ]
    for method, path, body in calls:
        answer = await client.request(method, path, json=body, headers=headers)
        assert answer.status_code == 403, (method, path, answer.text)
        assert "permissions your own role" in answer.json()["detail"]


async def test_a_permission_nobody_has_can_still_be_handed_out(db_session_factory):
    """After an upgrade brings a new permission, somebody must be able to
    give it to the first role."""
    everything_but = set(Permission) - {Permission.RUNBOOK_RUN}
    admin = await create_local_user(
        db_session_factory, username="old-admin", password=OLD, permissions=everything_but
    )
    helper = await create_local_user(
        db_session_factory, username="helper", password=OLD, permissions=MANAGER
    )
    async with db_session_factory() as db:
        assert Permission.RUNBOOK_RUN in await role_grants.grantable(db, admin)
        assert Permission.RUNBOOK_RUN not in await role_grants.grantable(db, helper)
        # `manage` covers its `view`, and nothing more.
        assert await role_grants.grantable(db, helper) == MANAGER


async def test_api_roles_carry_the_second_factor_rule(client, db_session_factory):
    headers = await _api(db_session_factory, ADMIN_USERNAME)
    body = {"name": "2fa", "permissions": [], "require_totp": True}
    made = (await client.post("/api/v1/roles", json=body, headers=headers)).json()
    assert made["require_totp"] is True
    # A caller that doesn't know the field must not switch the rule off.
    kept = await client.put(
        f"/api/v1/roles/{made['id']}", json={"name": "2fa", "permissions": []}, headers=headers
    )
    assert kept.json()["require_totp"] is True


# --- Repeated refusals in the audit log --------------------------------------


async def test_a_flood_of_refusals_leaves_a_few_entries(anonymous_client, db_session_factory):
    for _ in range(120):
        answer = await anonymous_client.post("/api/inform", json={"hostname": "x"})
        assert answer.status_code == 401
    async with db_session_factory() as db:
        entries = (
            await db.scalars(
                select(AuditLogEntry)
                .where(AuditLogEntry.action == "machine.self_register")
                .order_by(AuditLogEntry.sequence)
            )
        ).all()
    assert len(entries) == audit_repeats.LISTED + 2  # and #50, #100
    assert [e.details["repeated"] for e in entries[-2:]] == [50, 100]
    assert "100 times from this address" in entries[-1].summary


async def test_signed_in_people_are_always_listed(client, db_session_factory):
    await client.get("/roles/new")
    form = {"name": "", "csrf_token": client.cookies.get("csrftoken")}
    for _ in range(audit_repeats.LISTED + 5):
        await client.post("/roles", data=form)
    async with db_session_factory() as db:
        count = await db.scalar(
            select(func.count()).where(AuditLogEntry.action == "role.create")
        )
    assert count == audit_repeats.LISTED + 5


async def test_without_redis_every_entry_is_written(db_session_factory):
    class _Down:
        async def incr(self, key: str) -> int:
            raise ConnectionError(key)

    class _State:
        redis = _Down()

    class _Request:
        client = None
        state = object()

        class app:  # noqa: N801
            state = _State

    async with db_session_factory() as db:
        for _ in range(audit_repeats.LISTED + 1):
            await log_event(
                db,
                request=_Request(),  # type: ignore[arg-type]
                action="user.login",
                summary="no",
                outcome=AuditOutcome.DENIED,
            )
        assert await db.scalar(select(func.count(AuditLogEntry.id))) == audit_repeats.LISTED + 1


def test_repeat_sources_and_milestones():
    assert audit_repeats.source_of("2001:db8::1") == audit_repeats.source_of("2001:db8::ffff:2")
    assert audit_repeats.source_of("203.0.113.1") != audit_repeats.source_of("203.0.113.2")
    assert audit_repeats.source_of(None) == "unknown"
    assert [n for n in range(1, 1001) if audit_repeats.is_milestone(n)] == [
        1, 2, 5, 10, 20, 50, 100, 200, 500, 1000
    ]


# --- Passkey challenges ------------------------------------------------------


async def test_a_passkey_challenge_is_answered_once():
    redis = FakeRedis()
    user_id = uuid.uuid4()
    ticket = create_webauthn_challenge_ticket(
        user_id=user_id, challenge=b"c" * 32, purpose="authenticate"
    )
    # The wrong ceremony doesn't use it up.
    assert await take_webauthn_challenge(redis, ticket, purpose="register") is None
    taken = await take_webauthn_challenge(redis, ticket, purpose="authenticate")
    assert taken == (user_id, b"c" * 32)
    assert await take_webauthn_challenge(redis, ticket, purpose="authenticate") is None
    assert await take_webauthn_challenge(redis, None, purpose="authenticate") is None


# --- Forwarded addresses believed from anyone --------------------------------


@pytest.fixture
def open_trust(monkeypatch):
    proxy_headers.forwarding_peers.clear()
    settings = Settings(
        TRUST_FORWARDED_FOR=True, TRUSTED_PROXY_IPS="*", APP_BIND_ADDRESS=EVERYWHERE
    )
    monkeypatch.setattr(proxy_trust, "get_settings", lambda: settings)
    yield settings
    proxy_headers.forwarding_peers.clear()


async def _through_proxy(peer: str, *, trust_all: bool = True) -> None:
    async def inner(scope: Any, receive: Any, send: Any) -> None:
        return None

    middleware = proxy_headers.ProxyHeadersMiddleware(
        inner, trust_all=trust_all, trusted_networks=[], trust_forwarded_for=True
    )
    await middleware(
        {
            "type": "http",
            "client": (peer, 1),
            "headers": [(b"x-forwarded-for", b"203.0.113.9")],
        },
        None,  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
    )


async def test_open_forwarding_is_reported_with_the_proxy_seen(client, open_trust):
    assert "TRUSTED_PROXY_IPS in .env" in (await client.get("/health/problems")).text
    await _through_proxy("198.51.100.7")
    for _ in range(3):
        await _through_proxy("172.20.0.4")
    page = (await client.get("/health/problems")).text
    assert "TRUSTED_PROXY_IPS=172.20.0.4" in page


async def test_open_forwarding_needs_attention(db_session_factory, open_trust, client):
    async with db_session_factory() as db:
        admin = (await db.scalars(select(User).where(User.username == ADMIN_USERNAME))).one()
        assert "app:proxy_trust" in [e.group for e in await attention.listing(db, admin)]


@pytest.mark.parametrize(
    "change",
    [
        {"TRUST_FORWARDED_FOR": False},
        {"TRUSTED_PROXY_IPS": "172.20.0.4"},
        {"APP_BIND_ADDRESS": "127.0.0.1"},
        {"APP_BIND_ADDRESS": "[::1]"},
    ],
)
def test_a_closed_setup_is_not_reported(change: dict[str, Any]) -> None:
    base: dict[str, Any] = {
        "TRUST_FORWARDED_FOR": True,
        "TRUSTED_PROXY_IPS": "*",
        "APP_BIND_ADDRESS": EVERYWHERE,
    }
    assert proxy_trust.find(Settings(**base)) is not None
    assert proxy_trust.find(Settings(**{**base, **change})) is None


async def test_seen_proxies_are_bounded():
    proxy_headers.forwarding_peers.clear()
    for n in range(200):
        await _through_proxy(f"10.0.0.{n}")
    assert len(proxy_headers.forwarding_peers) == 64
    proxy_headers.forwarding_peers.clear()
