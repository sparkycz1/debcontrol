"""What signing in, and staying signed in, must not let through: codes used
twice, lockouts cleared halfway, sessions outliving what they rested on."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pyotp
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn.helpers.structs import UserVerificationRequirement

from app.auth import websocket as ws_auth
from app.auth.api_tokens import create_api_token
from app.auth.login import _register_failed_attempt, check_password, verify_totp_step
from app.auth.sessions import create_session, get_valid_session, revoke_all_sessions_for_user
from app.auth.totp import normalize_recovery_code
from app.core.app_settings import get_or_create_app_settings
from app.core.csrf import same_secret
from app.core.security import encrypt_secret
from app.db.models.api_token import ApiToken
from app.db.models.audit_log import AuditLogEntry
from app.db.models.role import Permission, Role
from app.db.models.totp_recovery_code import TotpRecoveryCode
from app.db.models.user import AuthProvider, User
from app.db.models.user_session import UserSession
from app.web.routes import terminal_ws as terminal_ws_module
from app.web.routes.terminal_ws import _authenticate, terminal_websocket
from tests.conftest import create_local_user
from tests.test_terminal import (
    _FakeConnection,
    _FakeProcess,
    _FakeWebSocket,
    _make_machine,
    _make_session_token,
)
from tests.test_webauthn import _add_webauthn_credential

PASSWORD = "a-very-good-password-123"


async def _user_with_totp(db_session_factory: Any, username: str) -> tuple[User, str]:
    secret = pyotp.random_base32()
    user = await create_local_user(
        db_session_factory,
        username=username,
        password=PASSWORD,
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
    )
    return user, secret


async def _csrf(client: Any) -> str:
    await client.get("/login")
    return str(client.cookies.get("csrftoken"))


# --- TOTP -------------------------------------------------------------------


async def test_a_totp_code_signs_in_only_once(db_session_factory):
    user, secret = await _user_with_totp(db_session_factory, "once")
    code = pyotp.TOTP(secret).now()
    async with db_session_factory() as db:
        loaded = await db.get(User, user.id)
        assert await verify_totp_step(db, loaded, code) is True
        assert await verify_totp_step(db, loaded, code) is False
        following = pyotp.TOTP(secret).at(time.time() + 30)
        assert await verify_totp_step(db, loaded, following) is True


async def test_a_used_code_does_not_turn_two_factor_off(client, db_session_factory):
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()
    async with db_session_factory() as db:
        user = await db.scalar(select(User).join(UserSession, UserSession.user_id == User.id))
        assert user is not None
        user.totp_enabled = True
        user.totp_secret_encrypted = encrypt_secret(secret)
        await db.commit()
        user_id = user.id
        assert await verify_totp_step(db, user, code) is True
    form = {"csrf_token": await _csrf(client), "code": code}
    await client.post("/account/totp/recovery-codes/regenerate", data=form)
    await client.post("/account/totp/disable", data=form)
    async with db_session_factory() as db:
        user = await db.get(User, user_id)
        assert user is not None and user.totp_enabled
        assert not await db.scalar(select(func.count()).select_from(TotpRecoveryCode))


async def test_a_correct_password_does_not_clear_wrong_codes(db_session_factory):
    """Whoever knows the password must not get a fresh set of guesses at the
    code by typing it again."""
    await _user_with_totp(db_session_factory, "guessed")
    async with db_session_factory() as db:
        app_settings = await get_or_create_app_settings(db)
        limit = app_settings.login_max_failed_attempts
        for _ in range(limit):
            result = await check_password(db, app_settings, "guessed", PASSWORD)
            assert result.user is not None
            assert await verify_totp_step(db, result.user, "not-a-code") is False
        blocked = await check_password(db, app_settings, "guessed", PASSWORD)
        assert blocked.reason == "locked_out"


async def test_a_lockout_that_ran_out_starts_the_count_again(db_session_factory):
    user, _secret = await _user_with_totp(db_session_factory, "patient")
    async with db_session_factory() as db:
        loaded = await db.get(User, user.id)
        loaded.failed_login_attempts = 5
        loaded.locked_until = datetime.now(UTC) - timedelta(minutes=1)
        await db.commit()
        app_settings = await get_or_create_app_settings(db)
        await check_password(db, app_settings, "patient", "wrong")
        await db.refresh(loaded)
        assert loaded.failed_login_attempts == 1
        assert loaded.locked_until is None


async def test_guesses_sent_together_after_a_lockout_all_count(db_session_factory):
    user = await create_local_user(db_session_factory, username="burst", password=PASSWORD)
    async with db_session_factory() as db:
        row = await db.get(User, user.id)
        assert row is not None
        row.failed_login_attempts = 5
        row.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
    # Each request read the account before any of them was counted.
    async with db_session_factory() as one, db_session_factory() as two:
        first, second = await one.get(User, user.id), await two.get(User, user.id)
        assert first is not None and second is not None
        await _register_failed_attempt(one, first)
        await _register_failed_attempt(two, second)
        assert (first.failed_login_attempts, second.failed_login_attempts) == (1, 2)


async def test_signing_in_clears_the_failed_attempts(anonymous_client, db_session_factory):
    user = await create_local_user(
        db_session_factory, username="clumsy", password=PASSWORD, failed_login_attempts=3
    )
    response = await anonymous_client.post(
        "/login",
        data={
            "username": "clumsy",
            "password": PASSWORD,
            "csrf_token": await _csrf(anonymous_client),
        },
    )
    assert response.status_code == 303
    async with db_session_factory() as db:
        assert (await db.get(User, user.id)).failed_login_attempts == 0


async def test_a_recovery_code_works_once_however_it_is_typed(db_session_factory):
    from app.auth.security import hash_password

    user, _secret = await _user_with_totp(db_session_factory, "recovering")
    async with db_session_factory() as db:
        db.add(TotpRecoveryCode(user_id=user.id, code_hash=hash_password("ab12c-34def")))
        await db.commit()
        loaded = await db.get(User, user.id)
        assert await verify_totp_step(db, loaded, " AB12C34DEF ") is True
        assert await verify_totp_step(db, loaded, "ab12c-34def") is False


def test_only_something_like_a_recovery_code_is_compared_with_them():
    assert normalize_recovery_code("ab12c-34def") == "ab12c-34def"
    assert normalize_recovery_code("AB12C 34DEF") == "ab12c-34def"
    assert normalize_recovery_code("123456") is None
    assert normalize_recovery_code("") is None


# --- Passkeys ---------------------------------------------------------------


async def test_a_passkey_without_a_password_needs_a_pin_or_fingerprint(
    anonymous_client, db_session_factory
):
    user = await create_local_user(db_session_factory, username="keyed", password=PASSWORD)
    await _add_webauthn_credential(db_session_factory, user.id)

    alone = await anonymous_client.get("/login/webauthn/options", params={"username": "keyed"})
    assert alone.json()["userVerification"] == UserVerificationRequirement.REQUIRED.value

    await anonymous_client.post(
        "/login",
        data={
            "username": "keyed",
            "password": PASSWORD,
            "csrf_token": await _csrf(anonymous_client),
        },
    )
    after_password = await anonymous_client.get("/login/webauthn/options")
    assert after_password.json()["userVerification"] == UserVerificationRequirement.PREFERRED.value


async def test_a_passkey_satisfies_the_api_too(client, db_session_factory):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().one()
        (await db.get(Role, user.role_id)).require_totp = True
        await db.commit()
        _token, raw = await create_api_token(db, user, name="t", expires_at=None)
    headers = {"Authorization": f"Bearer {raw}"}
    assert (await client.get("/api/v1/machines", headers=headers)).status_code == 403
    await _add_webauthn_credential(db_session_factory, user.id)
    assert (await client.get("/api/v1/machines", headers=headers)).status_code == 200


# --- Sessions ---------------------------------------------------------------


async def test_changing_the_password_signs_out_everywhere_else(client, db_session_factory):
    from app.auth.security import hash_password

    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().one()
        user.password_hash = hash_password(PASSWORD)
        _other, other_token = await create_session(db, user, ip_address=None, user_agent=None)
    await client.get("/account")
    response = await client.post(
        "/account/password",
        data={
            "current_password": PASSWORD,
            "new_password": "another-good-password",
            "confirm_password": "another-good-password",
            "csrf_token": client.cookies.get("csrftoken"),
        },
    )
    assert response.status_code == 303
    assert (await client.get("/account")).status_code == 200
    async with db_session_factory() as db:
        assert await get_valid_session(db, other_token) is None


async def test_a_new_password_on_the_edit_page_signs_the_account_out(client, db_session_factory):
    user = await create_local_user(db_session_factory, username="reset-me", password=PASSWORD)
    async with db_session_factory() as db:
        _session, token = await create_session(db, user, ip_address=None, user_agent=None)
    await client.get("/users")
    response = await client.post(
        f"/users/{user.id}/edit",
        data={
            "username": "reset-me",
            "auth_provider": AuthProvider.LOCAL.value,
            "password": "another-good-password",
            "role_id": str(user.role_id),
            "is_active": "1",
            "csrf_token": client.cookies.get("csrftoken"),
        },
    )
    assert response.status_code == 303
    async with db_session_factory() as db:
        assert await get_valid_session(db, token) is None


async def test_a_refused_edit_still_shows_the_whole_page(client, db_session_factory):
    """The error page used to lose the temporary permissions section."""
    user = await create_local_user(db_session_factory, username="edited", password=PASSWORD)
    page = await client.get(f"/users/{user.id}/edit")
    refused = await client.post(
        f"/users/{user.id}/reset-password",
        data={"new_password": "short", "csrf_token": client.cookies.get("csrftoken")},
    )
    assert refused.status_code == 422
    assert page.text.count("<option") == refused.text.count("<option")


async def test_requests_close_together_write_last_seen_once(client, db_session_factory):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().one()
        session, token = await create_session(db, user, ip_address=None, user_agent=None)
        session.last_seen_at = datetime.now(UTC) - timedelta(seconds=20)
        session.expires_at = datetime.now(UTC) + timedelta(minutes=5)
        await db.commit()
        before = session.last_seen_at
        seen = await get_valid_session(db, token)
        assert seen is not None and seen.last_seen_at == before
        session.last_seen_at = datetime.now(UTC) - timedelta(seconds=90)
        await db.commit()
        slid = await get_valid_session(db, token)
        assert slid is not None and slid.last_seen_at > before
        assert slid.expires_at > datetime.now(UTC) + timedelta(hours=1)


async def test_calls_close_together_write_a_tokens_last_use_once(client, db_session_factory):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().one()
        user.api_access_enabled = True
        _token, raw = await create_api_token(db, user, name="t", expires_at=None)
    headers = {"Authorization": f"Bearer {raw}"}
    seen = []
    for _ in range(2):
        assert (await client.get("/api/v1/machines", headers=headers)).status_code == 200
        async with db_session_factory() as db:
            seen.append(await db.scalar(select(ApiToken.last_used_at)))
    assert seen[0] is not None
    assert seen[0] == seen[1]


# --- WebSockets -------------------------------------------------------------


async def test_a_socket_asks_for_the_second_factor_the_role_needs(db_session_factory):
    machine_id = await _make_machine(db_session_factory)
    token = await _make_session_token(db_session_factory, permissions={Permission.ACTION_TERMINAL})
    async with db_session_factory() as db:
        (await db.execute(select(Role))).scalars().one().require_totp = True
        await db.commit()
    ws = _FakeWebSocket(db_session_factory, token=token)
    assert await _authenticate(ws, machine_id) is None  # type: ignore[arg-type]
    assert ws.closed == (1008, "Set up two-factor authentication first.")


async def test_revoking_the_session_ends_an_open_terminal(db_session_factory, monkeypatch):
    machine_id = await _make_machine(db_session_factory)
    token = await _make_session_token(db_session_factory, permissions={Permission.ACTION_TERMINAL})

    # The tests' database is one shared connection: the access check closing
    # its session would roll back a revocation that is not committed yet.
    # With a real database each has a connection of its own.
    one_at_a_time = asyncio.Lock()

    @asynccontextmanager
    async def _session() -> AsyncIterator[AsyncSession]:
        async with one_at_a_time, db_session_factory() as db:
            yield db

    ws = _FakeWebSocket(_session, token=token)

    class _SilentProcess(_FakeProcess):
        def __init__(self) -> None:
            super().__init__()
            self.stdout = self  # type: ignore[assignment]

        async def read(self, n: int) -> bytes:
            await asyncio.sleep(999)
            return b""

    async def _open(*args: object, **kwargs: object) -> tuple[_FakeConnection, _FakeProcess]:
        return _FakeConnection(), _SilentProcess()

    monkeypatch.setattr(terminal_ws_module, "open_shell_session", _open)
    monkeypatch.setattr(ws_auth, "ACCESS_CHECK_SECONDS", 0.05)

    terminal = asyncio.ensure_future(
        terminal_websocket(ws, machine_id)  # type: ignore[arg-type]
    )
    await asyncio.sleep(0.3)
    assert not terminal.done()
    async with _session() as db:
        user_id = await db.scalar(select(UserSession.user_id))
        assert user_id is not None
        await revoke_all_sessions_for_user(db, user_id)
    await asyncio.wait_for(terminal, timeout=5)

    assert ws.closed == (1000, ws_auth.ACCESS_ENDED)
    async with db_session_factory() as db:
        logged = (await db.execute(select(AuditLogEntry))).scalars().all()
        assert {entry.ip_address for entry in logged} == {"192.0.2.7"}


async def test_a_database_restart_does_not_end_a_terminal(monkeypatch):
    monkeypatch.setattr(ws_auth, "ACCESS_CHECK_SECONDS", 0)
    answers: list[object] = [OperationalError("", {}, Exception("restarting"))] * 3 + [None]
    asked = 0

    class _Session:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *exc: object) -> None:
            return None

    async def _open_session(db: object, token: str) -> object:
        nonlocal asked
        answer = answers[asked]
        asked += 1
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def _yes(db: object, user: object) -> bool:
        return True

    monkeypatch.setattr(ws_auth, "get_open_session", _open_session)
    socket = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(db_session_factory=_Session))
    )
    await ws_auth.wait_for_access_end(socket, "token", _yes)  # type: ignore[arg-type]
    assert asked == 4


# --- CSRF, junk input -------------------------------------------------------


async def test_a_form_posted_from_a_sibling_subdomain_is_refused(client, db_session_factory):
    await client.get("/account")
    data = {"locale": "cs", "csrf_token": client.cookies.get("csrftoken")}
    sibling = await client.post(
        "/account/locale", data=data, headers={"Sec-Fetch-Site": "same-site"}
    )
    assert sibling.status_code == 403
    own = await client.post(
        "/account/locale", data=data, headers={"Sec-Fetch-Site": "same-origin"}
    )
    assert own.status_code == 303


async def test_a_token_with_accents_is_refused_not_a_crash(client):
    assert same_secret("ž", "z") is False
    await client.get("/account")
    response = await client.post("/account/locale", data={"locale": "cs", "csrf_token": "žluť"})
    assert response.status_code == 403
    inform = await client.post(
        "/api/inform", json={}, headers=[(b"authorization", b"Bearer \xe9")]
    )
    assert inform.status_code == 401


async def test_an_api_token_cannot_be_asked_to_last_a_million_years(client, db_session_factory):
    await client.get("/account")
    response = await client.post(
        "/account/api-tokens",
        data={
            "name": "forever",
            "expires_in_days": "999999999",
            "csrf_token": client.cookies.get("csrftoken"),
        },
    )
    assert response.status_code == 200
    async with db_session_factory() as db:
        from app.db.models.api_token import ApiToken

        assert await db.scalar(select(func.count()).select_from(ApiToken)) == 0


async def test_guessing_the_current_password_from_an_open_session_is_limited(client):
    await client.get("/account")
    data = {
        "current_password": "wrong",
        "new_password": "another-good-password-456",
        "confirm_password": "another-good-password-456",
        "csrf_token": client.cookies.get("csrftoken"),
    }
    pages = [(await client.post("/account/password", data=data)).text for _ in range(11)]
    assert "Too many attempts" not in pages[9]
    assert "Too many attempts" in pages[10]


async def test_pages_are_never_stored_nor_loaded_by_another_site(client):
    page = await client.get("/account")
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["cross-origin-resource-policy"] == "same-origin"
