from __future__ import annotations

import atexit
import os
import shutil
import tempfile

# Set these BEFORE importing `app.main` — configuration (`Settings`) is
# validated right at import time, and tests don't run against real
# infrastructure (the DB dependency is swapped for SQLite below; Redis is
# never touched in tests via ASGITransport, since that doesn't trigger
# FastAPI's lifespan, and Celery's `apply_async` is monkeypatched away by
# the autouse `celery_calls` fixture below so no broker is contacted either).
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-real-use-000000")
os.environ.setdefault("ENCRYPTION_KEY", "IYH8EiMlmjkDacPXmvWQgDjTojLMD6GDwD8STyL1x0Y=")
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
# Required fields even though DATABASE_URL/REDIS_URL above override them —
# see app.core.config.Settings.
os.environ.setdefault("POSTGRES_PASSWORD", "test-only-not-for-real-use")
os.environ.setdefault("REDIS_PASSWORD", "test-only-not-for-real-use")
os.environ.setdefault("INFORM_TOKEN", "test-only-inform-token-not-for-real-use-000000")

import uuid
from collections.abc import Awaitable, Callable, Iterable, Iterator
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

import asyncssh
import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from celery.app.task import Task
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import create_engine, event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.ai.config import invalidate_ai_availability
from app.auth import security as auth_security
from app.auth import session_policy
from app.auth.security import hash_password
from app.auth.sessions import SESSION_COOKIE_NAME, create_session
from app.db.base import Base
from app.db.models.role import Permission, Role, RolePermission
from app.db.models.user import AuthProvider, User
from app.db.models.user_machine_group_access import UserMachineGroupAccess
from app.db.session import get_db
from app.main import app
from app.services import endpoint_uptime, nav_counts

ADMIN_USERNAME = "test-admin"


_DEFAULT_TASK_RESULT: Any = {"ok": True, "output": "fake"}


class FakeAsyncResult:
    """Stand-in for `celery.result.AsyncResult` — enough for the handful of
    routes that enqueue a task and then block on its return value."""

    def __init__(self, task_name: str, result: Any = None) -> None:
        self.task_name = task_name
        self._result = result
        self.forgotten = False

    def get(self, timeout: float | None = None, **kwargs: Any) -> Any:
        # Routes call this through `asyncio.to_thread(async_result.get,
        # timeout=...)`, so it is deliberately synchronous, like the real one.
        return self._result

    def forget(self) -> None:
        self.forgotten = True


class RecordedCeleryCalls(list[tuple[str, tuple[Any, ...], dict[str, Any]]]):
    """Every `(task_name, args, kwargs)` a test's requests enqueued.

    No Celery broker, worker, or Redis exists in tests (they run through
    ASGITransport, which never triggers FastAPI's lifespan either), so
    `Task.apply_async` — what `.delay()` calls underneath — is monkeypatched
    for the whole session to append here and hand back a `FakeAsyncResult`
    instead of publishing a message. Nothing is executed: recording that a
    route asked for job X with args Y, and controlling what it gets back, is
    the entire point.

    Set `.result_for[task_name]` to override what a specific task's
    `AsyncResult.get()` returns (see tests/test_update_preview.py); anything
    not overridden gets `{"ok": True, "output": "fake"}`.
    """

    def __init__(self) -> None:
        super().__init__()
        self.result_for: dict[str, Any] = {}

    @property
    def names(self) -> list[str]:
        return [name for name, _args, _kwargs in self]


@pytest.fixture(autouse=True)
def _fresh_sign_in_policy() -> Iterator[None]:
    """`app.auth.session_policy` caches the policy in process for a few
    seconds; every test gets its own in-memory database, so a policy cached
    from the previous test's settings must never carry over."""
    session_policy.invalidate()
    invalidate_ai_availability()
    nav_counts.reset()
    endpoint_uptime.reset()
    yield
    session_policy.invalidate()
    invalidate_ai_availability()
    nav_counts.reset()
    endpoint_uptime.reset()


@pytest.fixture(autouse=True)
def _no_real_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test ever opens a real SSH connection: one that forgot to fake
    the SSH side fails at once instead of waiting out the connect
    timeout against a made-up address (loopback stays allowed for the
    tests that start their own SSH server). A test that fakes
    `asyncssh.connect` itself still wins (its patch comes later)."""

    real_connect = asyncssh.connect

    async def refuse(*args: Any, **kwargs: Any) -> Any:
        host = args[0] if args else kwargs.get("host")
        if host in ("127.0.0.1", "localhost", "::1"):
            # test_ssh_client runs its own asyncssh server on loopback.
            return await real_connect(*args, **kwargs)
        raise OSError("tests never open a real SSH connection")

    monkeypatch.setattr(asyncssh, "connect", refuse)


@pytest.fixture(autouse=True)
def celery_calls(monkeypatch: pytest.MonkeyPatch) -> RecordedCeleryCalls:
    """Autouse: every test gets a clean recorder, reachable both as this
    fixture and as `app.state.celery_calls`."""
    recorded = RecordedCeleryCalls()

    def _fake_apply_async(self, args=None, kwargs=None, **options):
        recorded.append((self.name, tuple(args or ()), dict(kwargs or {})))
        result = recorded.result_for.get(self.name, _DEFAULT_TASK_RESULT)
        return FakeAsyncResult(self.name, result)

    monkeypatch.setattr(Task, "apply_async", _fake_apply_async)
    app.state.celery_calls = recorded
    return recorded


class FakeRedis:
    """Stand-in for `app.state.redis` — the plain Redis connection
    `app.main`'s lifespan opens for the login rate limiter and the
    Dashboard's short-TTL fleet-stats cache (`app.services.dashboard_cache`).
    Minimal INCR/EXPIRE/GET/SET only, with no real TTL behaviour (nothing
    ever expires within a test), which is fine since each test gets its own
    fresh instance anyway."""

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}
        self._values: dict[str, str] = {}
        self.expire_calls: list[tuple[str, int, bool]] = []

    async def incr(self, key: str) -> int:
        self._counters[key] = self._counters.get(key, 0) + 1
        return self._counters[key]

    async def expire(self, key: str, seconds: int, *, nx: bool = False) -> bool:
        self.expire_calls.append((key, seconds, nx))
        return True

    async def get(self, key: str) -> str | None:
        return self._values.get(key)

    async def set(
        self, key: str, value: str, ex: int | None = None, nx: bool = False
    ) -> bool | None:
        if nx and key in self._values:
            return None
        self._values[key] = value
        return True


# Argon2 at its production cost takes ~90 ms per hash, and nearly every
# test creates or signs in an account. The tests check what is hashed and
# verified, not how slowly, so they use the cheapest parameters.
auth_security._hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)

# Creating the schema (67 tables) took ~150 ms per test, most of the
# suite's time. It is created once per process into a template file;
# each test gets a byte copy of it, on tmpfs when there is one.
_SHM = Path("/dev/shm")  # noqa: S108 - mkdtemp below makes a private (0700) directory
_DB_DIR = Path(
    tempfile.mkdtemp(prefix="debcontrol-tests-", dir=_SHM if _SHM.is_dir() else None)
)
_TEMPLATE_DB = _DB_DIR / "template.sqlite"


def _fast_sqlite(dbapi_connection: Any, _record: Any) -> None:
    """A throwaway test database needs no durability."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=MEMORY")
    cursor.execute("PRAGMA synchronous=OFF")
    cursor.close()


def _fresh_database_file() -> Path:
    if not _TEMPLATE_DB.exists():
        engine = create_engine(f"sqlite:///{_TEMPLATE_DB}")
        Base.metadata.create_all(engine)
        engine.dispose()
        atexit.register(shutil.rmtree, _DB_DIR, True)
    path = _DB_DIR / f"{uuid.uuid4().hex}.sqlite"
    shutil.copyfile(_TEMPLATE_DB, path)
    return path


@pytest_asyncio.fixture
async def db_session_factory():
    """Isolated in-memory SQLite DB for each test (no real Postgres).

    Known aiosqlite quirk to watch for when writing a new test: a route
    that UPDATEs a row with an `onupdate=func.now()` column (e.g.
    `User.updated_at`) into a UNIQUE-constraint violation raises
    `sqlalchemy.exc.MissingGreenlet` here instead of the expected
    `IntegrityError` — SQLAlchemy emits an implicit
    `UPDATE ... RETURNING updated_at` for such columns, and a failing
    RETURNING-augmented UPDATE corrupts aiosqlite's greenlet/asyncio
    bridging. This is confirmed to be an aiosqlite-only artifact, not a
    production behavior (production always uses asyncpg, a completely
    different RETURNING/error-handling code path — see `app.core.config`).
    Routes that update a unique field now check for a conflicting row
    proactively instead of relying on catching `IntegrityError` from the
    commit (see `_duplicate_user_error` in `app/web/routes/users.py` and
    `app/web/routes/api_v1_users.py`) specifically so this scenario is
    testable at all under this fixture — follow that pattern for any new
    "edit to a duplicate unique value" test.
    """
    path = _fresh_database_file()
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{path}",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    event.listen(engine.sync_engine, "connect", _fast_sqlite)

    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()
    path.unlink(missing_ok=True)


async def _create_user_with_permissions(
    db_session_factory: Any,
    *,
    username: str,
    permissions: set[Permission],
    auth_provider: AuthProvider = AuthProvider.LOCAL,
    group_ids: Iterable[uuid.UUID] | None = None,
    **user_kwargs: Any,
) -> tuple[User, str]:
    """Creates a fresh role (granting exactly `permissions`) and a user with
    it, plus a real login session — returns (user, raw session token) so a
    test can put the token on whichever `AsyncClient` needs to act as them.

    `group_ids` restricts the account to those machine groups
    (`UserMachineGroupAccess` — see `app.services.access_scope`). `None` or
    an empty iterable leaves it unrestricted, which is what the *account*
    itself means by "no rows", not a special case here.
    """
    async with db_session_factory() as db:
        role = Role(name=f"role-for-{username}")
        role.permission_grants = [RolePermission(permission=p) for p in permissions]
        db.add(role)
        await db.flush()

        user = User(
            username=username,
            auth_provider=auth_provider,
            is_active=True,
            role=role,
            **user_kwargs,
        )
        db.add(user)
        await db.flush()

        for group_id in group_ids or ():
            db.add(UserMachineGroupAccess(user_id=user.id, group_id=group_id))

        _session, raw_token = await create_session(
            db, user, ip_address="testclient", user_agent="pytest"
        )
        await db.commit()
        await db.refresh(user)
    return user, raw_token


async def create_local_user(
    db_session_factory: Any,
    *,
    username: str,
    password: str,
    permissions: AbstractSet[Permission] = frozenset(),
    **user_kwargs: Any,
) -> User:
    """For tests that exercise the actual `/login` form (as opposed to
    `client`/`login_as`, which skip it and inject a session directly) — a
    real local account with a real, known password."""
    async with db_session_factory() as db:
        role = Role(name=f"role-for-{username}")
        role.permission_grants = [RolePermission(permission=p) for p in permissions]
        db.add(role)
        await db.flush()

        user = User(
            username=username,
            auth_provider=AuthProvider.LOCAL,
            password_hash=hash_password(password),
            is_active=True,
            role=role,
            **user_kwargs,
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
    return user


def _configure_app_for_tests(db_session_factory: Any) -> None:
    async def _override_get_db():
        async with db_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.state.redis = FakeRedis()
    # The auth middleware (app.auth.middleware) opens its own DB session
    # from `request.app.state.db_session_factory` rather than through
    # FastAPI's dependency injection — point it at the same SQLite engine
    # `get_db` was just overridden to use, or every request would otherwise
    # try (and fail) to reach the real Postgres `AsyncSessionLocal` is bound
    # to. See app.main's `lifespan` for the production equivalent.
    app.state.db_session_factory = db_session_factory


@pytest_asyncio.fixture
async def client(db_session_factory):
    """An `AsyncClient` already logged in as a user with *every* permission
    — this is what most tests want, since they're exercising a feature, not
    RBAC itself. Use `anonymous_client` for login/logout/access-denied
    tests, or `login_as` to act as a more restricted user."""
    _configure_app_for_tests(db_session_factory)
    _, raw_token = await _create_user_with_permissions(
        db_session_factory,
        username=ADMIN_USERNAME,
        permissions=set(Permission),
        api_access_enabled=True,
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        ac.cookies.set(SESSION_COOKIE_NAME, raw_token)
        yield ac

    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def anonymous_client(db_session_factory):
    """An `AsyncClient` with no session cookie at all."""
    _configure_app_for_tests(db_session_factory)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac

    app.dependency_overrides.clear()


@pytest.fixture
def login_as(db_session_factory: Any) -> Callable[..., Awaitable[User]]:
    """`await login_as(some_client, permissions={Permission.MACHINE_VIEW})`
    — creates a role+user with exactly those permissions and points
    `some_client`'s session cookie at them, replacing whatever it had.

    Pass `group_ids={...}` to also restrict the account to those machine
    groups (`app.services.access_scope`); omit it for the unrestricted
    default every account has."""

    async def _login_as(
        ac: AsyncClient,
        *,
        permissions: AbstractSet[Permission] = frozenset(),
        username: str = "restricted-user",
        group_ids: Iterable[uuid.UUID] | None = None,
        **user_kwargs: Any,
    ) -> User:
        user, raw_token = await _create_user_with_permissions(
            db_session_factory,
            username=username,
            permissions=set(permissions),
            group_ids=group_ids,
            **user_kwargs,
        )
        ac.cookies.set(SESSION_COOKIE_NAME, raw_token)
        return user

    return _login_as
