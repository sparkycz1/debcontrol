"""debcontrol user accounts.

Every account is created inside debcontrol first — there's no auto-provisioning
from LDAP or OIDC (see `app.auth.login`, `app.auth.oidc`). `auth_provider`
just decides *how* that account proves who it is:

- `LOCAL`: a password stored here (`password_hash`, argon2id — see
  `app.auth.security`).
- `LDAP`: binds against the directory configured in Settings, using this
  account's `username` as the LDAP username — no separate field for that
  (see `app.auth.ldap`).
- `OIDC`: redirected to the configured provider; the account is matched by
  comparing `username` against a claim from the ID token (which claim is
  configurable in Settings — `app.db.models.app_settings.AppSettings.oidc_username_claim`).

`LOCAL` and `LDAP` accounts can additionally enroll TOTP (`app.auth.totp`);
`OIDC` accounts can't — the provider's own MFA (if any) is what backs that
login instead.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import JSON, BigInteger, Boolean, ForeignKey, Integer, LargeBinary, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.models.permission import Permission
from app.db.pg_enum import pg_enum


class AuthProvider(enum.StrEnum):
    LOCAL = "local"
    LDAP = "ldap"
    OIDC = "oidc"


# A MANAGE permission always also grants the matching VIEW permission — see
# app/db/models/role.py's module docstring for why.
_MANAGE_IMPLIES_VIEW: dict[Permission, Permission] = {
    Permission.MACHINE_MANAGE: Permission.MACHINE_VIEW,
    Permission.GROUP_MANAGE: Permission.GROUP_VIEW,
    Permission.SCHEDULING_MANAGE: Permission.SCHEDULING_VIEW,
    Permission.SETTINGS_MANAGE: Permission.SETTINGS_VIEW,
    Permission.NOTIFICATION_MANAGE: Permission.NOTIFICATION_VIEW,
}


def _permission_granted(
    granted: frozenset[Permission] | set[Permission], permission: Permission
) -> bool:
    """Shared by `role_has_permission` and `User.has_permission` — does
    `granted` (a role's own permissions, optionally unioned with a user's
    active temporary grants) cover `permission`, directly or via a MANAGE
    permission that implies it?"""
    if permission in granted:
        return True
    implying_manage = next(
        (manage for manage, view in _MANAGE_IMPLIES_VIEW.items() if view == permission), None
    )
    return implying_manage is not None and implying_manage in granted


def role_has_permission(role: Role, permission: Permission) -> bool:
    """The check behind `User.has_permission`, taking a `Role` directly —
    used where there's a role to check against but no (or not yet a saved)
    `User` row, e.g. `app/web/routes/users.py` simulating "if this user's
    role were changed to X, would they still have `user.manage`?" before
    committing a change that might remove the last account able to grant it
    back. Never considers temporary grants — those are per-user, not
    per-role, so there's nothing here for a role-only check to see."""
    return _permission_granted(role.permissions, permission)


class AiCommandMode(enum.StrEnum):
    """Per account: what happens to a shell command the AI assistant
    proposes (`app.ai.tools`, `app.services.ai_actions`).

    - `deny` — the assistant is offered no tool that changes anything; it
      can only look things up and explain.
    - `ask` — every proposal waits for the operator's Confirm (the default,
      and the only behaviour before 0.139.0).
    - `allow` — a proposed `run_ssh_command` runs straight away. Updates,
      update checks, reboots and shutdowns still wait for a Confirm.
    """

    DENY = "deny"
    ASK = "ask"
    ALLOW = "allow"


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)

    # Always stored lowercased (app.schemas.user normalizes it) — the login
    # identifier, the LDAP bind username, and (compared against a claim) the
    # OIDC identity, all at once. See the module docstring.
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Optional — not needed to log in (that's `username`), but this is the
    # address Notifications (`app.services.notifications`) sends to when a
    # rule targets this user directly or targets a `Role` they hold. A user
    # with no email set is simply skipped as a notification recipient, never
    # an error. Stored lowercased, same normalize-on-the-way-in convention
    # as `username` (see `app.schemas.user`).
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)

    # This account's own UI language, self-service (My account → Language) —
    # a locale *code* (e.g. "en", "cs"), not a display name, matching
    # whatever `app.i18n.available_locales()` currently offers. `None` means
    # "use the default" (English) rather than duplicating that default here:
    # a locale file removed after being selected reads the exact same way as
    # never having chosen one, instead of silently keying off a stale/missing
    # code. See app/i18n/__init__.py.
    locale: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # How network throughput is shown to this account: "bytes" (per
    # second, the default, also for NULL) or "bits".
    network_units: Mapped[str | None] = mapped_column(String(8), nullable=True)
    # Colour theme: "dark", "light" or "system" (follow the OS); None means
    # the `theme` cookie's choice, else dark (`app.services.ui_theme`).
    theme: Mapped[str | None] = mapped_column(String(8), nullable=True)
    # This account's own Dashboard: `{"order": [...], "hidden": [...]}` of
    # section keys, read through `app.services.dashboard_layout.resolve`.
    # None = the default order with everything shown.
    dashboard_layout: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # What the AI assistant may do with a shell command it proposes for
    # this account (My account -> AI assistant): `AiCommandMode`. Stored as
    # its plain string value; anything unrecognized reads as "ask" (see
    # `ai_mode`), so a bad value can only ever make it stricter.
    ai_command_mode: Mapped[str] = mapped_column(
        String(8), nullable=False, default="ask", server_default="ask"
    )

    auth_provider: Mapped[AuthProvider] = mapped_column(
        pg_enum(AuthProvider, name="auth_provider"), nullable=False
    )
    # Only ever set for AuthProvider.LOCAL.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Set when an admin assigns a new password (creation, or a reset) — the
    # user is forced to pick their own before doing anything else. Never set
    # for LDAP/OIDC accounts (there's no debcontrol-side password to change).
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # A disabled account can't log in and gets no new sessions, but is kept
    # (not deleted) so its username stays out of the audit trail's history
    # without orphaning past entries. Deleting a user is still possible
    # separately (see app/web/routes/users.py) — this is for "revoke access
    # without losing the record of who did what."
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Whether this user is allowed to create/use API tokens at all — a
    # separate, admin-set flag on the account itself, distinct from the
    # role-based Permission matrix (a role's permissions decide *what* a
    # token can do; this decides *whether the account may have one in the
    # first place*). Checked both at token-creation time
    # (`app/web/routes/auth.py`'s `create_own_api_token`) and live on every
    # API request (`app.auth.api_tokens.get_user_for_api_token`, right next
    # to the `is_active` check) — so unchecking it cuts off that user's
    # existing tokens immediately, the same way deactivating the account
    # already does, with no separate revocation step needed.
    api_access_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # --- TOTP (see app.auth.totp) — available for LOCAL and LDAP, not OIDC ---
    totp_secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The 30-second step of the last code used to sign in; that code and
    # older ones no longer work (RFC 6238 section 5.2: one use per code).
    totp_last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # --- Brute-force lockout — shared by password checks and TOTP checks,
    # see app.auth.login. Reset to 0/None on any successful login step. ---
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(nullable=True)

    last_login_at: Mapped[datetime | None] = mapped_column(nullable=True)

    role_id: Mapped[uuid.UUID] = mapped_column(
        # No ondelete= — defaults to RESTRICT, so the DB itself refuses to
        # delete a role that's still assigned to a user. See
        # app/db/models/role.py.
        ForeignKey("roles.id"),
        nullable=False,
    )
    role: Mapped[Role] = relationship(back_populates="users", lazy="joined")

    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="user",
        foreign_keys="UserSession.user_id",
        cascade="all, delete-orphan",
    )
    totp_recovery_codes: Mapped[list[TotpRecoveryCode]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    webauthn_credentials: Mapped[list[WebAuthnCredential]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    api_tokens: Mapped[list[ApiToken]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    # lazy="selectin": same convention as Role.permission_grants — always
    # loaded alongside the user, so `has_permission` below stays a plain
    # in-memory check with no extra query of its own, on every request.
    temporary_permission_grants: Mapped[list[TemporaryPermissionGrant]] = relationship(
        back_populates="user",
        foreign_keys="TemporaryPermissionGrant.user_id",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    # Not a column: set for the length of one REST API request by
    # `app.auth.dependencies.get_api_token_user` when the bearer token is
    # limited to some machine groups (`ApiToken.machine_group_ids`), and
    # read by `app.services.access_scope.allowed_group_ids`. None = the
    # request is not token-limited (every browser session, most tokens).
    @property
    def token_group_scope(self) -> frozenset[uuid.UUID] | None:
        scope: frozenset[uuid.UUID] | None = self.__dict__.get("_token_group_scope")
        return scope

    @token_group_scope.setter
    def token_group_scope(self, value: frozenset[uuid.UUID] | None) -> None:
        self.__dict__["_token_group_scope"] = value

    def has_permission(self, permission: Permission) -> bool:
        """Does this user's role grant `permission` — directly, via a
        MANAGE permission that implies it, or via a currently-active
        `TemporaryPermissionGrant` (see that model) — a time-limited,
        per-account permission on top of whatever the role already
        grants, checked live against `expires_at`/`revoked_at` rather
        than needing a background job to "turn one off"."""
        granted = set(self.role.permissions) | self.active_temporary_permissions
        return _permission_granted(granted, permission)

    @property
    def active_temporary_permissions(self) -> set[Permission]:
        return {g.permission for g in self.temporary_permission_grants if g.is_active}

    @property
    def is_locked_out(self) -> bool:
        if self.locked_until is None:
            return False
        now = datetime.now(UTC)
        if self.locked_until.tzinfo is not None:
            return self.locked_until > now
        # Naive value (e.g. read back from SQLite in tests, which drops
        # tzinfo on round-trip) — this app always writes `locked_until` as
        # UTC, so a naive value here is treated as already being UTC rather
        # than local time. Same reasoning as app.audit._normalized_timestamp.
        return self.locked_until > now.replace(tzinfo=None)

    @property
    def ai_mode(self) -> AiCommandMode:
        try:
            return AiCommandMode(self.ai_command_mode)
        except ValueError:
            return AiCommandMode.ASK

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"User(id={self.id!r}, username={self.username!r})"


# Imported last, and only for type checking: every class above is already
# defined by the time this module points back at the models it relates
# to, so no import cycle can leave a class half-defined (CodeQL's
# "Module-level cyclic import"). SQLAlchemy resolves the relationship
# targets by name through its registry, never through these imports.
if TYPE_CHECKING:
    from app.db.models.api_token import ApiToken
    from app.db.models.role import Role
    from app.db.models.temporary_permission_grant import TemporaryPermissionGrant
    from app.db.models.totp_recovery_code import TotpRecoveryCode
    from app.db.models.user_session import UserSession
    from app.db.models.webauthn_credential import WebAuthnCredential
