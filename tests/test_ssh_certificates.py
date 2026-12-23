"""The optional SSH certificate authority (`app.ssh.certificates`): signing,
the real handshake against an AsyncSSH server that trusts only the CA,
switching a machine over (`_enable_ssh_certificate`), and the web/API
routes around it."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import asyncssh
import pytest
from httpx2 import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.machine import AuthMethod, Machine
from app.services import ssh_ca
from app.ssh import certificates
from app.ssh.client import _build_connect_kwargs, open_connection
from app.ssh.exceptions import SSHConnectionError
from app.ssh.exec import CommandResult
from app.ssh.identity import get_or_create_identity
from app.tasks import ssh_access_jobs
from tests.conftest import RecordedCeleryCalls
from tests.test_docker_web_support import audit_entries
from tests.test_update_history import _api_token

Factory = async_sessionmaker[AsyncSession]


@pytest.fixture(autouse=True)
def _no_loaded_ca() -> Iterator[None]:
    certificates.forget()
    yield
    certificates.forget()


def _identity_with_ca() -> Any:
    from app.db.models.ssh_identity import SSHIdentity

    identity = SSHIdentity(public_key="x", private_key_encrypted=b"x", fingerprint="x")
    certificates.create(identity)
    return identity


def _key_machine(**extra: Any) -> Machine:
    values: dict[str, Any] = {
        "name": "cert1",
        "ip_address": "10.9.8.7",
        "port": 22,
        "username": "debcontrol",
        "auth_method": AuthMethod.SSH_KEY,
        "host_key_fingerprint": "SHA256:fake",
    }
    values.update(extra)
    return Machine(**values)


# --- signing -----------------------------------------------------------


def test_create_refuses_a_second_ca_and_remove_forgets_the_loaded_key() -> None:
    identity = _identity_with_ca()
    assert identity.ca_public_key.startswith("ssh-ed25519 ")
    assert identity.ca_fingerprint.startswith("SHA256:")
    assert b"PRIVATE" not in identity.ca_private_key_encrypted
    with pytest.raises(ValueError):
        certificates.create(identity)
    assert certificates.remember(identity) is True
    certificates.remove(identity)
    assert identity.ca_public_key is None
    with pytest.raises(SSHConnectionError):
        certificates.issue(asyncssh.generate_private_key("ssh-ed25519"), "root", "id")


def test_issue_signs_a_short_lived_certificate_for_one_principal() -> None:
    identity = _identity_with_ca()
    assert certificates.remember(identity)
    user_key = asyncssh.generate_private_key("ssh-ed25519")
    cert = certificates.issue(user_key, "debcontrol", "debcontrol cert1", now=1_000_000)
    # asyncssh types `issue`'s result as the base class; these are the
    # fields the server sees.
    fields = vars(cert)
    assert fields["principals"] == ["debcontrol"]
    assert fields["_key_id"] == "debcontrol cert1"
    assert fields["_valid_after"] == 1_000_000 - certificates.VALID_AFTER_SKEW_SECONDS
    assert fields["_valid_before"] == 1_000_000 + certificates.VALID_BEFORE_SECONDS
    assert fields["signing_key"].public_data == asyncssh.import_public_key(
        identity.ca_public_key
    ).public_data
    # No forwarding of any kind, no ~/.ssh/rc, no critical options; a PTY
    # for the terminal.
    assert fields["options"] == {"permit-pty": True}


def test_remember_without_a_ca_reports_false() -> None:
    from app.db.models.ssh_identity import SSHIdentity

    assert certificates.remember(SSHIdentity(public_key="x", fingerprint="x")) is False


def test_connect_kwargs_offer_the_certificate_first_and_keep_the_key() -> None:
    certificates.remember(_identity_with_ca())
    secret = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()

    plain = _build_connect_kwargs(_key_machine(), secret, asyncssh.SSHClient)
    assert len(plain["client_keys"]) == 1
    assert not isinstance(plain["client_keys"][0], tuple)

    switched = _build_connect_kwargs(_key_machine(ssh_certificate=True), secret, asyncssh.SSHClient)
    assert len(switched["client_keys"]) == 2
    assert isinstance(switched["client_keys"][0], tuple)

    only = _build_connect_kwargs(
        _key_machine(), secret, asyncssh.SSHClient, certificate_only=True
    )
    assert len(only["client_keys"]) == 1
    assert isinstance(only["client_keys"][0], tuple)


def test_setup_command_quotes_the_key_and_validates_before_reloading() -> None:
    import shlex

    command = certificates.setup_command("ssh-ed25519 AAAA'; rm -rf / #")
    assert command.startswith("sudo -n sh -c ")
    script = shlex.split(command)[-1]
    assert shlex.quote("ssh-ed25519 AAAA'; rm -rf / #") in script
    assert command.index("-t;") < command.index("systemctl reload")
    assert certificates.CA_PATH in command
    assert certificates.DROPIN_PATH in command
    assert "@@OTHER_CA" in command and "@@INVALID" in command and "@@OK" in command


# --- the real handshake --------------------------------------------------


async def _exit_zero(process: asyncssh.SSHServerProcess[str]) -> None:
    process.exit(0)


@pytest.fixture
async def ca_only_server() -> AsyncIterator[tuple[str, int, str, Any]]:
    """A real SSH server that accepts only certificates signed by a fresh
    debcontrol CA for the principal "debcontrol"."""
    identity = _identity_with_ca()
    certificates.remember(identity)
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    authorized = asyncssh.import_authorized_keys(
        f"cert-authority,principals=\"debcontrol\" {identity.ca_public_key}\n"
    )
    server = await asyncssh.create_server(
        asyncssh.SSHServer,
        host="127.0.0.1",
        port=0,
        server_host_keys=[host_key],
        authorized_client_keys=authorized,
        process_factory=_exit_zero,
    )
    try:
        port = server.sockets[0].getsockname()[1]
        yield "127.0.0.1", port, host_key.get_fingerprint("sha256"), identity
    finally:
        server.close()
        await server.wait_closed()


async def test_a_certificate_signs_in_where_the_plain_key_cannot(
    ca_only_server: tuple[str, int, str, Any],
) -> None:
    host, port, fingerprint, _identity = ca_only_server
    secret = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    machine = _key_machine(ip_address=host, port=port, host_key_fingerprint=fingerprint)

    with pytest.raises((SSHConnectionError, asyncssh.Error, OSError)):
        conn = await open_connection(machine, secret, 5)
        async with conn:
            pass

    conn = await open_connection(machine, secret, 5, certificate_only=True)
    async with conn:
        result = await conn.run("true", check=False)
        assert result.exit_status == 0


async def test_a_certificate_for_another_account_is_refused(
    ca_only_server: tuple[str, int, str, Any],
) -> None:
    host, port, fingerprint, _identity = ca_only_server
    secret = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    machine = _key_machine(
        ip_address=host, port=port, host_key_fingerprint=fingerprint, username="root"
    )
    with pytest.raises((SSHConnectionError, asyncssh.Error, OSError)):
        conn = await open_connection(machine, secret, 5, certificate_only=True)
        async with conn:
            pass


# --- switching a machine over --------------------------------------------


async def _machine_with_ca(db_session_factory: Factory, **extra: Any) -> uuid.UUID:
    async with db_session_factory() as session:
        await ssh_ca.create(session)
        machine = _key_machine(**extra)
        session.add(machine)
        await session.commit()
        return machine.id


class _Conn:
    def __init__(self) -> None:
        self.commands: list[str] = []

    async def run(self, command: str, **_: Any) -> Any:
        self.commands.append(command)
        return None

    async def __aenter__(self) -> _Conn:
        return self

    async def __aexit__(self, *_: object) -> bool:
        return False


def _fake_setup(monkeypatch: pytest.MonkeyPatch, output: str, exit_status: int = 0) -> list[str]:
    ran: list[str] = []

    async def fake_run_command(_machine: Any, _secret: Any, command: str, *_: Any) -> Any:
        ran.append(command)
        return CommandResult(output=output, exit_status=exit_status)

    monkeypatch.setattr(ssh_access_jobs, "run_command", fake_run_command)
    return ran


async def test_enable_sets_up_checks_with_a_certificate_and_switches(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory)
    ran = _fake_setup(monkeypatch, "...\n@@OK\n")
    opened: list[bool] = []

    async def fake_open(
        _machine: Any, _secret: Any, _timeout: Any, *, certificate_only: bool
    ) -> _Conn:
        opened.append(certificate_only)
        return _Conn()

    monkeypatch.setattr(ssh_access_jobs, "open_connection", fake_open)

    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id))

    assert result["ok"] is True
    assert len(ran) == 1 and certificates.CA_PATH in ran[0]
    assert opened == [True]
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None and machine.ssh_certificate is True


async def test_enable_without_setup_only_checks(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory)
    ran = _fake_setup(monkeypatch, "@@OK")

    async def fake_open(*_: Any, **__: Any) -> _Conn:
        return _Conn()

    monkeypatch.setattr(ssh_access_jobs, "open_connection", fake_open)
    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id), setup=False)
    assert result["ok"] is True
    assert ran == []


async def test_enable_leaves_a_machine_that_trusts_another_ca_alone(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory)
    _fake_setup(monkeypatch, "@@OTHER_CA /etc/ssh/company_ca.pub\n", exit_status=3)

    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id))

    assert result == {"ok": False, "error": "other_ca", "path": "/etc/ssh/company_ca.pub"}
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None and machine.ssh_certificate is False


async def test_enable_does_not_switch_when_the_certificate_is_refused(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory)
    _fake_setup(monkeypatch, "@@OK")

    async def refused(*_: Any, **__: Any) -> _Conn:
        raise SSHConnectionError("Permission denied (publickey).")

    monkeypatch.setattr(ssh_access_jobs, "open_connection", refused)
    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id))
    assert result["ok"] is False
    assert "Permission denied" in result["error"]
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None and machine.ssh_certificate is False


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        ({"host_key_fingerprint": None}, "host key"),
        ({"auth_method": AuthMethod.PASSWORD}, "SSH key"),
    ],
    ids=["no-host-key", "password"],
)
async def test_enable_refuses_machines_it_cannot_switch(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch, extra: Any, needle: str
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory, **extra)
    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id))
    assert result["ok"] is False
    assert needle in result["error"]


async def test_enable_needs_a_ca(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as session:
        machine = _key_machine()
        session.add(machine)
        await session.commit()
        machine_id = machine.id
    result = await ssh_access_jobs._enable_ssh_certificate(str(machine_id))
    assert result == {"ok": False, "error": "Create the certificate authority first."}


# --- the CA can't be removed while in use ----------------------------------


async def test_the_ca_cannot_be_removed_while_a_machine_uses_it(
    db_session_factory: Factory,
) -> None:
    machine_id = await _machine_with_ca(db_session_factory, ssh_certificate=True)
    async with db_session_factory() as session:
        with pytest.raises(ssh_ca.CertificateAuthorityInUseError) as raised:
            await ssh_ca.remove(session)
        assert raised.value.count == 1
        machine = await session.get(Machine, machine_id)
        assert machine is not None
        await ssh_ca.stop_using(session, machine)
        await ssh_ca.remove(session)
        identity = await get_or_create_identity(session)
        assert identity.ca_public_key is None


# --- web -----------------------------------------------------------------


async def _csrf(client: AsyncClient, url: str) -> str:
    response = await client.get(url)
    assert response.status_code == 200
    token = client.cookies.get("csrftoken")
    assert token
    return token


async def test_settings_page_creates_and_removes_the_ca(
    client: AsyncClient, db_session_factory: Factory
) -> None:
    token = await _csrf(client, "/settings?tab=general")
    response = await client.post("/settings/ssh-ca/create", data={"csrf_token": token})
    assert response.status_code == 303
    page = await client.get("/settings?tab=general")
    async with db_session_factory() as session:
        identity = await get_or_create_identity(session)
        public_key = identity.ca_public_key
    assert public_key and public_key in page.text
    assert len(await audit_entries(db_session_factory, "settings.ssh_ca.create")) == 1

    response = await client.post("/settings/ssh-ca/remove", data={"csrf_token": token})
    assert response.status_code == 303
    assert len(await audit_entries(db_session_factory, "settings.ssh_ca.remove")) == 1


async def test_machine_settings_tab_switches_over_and_back(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    token = await _csrf(client, f"/machines/{machine_id}/edit")
    page = await client.get(f"/machines/{machine_id}/edit")
    assert 'id="ssh-certificate"' in page.text
    assert certificates.CA_PATH in page.text  # the manual command

    celery_calls.result_for["app.tasks.jobs.enable_ssh_certificate"] = {"ok": True}
    response = await client.post(
        f"/machines/{machine_id}/ssh-certificate/enable",
        data={"csrf_token": token, "setup": "false"},
    )
    assert response.status_code == 200
    assert celery_calls[-1][1] == (str(machine_id), False)
    assert len(await audit_entries(db_session_factory, "machine.ssh_certificate.enable")) == 1

    response = await client.post(
        f"/machines/{machine_id}/ssh-certificate/disable", data={"csrf_token": token}
    )
    assert response.status_code == 303
    assert len(await audit_entries(db_session_factory, "machine.ssh_certificate.disable")) == 1


async def test_machine_settings_tab_explains_another_ca(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    token = await _csrf(client, f"/machines/{machine_id}/edit")
    celery_calls.result_for["app.tasks.jobs.enable_ssh_certificate"] = {
        "ok": False,
        "error": "other_ca",
        "path": "/etc/ssh/company_ca.pub",
    }
    response = await client.post(
        f"/machines/{machine_id}/ssh-certificate/enable", data={"csrf_token": token}
    )
    assert response.status_code == 200
    assert "/etc/ssh/company_ca.pub" in response.text


# --- REST API ----------------------------------------------------------------


async def test_api_creates_reports_and_removes_the_ca(
    client: AsyncClient, db_session_factory: Factory
) -> None:
    headers = await _api_token(client)
    response = await client.post("/api/v1/settings/ssh-ca", headers=headers)
    assert response.status_code == 201
    created = response.json()
    assert created["public_key"].startswith("ssh-ed25519 ")
    again = await client.post("/api/v1/settings/ssh-ca", headers=headers)
    assert again.status_code == 409

    settings = (await client.get("/api/v1/settings", headers=headers)).json()
    assert settings["ssh_ca_fingerprint"] == created["fingerprint"]
    assert settings["ssh_ca_machines"] == 0
    assert "ca_private_key" not in str(settings)

    removed = await client.delete("/api/v1/settings/ssh-ca", headers=headers)
    assert removed.status_code == 204


async def test_api_switches_a_machine_and_refuses_removing_the_ca_in_use(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    headers = await _api_token(client)
    celery_calls.result_for["app.tasks.jobs.enable_ssh_certificate"] = {"ok": True}

    response = await client.post(
        f"/api/v1/machines/{machine_id}/ssh-certificate", headers=headers, json={"setup": False}
    )
    assert response.status_code == 200
    assert celery_calls[-1][1] == (str(machine_id), False)

    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None
        machine.ssh_certificate = True  # what the (stubbed) task would have done
        await session.commit()
    detail = (await client.get(f"/api/v1/machines/{machine_id}", headers=headers)).json()
    assert detail["ssh_certificate"] is True
    refused = await client.delete("/api/v1/settings/ssh-ca", headers=headers)
    assert refused.status_code == 409

    response = await client.delete(
        f"/api/v1/machines/{machine_id}/ssh-certificate", headers=headers
    )
    assert response.json() == {"ok": True, "ssh_certificate": False}


async def test_api_reports_why_switching_failed(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    headers = await _api_token(client)
    celery_calls.result_for["app.tasks.jobs.enable_ssh_certificate"] = {
        "ok": False,
        "error": "Setup exited 1: sudo: a password is required",
    }
    response = await client.post(f"/api/v1/machines/{machine_id}/ssh-certificate", headers=headers)
    assert response.status_code == 502
    assert "password is required" in response.json()["detail"]
