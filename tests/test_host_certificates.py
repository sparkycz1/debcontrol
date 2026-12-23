"""Host certificates (`app.ssh.certificates`, 0.161.0+): debcontrol's CA
signs a machine's pinned host key for other SSH clients, while debcontrol
itself keeps checking the pinned fingerprint — also against a server that
presents a certificate."""

from __future__ import annotations

import shlex
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncssh
import pytest
from httpx2 import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.machine import AuthMethod, Machine
from app.services import ssh_ca
from app.ssh import certificates
from app.ssh.client import _build_connect_kwargs, discover_host_key_fingerprint, open_connection
from app.ssh.exceptions import HostKeyMismatchError
from app.ssh.exec import CommandResult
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


def _ca() -> Any:
    from app.db.models.ssh_identity import SSHIdentity

    identity = SSHIdentity(public_key="x", private_key_encrypted=b"x", fingerprint="x")
    certificates.create(identity)
    certificates.remember(identity)
    return identity


# --- signing and helpers ----------------------------------------------------


def test_issue_host_signs_a_host_certificate_for_the_names() -> None:
    identity = _ca()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    cert = certificates.issue_host(
        host_key, ["web1.lan", "web1"], "debcontrol host web1", now=1_000
    )
    fields = vars(cert)
    assert fields["principals"] == ["web1.lan", "web1"]
    assert fields["_valid_after"] == 1_000 - certificates.VALID_AFTER_SKEW_SECONDS
    assert fields["_valid_before"] == 1_000 + certificates.HOST_VALID_DAYS * 86400
    assert fields["signing_key"].public_data == asyncssh.import_public_key(
        identity.ca_public_key
    ).public_data
    line = cert.export_certificate().decode()
    assert line.startswith("ssh-ed25519-cert-v01@openssh.com ")
    assert vars(asyncssh.import_certificate(line))["cert_type"] == 2  # a host certificate


def test_host_principals_keep_names_and_addresses_once() -> None:
    assert certificates.host_principals("Web1.lan", "10.0.0.5", "web1", None, "bad name") == [
        "web1.lan",
        "web1",
        "10.0.0.5",
    ]
    assert certificates.host_principals("fd00::5") == ["fd00::5"]


def test_pick_host_key_finds_the_pinned_one() -> None:
    ed = asyncssh.generate_private_key("ssh-ed25519")
    ecdsa = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    output = (
        "@@HOSTKEY /etc/ssh/ssh_host_ecdsa_key.pub\n"
        + ecdsa.export_public_key().decode()
        + "@@HOSTKEY /etc/ssh/ssh_host_broken_key.pub\nnot a key\n"
        + "@@HOSTKEY /etc/ssh/ssh_host_ed25519_key.pub\n"
        + ed.export_public_key().decode()
    )
    found = certificates.pick_host_key(output, ed.get_fingerprint("sha256"))
    assert found is not None
    assert found[0] == "/etc/ssh/ssh_host_ed25519_key.pub"
    assert found[1].public_data == ed.public_data
    assert certificates.pick_host_key(output, "SHA256:other") is None
    sneaky = "@@HOSTKEY /tmp/x';reboot;'.pub\n" + ed.export_public_key().decode()
    assert certificates.pick_host_key(sneaky, ed.get_fingerprint("sha256")) is None
    assert (
        certificates.host_certificate_path(found[0]) == "/etc/ssh/ssh_host_ed25519_key-cert.pub"
    )


def test_scripts_quote_validate_before_reloading_and_delete_only_after() -> None:
    nasty = "ssh-ed25519-cert-v01@openssh.com AAAA'; rm -rf / #"
    install = certificates.host_certificate_script("/etc/ssh/ssh_host_ed25519_key-cert.pub", nasty)
    assert shlex.quote(nasty) in install
    assert install.index('"$SSHD" -t') < install.index("systemctl reload")
    assert certificates.HOST_CERT_DROPIN_PATH in install
    remove = certificates.remove_host_certificate_script("/etc/ssh/ssh_host_ed25519_key-cert.pub")
    assert remove.index('"$SSHD" -t') < remove.index("rm -f /etc/ssh/ssh_host_ed25519_key-cert.pub")
    assert certificates.sudo_script("true") == "sudo -n sh -c true"
    line = certificates.known_hosts_line("ssh-ed25519 AAAA ca\n")
    assert line == "@cert-authority * ssh-ed25519 AAAA ca"


def test_connections_offer_only_plain_host_key_algorithms() -> None:
    kwargs = _build_connect_kwargs(
        Machine(
            name="m",
            ip_address="10.0.0.1",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            host_key_fingerprint="SHA256:x",
        ),
        "pw",
        asyncssh.SSHClient,
    )
    algs = kwargs["server_host_key_algs"]
    assert "ssh-ed25519" in algs
    assert not [alg for alg in algs if "-cert-" in alg]


# --- the real handshake against a server that presents a certificate -------


@pytest.fixture
async def certificate_server() -> AsyncIterator[tuple[str, int, asyncssh.SSHKey]]:
    """A real SSH server whose host key carries a certificate from the CA;
    it accepts the password "pw"."""
    _ca()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    cert = certificates.issue_host(host_key, ["127.0.0.1"], "test host")

    class _Server(asyncssh.SSHServer):
        def password_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            return password == "pw"

    async def _exit_zero(process: asyncssh.SSHServerProcess[str]) -> None:
        process.exit(0)

    server = await asyncssh.create_server(
        _Server,
        host="127.0.0.1",
        port=0,
        server_host_keys=[(host_key, cert)],
        process_factory=_exit_zero,
    )
    try:
        yield "127.0.0.1", server.sockets[0].getsockname()[1], host_key
    finally:
        server.close()
        await server.wait_closed()


def _password_machine(host: str, port: int, fingerprint: str) -> Machine:
    return Machine(
        name="cert-host",
        ip_address=host,
        port=port,
        username="root",
        auth_method=AuthMethod.PASSWORD,
        host_key_fingerprint=fingerprint,
    )


async def test_the_pinned_key_still_works_when_the_server_has_a_certificate(
    certificate_server: tuple[str, int, asyncssh.SSHKey],
) -> None:
    host, port, host_key = certificate_server
    fingerprint = host_key.get_fingerprint("sha256")
    assert await discover_host_key_fingerprint(host, port, 5) == fingerprint
    conn = await open_connection(_password_machine(host, port, fingerprint), "pw", 5)
    async with conn:
        assert (await conn.run("true", check=False)).exit_status == 0


async def test_a_certificate_never_replaces_the_pin(
    certificate_server: tuple[str, int, asyncssh.SSHKey],
) -> None:
    host, port, _host_key = certificate_server
    other = asyncssh.generate_private_key("ssh-ed25519").get_fingerprint("sha256")
    with pytest.raises(HostKeyMismatchError):
        conn = await open_connection(_password_machine(host, port, other), "pw", 5)
        async with conn:
            pass


# --- installing, removing, renewing -----------------------------------------


async def _machine_with_ca(db_session_factory: Factory, **extra: Any) -> uuid.UUID:
    async with db_session_factory() as session:
        await ssh_ca.create(session)
        values: dict[str, Any] = {
            "name": "web1",
            "ip_address": "10.9.8.7",
            "port": 22,
            "username": "root",
            "auth_method": AuthMethod.PASSWORD,
            "host_key_fingerprint": "SHA256:fake",
            "discovered_hostname": "web1.lan",
        }
        values.update(extra)
        machine = Machine(**values)
        session.add(machine)
        await session.commit()
        return machine.id


def _fake_machine_commands(
    monkeypatch: pytest.MonkeyPatch, outputs: list[CommandResult]
) -> list[str]:
    ran: list[str] = []

    async def fake_run_command(_machine: Any, _secret: Any, command: str, *_: Any) -> Any:
        ran.append(command)
        return outputs.pop(0)

    async def no_secret(*_: Any) -> str:
        return "pw"

    monkeypatch.setattr(ssh_access_jobs, "run_command", fake_run_command)
    monkeypatch.setattr(ssh_access_jobs, "resolve_machine_credential", no_secret)
    return ran


async def test_install_signs_the_pinned_key_and_records_it(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    machine_id = await _machine_with_ca(
        db_session_factory, host_key_fingerprint=host_key.get_fingerprint("sha256")
    )
    listing = (
        "@@HOSTKEY /etc/ssh/ssh_host_ed25519_key.pub\n" + host_key.export_public_key().decode()
    )
    ran = _fake_machine_commands(
        monkeypatch,
        [CommandResult(output=listing, exit_status=0), CommandResult(output="@@OK", exit_status=0)],
    )

    result = await ssh_access_jobs._install_host_certificate(str(machine_id))

    assert result["ok"] is True, result
    assert result["path"] == "/etc/ssh/ssh_host_ed25519_key-cert.pub"
    assert result["principals"] == ["web1.lan", "web1", "10.9.8.7"]
    assert ran[0] == certificates.HOST_KEYS_COMMAND
    assert "sudo -n sh -c" in ran[1] and "ssh-ed25519-cert-v01@openssh.com" in ran[1]
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None
        assert machine.host_certificate_path == "/etc/ssh/ssh_host_ed25519_key-cert.pub"
        assert machine.host_certificate_expires_at is not None
        # The CA can't go while it signs a host certificate it must renew.
        with pytest.raises(ssh_ca.CertificateAuthorityInUseError):
            await ssh_ca.remove(session)


async def test_install_refuses_when_no_key_has_the_pinned_fingerprint(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(db_session_factory)
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    ran = _fake_machine_commands(
        monkeypatch, [CommandResult(output="@@HOSTKEY /etc/ssh/x.pub\n" + other, exit_status=0)]
    )
    result = await ssh_access_jobs._install_host_certificate(str(machine_id))
    assert result["ok"] is False
    assert "pinned fingerprint" in result["error"]
    assert len(ran) == 1  # nothing written to the machine


async def test_install_reports_an_invalid_sshd_configuration(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    machine_id = await _machine_with_ca(
        db_session_factory, host_key_fingerprint=host_key.get_fingerprint("sha256")
    )
    listing = (
        "@@HOSTKEY /etc/ssh/ssh_host_ed25519_key.pub\n" + host_key.export_public_key().decode()
    )
    _fake_machine_commands(
        monkeypatch,
        [
            CommandResult(output=listing, exit_status=0),
            CommandResult(output="@@INVALID", exit_status=4),
        ],
    )
    result = await ssh_access_jobs._install_host_certificate(str(machine_id))
    assert result["ok"] is False and "sshd -t" in result["error"]
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None and machine.host_certificate_path is None


async def test_install_needs_a_ca(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as session:
        machine = Machine(
            name="m",
            ip_address="10.0.0.2",
            port=22,
            username="root",
            auth_method=AuthMethod.PASSWORD,
            host_key_fingerprint="SHA256:x",
        )
        session.add(machine)
        await session.commit()
        machine_id = machine.id
    result = await ssh_access_jobs._install_host_certificate(str(machine_id))
    assert result == {"ok": False, "error": "Create the certificate authority first."}


async def test_remove_runs_the_script_and_forgets(
    db_session_factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    machine_id = await _machine_with_ca(
        db_session_factory,
        host_certificate_path="/etc/ssh/ssh_host_ed25519_key-cert.pub",
        host_certificate_expires_at=datetime.now(UTC) + timedelta(days=60),
    )
    ran = _fake_machine_commands(monkeypatch, [CommandResult(output="@@OK", exit_status=0)])
    result = await ssh_access_jobs._remove_host_certificate(str(machine_id))
    assert result["ok"] is True
    assert "rm -f /etc/ssh/ssh_host_ed25519_key-cert.pub" in shlex.split(ran[0])[-1]
    async with db_session_factory() as session:
        machine = await session.get(Machine, machine_id)
        assert machine is not None
        assert machine.host_certificate_path is None
        assert machine.host_certificate_expires_at is None


async def test_renewal_queues_only_certificates_running_out(
    db_session_factory: Factory,
    monkeypatch: pytest.MonkeyPatch,
    celery_calls: RecordedCeleryCalls,
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    soon = await _machine_with_ca(
        db_session_factory,
        host_certificate_path="/etc/ssh/a-cert.pub",
        host_certificate_expires_at=datetime.now(UTC) + timedelta(days=10),
    )
    async with db_session_factory() as session:
        for name, days, active in (("later", 80, True), ("off", 5, False)):
            session.add(
                Machine(
                    name=name,
                    ip_address=f"10.0.1.{days}",
                    port=22,
                    username="root",
                    auth_method=AuthMethod.PASSWORD,
                    host_certificate_path="/etc/ssh/b-cert.pub",
                    host_certificate_expires_at=datetime.now(UTC) + timedelta(days=days),
                    is_active=active,
                )
            )
        await session.commit()
    assert await ssh_access_jobs._renew_host_certificates() == 1
    assert celery_calls[-1][:2] == ("app.tasks.jobs.install_host_certificate", (str(soon),))


# --- web and API -------------------------------------------------------------


async def _csrf(client: AsyncClient, url: str) -> str:
    response = await client.get(url)
    assert response.status_code == 200
    token = client.cookies.get("csrftoken")
    assert token
    return token


async def test_settings_page_shows_the_known_hosts_line(
    client: AsyncClient, db_session_factory: Factory
) -> None:
    await _machine_with_ca(db_session_factory)
    page = await client.get("/settings?tab=general")
    assert "@cert-authority * ssh-ed25519 " in page.text


async def test_machine_settings_tab_installs_and_removes(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    token = await _csrf(client, f"/machines/{machine_id}/edit")
    page = await client.get(f"/machines/{machine_id}/edit")
    assert 'id="host-certificate"' in page.text
    assert f"/machines/{machine_id}/host-certificate/install" in page.text

    celery_calls.result_for["app.tasks.jobs.install_host_certificate"] = {"ok": True}
    response = await client.post(
        f"/machines/{machine_id}/host-certificate/install", data={"csrf_token": token}
    )
    assert response.status_code == 200
    assert celery_calls[-1][:2] == ("app.tasks.jobs.install_host_certificate", (str(machine_id),))
    assert len(await audit_entries(db_session_factory, "machine.host_certificate.install")) == 1

    celery_calls.result_for["app.tasks.jobs.remove_host_certificate"] = {
        "ok": False,
        "error": "Exited 1: sudo: a password is required",
    }
    response = await client.post(
        f"/machines/{machine_id}/host-certificate/remove", data={"csrf_token": token}
    )
    assert response.status_code == 200
    assert "password is required" in response.text
    assert len(await audit_entries(db_session_factory, "machine.host_certificate.remove")) == 1

    response = await client.post(
        f"/machines/{machine_id}/host-certificate/other", data={"csrf_token": token}
    )
    assert response.status_code == 404


async def test_api_installs_reports_and_removes(
    client: AsyncClient, db_session_factory: Factory, celery_calls: RecordedCeleryCalls
) -> None:
    machine_id = await _machine_with_ca(db_session_factory)
    headers = await _api_token(client)
    celery_calls.result_for["app.tasks.jobs.install_host_certificate"] = {
        "ok": True,
        "path": "/etc/ssh/ssh_host_ed25519_key-cert.pub",
        "principals": ["web1.lan"],
        "expires_at": "2027-03-21T13:00:00+00:00",
    }
    response = await client.post(f"/api/v1/machines/{machine_id}/host-certificate", headers=headers)
    assert response.status_code == 200
    assert response.json()["principals"] == ["web1.lan"]

    detail = (await client.get(f"/api/v1/machines/{machine_id}", headers=headers)).json()
    assert "host_certificate_expires_at" in detail and "host_certificate_path" in detail
    settings = (await client.get("/api/v1/settings", headers=headers)).json()
    assert settings["ssh_ca_known_hosts_line"].startswith("@cert-authority * ssh-ed25519 ")

    celery_calls.result_for["app.tasks.jobs.remove_host_certificate"] = {
        "ok": False,
        "error": "Exited 1: boom",
    }
    response = await client.delete(
        f"/api/v1/machines/{machine_id}/host-certificate", headers=headers
    )
    assert response.status_code == 502
    assert "boom" in response.json()["detail"]
