"""LDAP sign-in against a real socket: what is sent, and when. A password
must never leave before STARTTLS has succeeded."""

from __future__ import annotations

import socket
import threading
from typing import Any, ClassVar

import ldap3
import pytest

from app.auth import ldap as ldap_module


class _FakeDirectory:
    """A plain TCP server that records what a client sends and answers every
    LDAP request with `result_code` (searches always succeed, empty)."""

    def __init__(self, result_code: int) -> None:
        self.received = b""
        self._result_code = result_code
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.uri = f"ldap://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        connection, _address = self._socket.accept()
        with connection:
            while data := connection.recv(4096):
                self.received += data
                message_id, operation = data[4], data[5]
                # bindRequest → bindResponse, searchRequest →
                # searchResultDone, extendedRequest → extendedResponse.
                answer = {0x60: 0x61, 0x63: 0x65, 0x77: 0x78}.get(operation)
                if answer is None:
                    return
                code = 0 if operation == 0x63 else self._result_code
                connection.sendall(
                    bytes([0x30, 12, 2, 1, message_id, answer, 7, 10, 1, code, 4, 0, 4, 0])
                )


def _bind(directory: _FakeDirectory, *, starttls: bool) -> bool:
    return ldap_module._authenticate_sync(
        server_uri=directory.uri,
        use_starttls=starttls,
        bind_dn="cn=svc",
        bind_password="service-secret",
        search_base="dc=example",
        search_filter_template="(uid={username})",
        username="alice",
        password="alice-secret",
        timeout=3,
        tls_verify=True,
    )


def test_ldap_never_sends_a_password_before_starttls():
    directory = _FakeDirectory(result_code=2)  # the server refuses STARTTLS
    with pytest.raises(ldap_module.LdapUnavailableError, match=r"(?i)starttls"):
        _bind(directory, starttls=True)
    assert b"1.3.6.1.4.1.1466.20037" in directory.received  # it was asked for
    assert b"service-secret" not in directory.received


def test_ldap_refused_service_bind_is_reported_as_unavailable():
    directory = _FakeDirectory(result_code=49)  # invalidCredentials
    with pytest.raises(ldap_module.LdapUnavailableError, match="service account"):
        _bind(directory, starttls=False)
    assert b"service-secret" in directory.received


def test_ldap_wrong_user_password_is_a_refusal_not_an_outage(monkeypatch):
    """ldap3 binds on entering its context manager unless told not to, and
    raises when that fails: a wrong password then looked like an outage and
    was never counted towards the lockout."""
    seen: list[Any] = []

    class _Connection:
        entries: ClassVar[list[Any]] = [type("Entry", (), {"entry_dn": "uid=alice"})()]
        result = "refused"

        def __init__(self, _server: Any, *, user: str, auto_bind: Any, **_kwargs: Any) -> None:
            seen.append(auto_bind)
            self._ok = user == "cn=svc"

        def __enter__(self) -> _Connection:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def bind(self) -> bool:
            return self._ok

        def search(self, *_args: Any, **_kwargs: Any) -> None:
            return None

    monkeypatch.setattr(ldap3, "Connection", _Connection)
    directory = type("D", (), {"uri": "ldap://dc.example.com"})()
    assert _bind(directory, starttls=False) is False
    assert seen == [ldap3.AUTO_BIND_NONE] * 2


def test_ldap_test_button_never_sends_a_password_before_starttls():
    directory = _FakeDirectory(result_code=2)
    with pytest.raises(ldap_module.LdapUnavailableError, match=r"(?i)starttls"):
        ldap_module._test_connection_sync(
            server_uri=directory.uri,
            use_starttls=True,
            bind_dn="cn=svc",
            bind_password="service-secret",
            search_base="dc=example",
            timeout=3,
            tls_verify=True,
        )
    assert b"service-secret" not in directory.received
