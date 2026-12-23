"""Who gets onto the machines and what runs there on a schedule
(`app.services.machine_access`): reading sshd's journal, accounts and
keys, timers and cron, what is sent, and taking a key off."""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.audit_log import AuditLogEntry
from app.db.models.machine import AuthMethod, Machine
from app.db.models.machine_access import (
    MachineAccess,
    SshFailedLogin,
    SshKeyRemoval,
    SshLogin,
)
from app.db.models.machine_change import MachineChange
from app.db.models.notification_rule import NotificationEventType
from app.db.models.role import Permission
from app.db.models.ssh_identity import SINGLETON_ID, SSHIdentity
from app.services import config_drift, machine_access
from app.ssh import access, accounts, logins, timers
from app.ssh.exec import CommandResult
from app.ssh.onboarding import SUDO_COMMANDS
from app.tasks import access as access_tasks
from tests.test_api_v1_extended import _api_token

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
JANA = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
PETR = "AAAAC3NzaC1lZDI1NTE5AAAAIB4RyYDS0HSlQGR4ReutzCvpFQYcgzEYrpZlJB7Eb8KH"
JANA_FP = "SHA256:" + "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
OWN_FP = "SHA256:" + "o" * 43


def _at(when: datetime, text: str, ident: str = "sshd-session", pid: int = 7) -> str:
    return f"{when.timestamp():.6f} web1 {ident}[{pid}]: {text}"


def _accepted(when: datetime, address: str, user: str = "jana", key: str = JANA_FP) -> str:
    return _at(when, f"Accepted publickey for {user} from {address} port 5022 ssh2: ED25519 {key}")


USERS = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
jana:x:1000:1000:Jana:/home/jana:/bin/bash
petr:x:1001:1001::/home/petr:/bin/zsh
git:x:110:110::/srv/git:/usr/sbin/nologin"""


def _output(
    *,
    now: datetime = NOW,
    sshd: list[str] | None = None,
    keys: list[str] | None = None,
    sudoers: list[str] | None = None,
    timer_lines: str = "",
    units: str = "",
    cron: list[str] | None = None,
    cronlog: list[str] | None = None,
    keys_readable: bool = True,
) -> str:
    keys = [f"/home/jana/.ssh/authorized_keys:ssh-ed25519 {JANA} jana@pc"] if keys is None else keys
    end = access.READ_OK if keys_readable else access.NO_ACCESS
    return "\n".join(
        [
            "===CLOCK===", f"now {int(now.timestamp())}", "boot 1700000000",
            "zone /usr/share/zoneinfo/Europe/Prague", "offset +0100", "self 10.0.0.5",
            "===LOGINS===", *(sshd or []), access.READ_OK,
            "===USERS===", USERS,
            "===GROUP===", "sudo:x:27:jana", "users:x:100:",
            "===STATUS===", "root L 2026-01-01 0 99999 7 -1", "jana P 2026-01-01 0 99999 7 -1",
            "===KEYS===", *keys, end,
            "===SUDOERS===", *(sudoers or ["root ALL=(ALL:ALL) ALL", "%sudo ALL=(ALL:ALL) ALL"]),
            end,
            "===TIMERS===", timer_lines,
            "===TIMERUNITS===", units,
            "===CRON===", *(cron or []),
            "===CRONTABS===", access.READ_OK,
            "===CRONLOG===", *(cronlog or []), access.READ_OK,
        ]
    )


# --- Parsing -----------------------------------------------------------------


def test_logins_are_read_from_sshd_lines() -> None:
    log = logins.parse(
        [
            _accepted(NOW, "203.0.113.9"),
            _at(NOW, "Accepted password for root from 2001:db8::7 port 4022 ssh2", "sshd"),
            _at(NOW, "Accepted publickey for root from not-an-address port 1 ssh2"),
            "rubbish",
        ]
    )

    assert [(x.username, x.address, x.method, x.key_fingerprint) for x in log.logins] == [
        ("jana", "203.0.113.9", "publickey", JANA_FP),
        ("root", "2001:db8::7", "password", None),
    ]
    assert log.until == pytest.approx(NOW.timestamp())
    assert logins.parse([_accepted(NOW, "203.0.113.9")], after=NOW.timestamp()).logins == []


def test_a_guess_counts_once_and_its_name_cannot_forge_the_address() -> None:
    log = logins.parse(
        [
            _at(NOW, "Invalid user admin from 198.51.100.1 port 1", pid=1),
            _at(NOW, "Failed none for invalid user admin from 198.51.100.1 port 1 ssh2", pid=1),
            _at(NOW, "Failed password for invalid user admin from 198.51.100.1 port 1 ssh2", pid=1),
            _at(NOW, "Failed password for invalid user admin from 198.51.100.1 port 1 ssh2", pid=1),
            _at(NOW, "Connection closed by authenticating user root 198.51.100.1 port 9 [preauth]",
                pid=2),
            _at(NOW, "Invalid user x from 10.0.0.1 port 22 from 198.51.100.2 port 3", pid=3),
        ]
    )

    assert {f.address: f.count for f in log.failures} == {"198.51.100.1": 3, "198.51.100.2": 1}


def test_an_ipv6_address_is_the_same_within_its_network() -> None:
    assert logins.network_of("2001:db8:1:2::a") == logins.network_of("2001:db8:1:2:ffff::1")
    assert logins.network_of("::ffff:192.0.2.1") == "192.0.2.1"
    assert logins.network_of("192.0.2.1") != logins.network_of("192.0.2.2")


def test_authorized_keys_lines() -> None:
    key = accounts.parse_key(
        f'from="10.0.0.0/8",command="echo ssh-rsa x" ssh-ed25519 {JANA} jana pc'
    )
    assert key is not None
    assert (key.comment, key.options, key.authority) == ("jana pc", True, False)
    ca = accounts.parse_key(f"cert-authority ssh-ed25519 {JANA}")
    assert ca is not None and ca.authority and ca.fingerprint == key.fingerprint
    for line in ("", "# ssh-ed25519 " + JANA, "root:$6$hash:1:2", "ssh-ed25519 AAAA", 'x="'):
        assert accounts.parse_key(line) is None


def test_accounts_with_keys_and_sudo() -> None:
    rows, complete = accounts.parse(
        access.split_sections(
            _output(
                keys=[
                    f"/home/jana/.ssh/authorized_keys:ssh-ed25519 {JANA} jana@pc",
                    f"/home/jana/.ssh/authorized_keys:ssh-ed25519 {JANA} jana@pc",
                    f"/srv/git/.ssh/authorized_keys:ssh-ed25519 {PETR} petr",
                    f"/etc/pve/priv/authorized_keys:ssh-ed25519 {PETR} petr",
                    f"/home/evil/.ssh/x\n/root/.ssh:ssh-ed25519 {PETR} no",
                ],
                sudoers=["Defaults env_reset", "%sudo ALL=(ALL:ALL) ALL",
                         "petr ALL=(root) NOPASSWD: /usr/bin/apt-get, /usr/bin/x"],
            )
        )
    )

    assert complete
    assert {r["name"]: (r["sudo"], r["password"], len(r["keys"])) for r in rows} == {
        "root": ("full", "locked", 1),
        "jana": ("full", "set", 1),
        "petr": ("limited", None, 0),
        "git": (None, None, 1),
    }
    _rows, complete = accounts.parse(access.split_sections(_output(keys_readable=False)))
    assert not complete


_TIMERS = """Id=backup.timer
Description=Nightly backup
Unit=backup.service
ActiveState=active
UnitFileState=enabled
ConditionResult=yes
NextElapseUSecRealtime=Thu 2026-12-24 02:00:00 UTC
LastTriggerUSec=Wed 2026-12-23 02:00:00 UTC
TimersCalendar={ OnCalendar=*-*-* 02:00:00 ; next_elapse=Thu 2026-12-24 02:00:00 UTC }

Id=stopped.timer
Unit=stopped.service
ActiveState=inactive
UnitFileState=enabled
ConditionResult=yes

Id=container.timer
Unit=container.service
ActiveState=inactive
UnitFileState=enabled
ConditionResult=no

Id=late.timer
Unit=late.service
ActiveState=active
UnitFileState=static
NextElapseUSecRealtime=Wed 2026-12-23 11:00:00 UTC
LastTriggerUSec=Tue 2026-12-22 11:00:00 UTC
"""


def test_timers_and_how_they_went() -> None:
    units = "Id=backup.service\nResult=exit-code\nActiveState=failed\nExecMainStatus=2\n"
    jobs = {
        j["name"]: j for j in timers.parse_timers(_TIMERS.splitlines(), units.splitlines(), NOW)
    }

    assert {name: job["state"] for name, job in jobs.items()} == {
        "backup.timer": "failed", "stopped.timer": "missed",
        "container.timer": "off", "late.timer": "missed",
    }
    assert jobs["backup.timer"]["schedule"] == "*-*-* 02:00:00"
    assert jobs["backup.timer"]["detail"] == "exit-code (2)"
    assert jobs["backup.timer"]["last_at"] == "2026-12-23T02:00:00+00:00"


def test_the_name_of_a_cron_job_never_shows_its_arguments() -> None:
    for command, name in (
        ("PASS=x /opt/dump --password=secret db", "dump"),
        ("[ -x /usr/lib/clean ] && if [ ! -d /run ]; then /usr/lib/clean; fi", "clean"),
        ("cd / && run-parts --report /etc/cron.hourly", "run-parts"),
        ("test -x /a", "cron"),
    ):
        assert timers.program_of(command) == name


def _cron_line(when: datetime, text: str, pid: int = 5) -> str:
    return f"{when.timestamp():.6f} web1 CRON[{pid}]: {text}"


def test_cron_jobs_missed_and_failed() -> None:
    clock = access.Clock([f"now {int(NOW.timestamp())}", "zone x/zoneinfo/Europe/Prague"])
    lines = [
        "SHELL=/bin/sh", "# 1 1 * * * root no",
        # 11:00 in Prague is 10:00 UTC.
        "0 11 * * * root /opt/a", "0 11 * * * root /opt/b", "0 11 * * * root /opt/c",
        "@reboot root /opt/d", "0 0 31 2 * root /opt/never",
    ]

    def judged(covered: datetime | None) -> dict[str, str]:
        jobs = timers.parse_cron([f"/etc/cron.d/x:{line}" for line in lines], [])
        yesterday = (NOW - timedelta(days=1)).isoformat()
        seen = {
            j["key"]: {**j, "last_at": yesterday, "state": "ok"}
            for j in jobs if j["name"] in ("a", "b")
        }
        due = datetime(2026, 12, 23, 10, 0, 1, tzinfo=UTC)
        runs, _until = timers.parse_cron_log(
            [_cron_line(due, "(root) CMD (/opt/b)", 41),
             _cron_line(due, "(CRON) error (grandchild #41 failed with exit status 3)", 40)]
        )
        timers.judge_cron(jobs, runs, seen, clock, covered)
        return {j["name"]: j["state"] for j in jobs}

    assert judged(NOW - timedelta(days=2)) == {
        "a": "missed", "b": "failed", "c": "unknown", "d": "unknown", "never": "unknown",
    }
    # Without the journal for that time nothing can be said to be missing.
    assert judged(NOW - timedelta(hours=1))["a"] == "ok"
    assert judged(None)["a"] == "ok"


# --- The remote scripts ------------------------------------------------------


def _shell(command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 — the app's own fixed script
        ["/bin/sh", "-c", command], capture_output=True, text=True, timeout=60, errors="replace"
    )


def test_the_reading_works_in_a_plain_shell() -> None:
    result = _shell(access.build_command())

    sections = access.split_sections(result.stdout)
    assert result.returncode == 0, result.stderr
    assert any(line.startswith("root:") for line in sections["USERS"])
    assert any(a["name"] == "root" for a in accounts.parse(sections)[0])


def test_the_sudo_grants_hold_no_wildcard_and_match_the_commands() -> None:
    command = access.build_command()
    for grant in access.sudo_grants():
        assert grant in SUDO_COMMANDS
        assert not set(grant) & set("*?[]")
        _binary, _blank, args = grant.partition(" ")
        assert args.replace("\\", "") in command


def test_a_header_inside_a_file_opens_no_section() -> None:
    sections = access.split_sections(
        "===CRON===\n/etc/cron.d/x:1\n===USERS===\nevil:x:0:0::/:/bin/sh"
    )
    assert sections["USERS"] == []


@pytest.mark.skipif(shutil.which("awk") is None, reason="needs awk")
def test_a_key_is_taken_out_and_the_rest_stays(tmp_path: Path) -> None:
    me = _shell("id -un").stdout.strip()
    (tmp_path / ".ssh").mkdir()
    path = tmp_path / ".ssh" / "authorized_keys"
    path.write_text(f"# mine\nssh-ed25519 {JANA} jana\nfrom=\"*\" ssh-ed25519 {PETR} petr\n")
    path.chmod(0o600)

    def remove() -> dict[str, str]:
        command = accounts.build_remove_command(PETR, [(me, str(tmp_path))])
        done = _shell(command)
        return accounts.parse_remove_output(done.stdout)

    first = remove()
    assert first == {me: "removed"}
    assert path.read_text() == f"# mine\nssh-ed25519 {JANA} jana\n"
    assert path.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["authorized_keys"]
    again = remove()
    assert again == {me: "not_there"}


def test_only_a_key_an_account_and_a_path_reach_the_shell() -> None:
    for blob, user, home in (
        ("$(id)", "root", "/root"), (JANA, "a;b", "/root"), (JANA, "-x", "/root"),
        (JANA, "root", "root"), (JANA, "root", "/a\nb"),
    ):
        with pytest.raises(ValueError):
            accounts.build_remove_command(blob, [(user, home)])


@pytest.fixture(autouse=True)
def _tasks_use_the_test_database(monkeypatch: pytest.MonkeyPatch, db_session_factory: Any) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)


# --- Storing and telling -----------------------------------------------------


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[NotificationEventType, dict[str, Any]]]:
    found: list[tuple[NotificationEventType, dict[str, Any]]] = []

    async def fake(_db: Any, event: NotificationEventType, **kwargs: Any) -> None:
        found.append((event, kwargs["context"]))

    monkeypatch.setattr(machine_access, "notify", fake)
    monkeypatch.setattr(config_drift, "notify", fake)
    return found


async def _machine(db: Any, name: str = "web1", **fields: Any) -> Machine:
    machine = Machine(
        name=name, ip_address="192.0.2.10", port=22, username="debcontrol",
        auth_method=AuthMethod.SSH_KEY, host_key_fingerprint="SHA256:x", is_reachable=True, **fields
    )
    db.add(machine)
    if await db.get(SSHIdentity, SINGLETON_ID) is None:
        db.add(
            SSHIdentity(id=SINGLETON_ID, public_key="x", private_key_encrypted=b"x",
                        fingerprint=OWN_FP)
        )
    await db.commit()
    return machine


async def test_only_a_login_from_a_new_address_is_told(db_session_factory: Any, sent: Any) -> None:
    async with db_session_factory() as db:
        machine = await _machine(db)
        own = _accepted(NOW, "10.0.0.5", "debcontrol", OWN_FP)
        first = [_accepted(NOW - timedelta(hours=1), "203.0.113.9"), own]
        await machine_access.record(db, machine, _output(sshd=first), NOW)
        assert sent == []

        later = NOW + timedelta(minutes=10)
        lines = [
            *first,
            _accepted(later, "203.0.113.9"),
            _accepted(later, "198.51.100.7", "root"),
            # debcontrol's account and address, but somebody else's key.
            _accepted(later, "10.0.0.5", "debcontrol", JANA_FP),
        ]
        await machine_access.record(db, machine, _output(sshd=lines, now=later), later)

        assert [event for event, _context in sent] == [NotificationEventType.LOGIN_NEW_ADDRESS]
        assert sent[0][1]["addresses"] == "198.51.100.7, 10.0.0.5"
        rows = (await db.scalars(select(SshLogin).order_by(SshLogin.at, SshLogin.id))).all()
        assert [(r.address, r.new_address) for r in rows] == [
            ("203.0.113.9", False), ("203.0.113.9", False),
            ("198.51.100.7", True), ("10.0.0.5", True),
        ]


async def test_failed_attempts_add_up_per_day(db_session_factory: Any, sent: Any) -> None:
    async with db_session_factory() as db:
        machine = await _machine(db)
        for minute in (0, 10):
            when = NOW + timedelta(minutes=minute)
            lines = [_at(when, "Failed password for root from 198.51.100.1 port 1 ssh2")] * 2
            await machine_access.record(db, machine, _output(sshd=lines, now=when), when)

        row = (await db.scalars(select(SshFailedLogin))).one()
        assert (row.count, row.address, row.usernames) == (4, "198.51.100.1", ["root"])
        assert sent == []


async def test_a_key_that_came_or_went_is_a_change(db_session_factory: Any, sent: Any) -> None:
    async with db_session_factory() as db:
        machine = await _machine(db)
        await machine_access.record(db, machine, _output(), NOW)
        # Not being allowed to read it is not the key going away.
        await machine_access.record(db, machine, _output(keys=[], keys_readable=False), NOW)
        await machine_access.record(db, machine, _output(), NOW)
        assert sent == []

        both = [
            f"/home/jana/.ssh/authorized_keys:ssh-ed25519 {JANA} jana@pc",
            f"/home/petr/.ssh/authorized_keys:ssh-ed25519 {PETR} petr@pc",
        ]
        rules = ["petr ALL=(ALL) ALL", "%sudo ALL=(ALL:ALL) ALL"]
        await machine_access.record(db, machine, _output(keys=both, sudoers=rules), NOW)

        changes = (await db.scalars(select(MachineChange))).all()
        assert {c.field for c in changes} == {"ssh_keys", "sudo_rights"}
        assert [event for event, _context in sent] == [NotificationEventType.MACHINE_CONFIG_CHANGED]
        assert "petr: petr@pc" in sent[0][1]["details"]
        assert "petr (full)" in sent[0][1]["details"]


async def test_a_job_is_told_once_when_it_goes_wrong(db_session_factory: Any, sent: Any) -> None:
    good = "Id=late.service\nResult=success\nActiveState=inactive\n"
    bad = "Id=late.service\nResult=exit-code\nActiveState=failed\nExecMainStatus=1\n"
    timer = "\n".join(_TIMERS.splitlines()[-6:]).replace("2026-12-23 11", "2026-12-24 11")
    async with db_session_factory() as db:
        machine = await _machine(db)
        for units in (good, bad, bad):
            await machine_access.record(db, machine, _output(timer_lines=timer, units=units), NOW)

        assert [event for event, _context in sent] == [NotificationEventType.SCHEDULED_JOB_PROBLEM]
        assert sent[0][1]["jobs"] == "late.timer"


# --- Tasks -------------------------------------------------------------------


async def test_the_sweep_follows_the_setting(
    db_session_factory: Any, client: Any, celery_calls: Any
) -> None:
    async with db_session_factory() as db:
        await _machine(db)
    assert await access_tasks._read_all_machine_access() == 1
    response = await client.patch(
        "/api/v1/settings", json={"access_checks_enabled": False, "ssh_login_retention_days": 5},
        headers=await _api_token(client),
    )
    assert response.status_code == 200
    assert await access_tasks._read_all_machine_access() == 0

    async with db_session_factory() as db:
        machine = (await db.scalars(select(Machine))).one()
        old = datetime.now(UTC) - timedelta(days=6)
        db.add(SshLogin(machine_id=machine.id, at=old, username="a", address="::1", network="::1",
                        method="password"))
        await db.commit()
    assert await access_tasks._purge_old_logins() == 1


async def _with_key(db: Any, name: str, blob: str = JANA) -> Machine:
    machine = await _machine(db, name)
    keys = [f"/home/jana/.ssh/authorized_keys:ssh-ed25519 {blob} jana@pc"]
    await machine_access.record(db, machine, _output(keys=keys), NOW)
    return machine


async def test_a_key_is_removed_from_every_machine(
    db_session_factory: Any, client: Any, monkeypatch: pytest.MonkeyPatch, sent: Any
) -> None:
    async with db_session_factory() as db:
        machines = [await _with_key(db, "web1"), await _with_key(db, "web2")]
        fingerprint = (await db.scalars(select(MachineAccess))).first().accounts[1]["keys"][0][
            "fingerprint"
        ]
    headers = await _api_token(client)
    body = {"fingerprint": fingerprint}
    response = await client.post("/api/v1/security/ssh-keys/remove", json=body, headers=headers)
    assert response.status_code == 202
    ids = response.json()["removals"]
    assert len(ids) == 2

    outputs = {"web1": "@@KEY@@ jana 0", "web2": "@@KEY@@ jana 4"}

    async def run(machine: Machine, _secret: Any, command: str, *_args: Any) -> CommandResult:
        assert JANA in command
        return CommandResult(0, outputs[machine.name])

    async def secret(*_args: Any) -> str:
        return ""

    monkeypatch.setattr(access_tasks, "run_command", run)
    monkeypatch.setattr(access_tasks, "resolve_machine_credential", secret)
    assert sorted([await access_tasks._remove_ssh_key(i) for i in ids]) == ["no_access", "removed"]
    # Done is done: the task delivered twice does nothing more.
    assert await access_tasks._remove_ssh_key(ids[0]) == "skipped"

    listed = (await client.get("/api/v1/security/ssh-keys/removals", headers=headers)).json()
    assert {row["machine_name"]: row["status"] for row in listed} == {
        "web1": "removed", "web2": "no_access"
    }
    page = await client.get("/security/access/key", params={"fp": fingerprint})
    assert page.status_code == 200 and "web2" in page.text
    async with db_session_factory() as db:
        entry = (await db.scalars(
            select(AuditLogEntry).where(AuditLogEntry.action == "ssh_key.remove")
        )).one()
        assert sorted(entry.details["machine_ids"]) == sorted(str(m.id) for m in machines)


async def test_debcontrols_own_key_stays(db_session_factory: Any, client: Any, sent: Any) -> None:
    async with db_session_factory() as db:
        machine = await _with_key(db, "web1")
        key = accounts.parse_key(f"ssh-ed25519 {JANA}")
        assert key is not None
        fingerprint = key.fingerprint
        (await db.get(SSHIdentity, SINGLETON_ID)).pending_fingerprint = fingerprint
        waiting = SshKeyRemoval(fingerprint=fingerprint, machine_id=machine.id, requested_by="x")
        db.add(waiting)
        await db.commit()
        removal_id = str(waiting.id)

    headers = await _api_token(client)
    response = await client.post(
        "/api/v1/security/ssh-keys/remove", json={"fingerprint": fingerprint}, headers=headers
    )
    assert response.status_code == 409
    assert await access_tasks._remove_ssh_key(removal_id) == "protected"


# --- Pages -------------------------------------------------------------------


async def test_pages_and_api_show_the_reading(
    db_session_factory: Any, client: Any, login_as: Any, sent: Any
) -> None:
    cron = ["/etc/cron.d/x:0 11 * * * root /opt/dump --password=secret"]
    async with db_session_factory() as db:
        machine = await _machine(db)
        now = datetime.now(UTC)
        await machine_access.record(
            db, machine,
            _output(sshd=[_accepted(now, "203.0.113.9"),
                          _at(now, "Failed password for root from 198.51.100.1 port 1 ssh2")],
                    now=now, timer_lines=_TIMERS, cron=cron, keys_readable=False),
            now,
        )
        machine_id = machine.id
    headers = await _api_token(client)

    for path, texts in {
        "/security/logins": ("203.0.113.9", "198.51.100.1"),
        "/security/logins?q=nobody%25": (),
        "/security/access": ("jana@pc", "web1"),
        "/health/jobs": ("backup.timer", "--password=secret"),
        "/health/jobs?state=problem": ("stopped.timer",),
        f"/machines/{machine_id}/security": ("203.0.113.9", "3 accounts, 1 keys"),
        f"/security/logins?machine={machine_id}": ("203.0.113.9",),
        "/security/logins?machine=rubbish&days=5": ("203.0.113.9",),
    }.items():
        page = await client.get(path)
        assert page.status_code == 200, path
        for text in texts:
            assert text in page.text, (path, text)
    for path in ("security/logins", "security/failed-logins", "security/accounts",
                 "security/ssh-keys", "scheduled-jobs"):
        answer = await client.get(f"/api/v1/{path}", headers=headers)
        assert answer.status_code == 200, path
        assert "web1" in answer.text, path
        assert JANA not in answer.text

    await login_as(client, permissions={Permission.MACHINE_VIEW})
    page = await client.get("/health/jobs")
    assert "dump" in page.text and "secret" not in page.text
    refused = await client.post("/security/access/key/remove", data={"fingerprint": "x"})
    assert refused.status_code == 403
