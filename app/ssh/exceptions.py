"""Exceptions for the SSH layer."""

from __future__ import annotations


class SSHConnectionError(Exception):
    """Generic SSH connection failure (network, auth, timeout, ...)."""


class HostKeyError(SSHConnectionError):
    """Base class for problems verifying the server's host key."""


class UnknownHostKeyError(HostKeyError):
    """The machine doesn't have a pinned (confirmed) SSH host key fingerprint yet."""


class HostKeyMismatchError(HostKeyError):
    """The server presented a different key than the one pinned — possible MITM."""

    def __init__(self, message: str, *, presented_fingerprint: str | None = None) -> None:
        super().__init__(message)
        # What the server showed instead — kept so the change can be
        # reported, and accepted by an operator who verified it.
        self.presented_fingerprint = presented_fingerprint


class CommandTimeoutError(SSHConnectionError):
    """A command on the machine did not finish within its time limit. The
    message names the section of the command's output it had reached, so
    "what hung" is visible (`describe_command_timeout`)."""

    def __init__(self, message: str, *, section: str | None = None) -> None:
        super().__init__(message)
        self.section = section


def describe_command_timeout(exc: BaseException) -> CommandTimeoutError:
    """An asyncssh `TimeoutError` as a `CommandTimeoutError` naming the last
    `===SECTION===` marker the command printed before it was stopped."""
    stdout = getattr(exc, "stdout", None) or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode(errors="replace")
    section = None
    for line in reversed(str(stdout).splitlines()):
        line = line.strip()
        if line.startswith("===") and line.endswith("===") and len(line) > 6:
            section = line.strip("=")[:64]
            break
    message = "The command on the machine did not finish in time"
    message += f" (it was at {section})." if section else " (no output yet)."
    return CommandTimeoutError(message, section=section)
