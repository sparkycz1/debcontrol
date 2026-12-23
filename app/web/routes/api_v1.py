"""REST API for machines, machine groups, and bulk/fleet-wide actions — for
external scripts/monitoring, authenticated with a per-user API token
(`app.auth.dependencies.require_api_permission`), not a browser session.

Lives under `/api/`, already on `app.auth.middleware`'s public-prefix
allowlist — same reasoning as `POST /api/inform`: a machine-to-machine
surface with its own bearer-token authentication, not a cookie-based one.

Every mutating/action endpoint here calls into the exact same service
functions the equivalent web route uses (`app.services.machine_actions`,
`app.ssh.updates`, ...) and requires the exact same `Permission` the web
route does — this is a second door into the same house, not a looser one.
Destructive actions that the web UI gates behind a typed confirmation
phrase require an explicit `confirm` field here instead (see each route's
docstring).

The routes themselves are in one module per area, put together below:
`api_v1_machines.py`, `api_v1_machine_inventory.py`, `api_v1_machine_ssh.py`,
`api_v1_machine_proxmox.py`, `api_v1_machine_logs.py`,
`api_v1_machine_power.py`, `api_v1_updates.py`, `api_v1_bulk.py`,
`api_v1_groups.py`, `api_v1_security.py` and `api_v1_status_page.py`. What
they share is in `api_v1_common.py`.

What's deliberately still web-UI-only, and why: SSH key rotation
(`/settings/ssh-key/...`), LDAP/OIDC configuration, syslog forwarding,
the AI assistant's provider credentials and the whole-application restore
(`api_v1_backup.py` only makes the backup) are excluded for the reasons given
in wiki/Architecture's "The REST API: read and write, mirroring the web
UI" section — each one is either a secret/credential surface or carries a
lock-out/blast-radius risk that's meant to be handled deliberately, by a
human, not scriptable. (Notifications, endpoint checks, and the
operational part of Settings have their own routers —
`api_v1_notifications.py`, `api_v1_checks.py`, `api_v1_settings.py`; the
machine's Docker tab has `api_v1_docker.py` (adopting projects, a
container to a stack and drift in `api_v1_docker_adopt.py`), Docker across
the fleet `api_v1_docker_fleet.py` (containers) and `api_v1_docker_fleet_lists.py`
(stacks, images, volumes, networks, backups, hosts, jobs, clean-up,
refresh), `api_v1_docker_vulnerabilities.py` and
`api_v1_docker_shared.py` (registry logins, shared variables), Docker →
Settings `api_v1_docker_settings.py`; a machine's live cards, network
interfaces, top processes (and signalling one) and the connectivity test
`api_v1_machines_live.py`.)
The interactive SSH terminal (and the Docker tab's shell inside a
container, which runs over the same WebSocket terminal)
(`app/web/routes/terminal_ws.py`, and likewise the Logs tab's live-follow
stream in `logs_ws.py`) and the AI assistant's chat
(`app/web/routes/ai.py`) are excluded for a different reason: both are
inherently interactive, browser-only features (a live WebSocket relaying
keystrokes to a PTY and a real terminal emulator's output back; a
conversational back-and-forth where every proposed action needs an
explicit human confirmation click) with no meaningful "REST" shape to
expose — there's nothing here for a script to call that would do anything
useful without a human driving it. The same goes for the account's AI
command mode (My account → AI assistant, `POST /ai/command-mode`): "allow"
lets the assistant's shell commands run without a Confirm, so a stolen
token must not be able to switch it on; `GET /api/v1/account` reports it
read-only. Impersonate (`/users/{id}/impersonate`,
`app/web/routes/impersonation.py`) is excluded for the same reason as the
terminal/AI chat: it swaps the browser's own session cookie for another
one, a concept that doesn't translate to a stateless bearer-token API call
at all — an API token already scopes to one fixed account (see
`app.auth.api_tokens`) by design. `POST /{id}/run-onboarding-with-
credential` (a *fresh*, one-time password submitted through the "Fix it"
flow, not the machine's stored credential) is excluded for the same
secret-handling reason as SSH key rotation; `POST /{id}/run-onboarding`
(using the credential already on file) has an API equivalent below. CSV
bulk import of pending machines is excluded too — a script importing
machines already has `POST /machines` (or `POST /api/inform` for genuine
self-registration) and doesn't need a CSV-parsing endpoint of its own.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.web.routes import (
    api_v1_bulk,
    api_v1_groups,
    api_v1_machine_inventory,
    api_v1_machine_logs,
    api_v1_machine_power,
    api_v1_machine_proxmox,
    api_v1_machine_ssh,
    api_v1_machines,
    api_v1_security,
    api_v1_status_page,
    api_v1_updates,
)

router = APIRouter()

# The order matters: Starlette takes the first route that matches, so
# `/machines/bulk/...` and `/machines/security-updates` have to come before
# the routes with `{machine_id}` in the same place.
for _part in (
    api_v1_bulk,
    api_v1_updates,
    api_v1_machines,
    api_v1_machine_inventory,
    api_v1_machine_ssh,
    api_v1_machine_proxmox,
    api_v1_machine_logs,
    api_v1_machine_power,
    api_v1_groups,
    api_v1_security,
    api_v1_status_page,
):
    router.include_router(_part.router)
