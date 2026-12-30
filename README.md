<p align="center">
  <img src="app/web/static/img/favicon.svg" alt="" width="88">
</p>

<h1 align="center">debcontrol</h1>

<p align="center">
  <b>Your Debian, Ubuntu and Proxmox machines in one browser tab.</b><br>
  Updates with rollback, monitoring, Docker, security audits and a terminal. No agents, just SSH.
</p>

<p align="center">
  <a href="https://github.com/sparkycz1/debcontrol/releases/latest"><img src="https://img.shields.io/github/v/release/sparkycz1/debcontrol?color=c8102e" alt="Latest release"></a>
  <a href="https://github.com/sparkycz1/debcontrol/actions/workflows/ci.yml"><img src="https://github.com/sparkycz1/debcontrol/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/sparkycz1/debcontrol/actions/workflows/codeql.yml"><img src="https://github.com/sparkycz1/debcontrol/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sparkycz1/debcontrol"><img src="https://api.securityscorecards.dev/projects/github.com/sparkycz1/debcontrol/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="License"></a>
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="https://github.com/sparkycz1/debcontrol/wiki"><b>Documentation</b></a> ·
  <a href="https://github.com/sparkycz1/debcontrol/wiki/REST-API"><b>REST API</b></a> ·
  <a href="https://github.com/sparkycz1/debcontrol/releases"><b>Releases</b></a>
</p>

![Dashboard: what needs attention, with the button that solves it](https://raw.githubusercontent.com/wiki/sparkycz1/debcontrol/images/dashboard.png)

## What it does

- **Updates you can undo.** Preview what apt will do, update one machine or a
  group, roll back afterwards. Security updates are listed with their CVEs.
- **One list of problems.** *Needs attention* shows every problem with the
  button that solves it.
- **Monitoring.** CPU, memory, disks, network, temperatures, GPUs and power,
  with history. Warns before a disk fills up or fails.
- **Docker.** Container updates that restore the old one on failure, image
  scans, Compose stacks, volume backups.
- **Security.** Lynis audits with a fix for each finding, SSH logins,
  accounts, firewalls and Fail2Ban across all machines.
- **Proxmox.** Guests, backups, snapshots, ZFS, Backup Server, Mail Gateway.
- **Everyday tools.** Browser terminal, log search, scheduled tasks,
  configuration backups, uptime checks with a public status page.
- **Notifications** by email, webhook and eight chat services, and an
  optional **AI assistant** that proposes commands for you to confirm.
- **For a team.** Roles, access per machine group, LDAP, OIDC, TOTP and
  passkeys, a tamper-evident audit log, and a REST API. English and Czech.

| | |
|---|---|
| ![Machine list](https://raw.githubusercontent.com/wiki/sparkycz1/debcontrol/images/machines.png) | ![One machine](https://raw.githubusercontent.com/wiki/sparkycz1/debcontrol/images/machine-overview.png) |
| **Machines**: status, updates, load | **One machine**: live numbers and health |
| ![Monitoring](https://raw.githubusercontent.com/wiki/sparkycz1/debcontrol/images/monitoring.png) | ![Light theme](https://raw.githubusercontent.com/wiki/sparkycz1/debcontrol/images/dashboard-light.png) |
| **Monitoring**: drag to zoom | **Light theme**, or whatever your system uses |

## Quick start

You need Linux with Docker and Compose 2.23.1 or newer.

```bash
git clone https://github.com/sparkycz1/debcontrol.git
cd debcontrol
python3 scripts/setup.py
```

The script asks a few questions, creates the secrets and the first
administrator, and starts everything. Open `http://<host>:8080` and add your
first machine: it needs one SSH key and a scoped `sudoers` line.

> [!WARNING]
> The app speaks plain HTTP. Put TLS in front of it: the bundled
> [Caddy](https://github.com/sparkycz1/debcontrol/wiki/Reverse-Proxy-Caddy), or your own
> [nginx](https://github.com/sparkycz1/debcontrol/wiki/Reverse-Proxy-Nginx) or
> [Traefik](https://github.com/sparkycz1/debcontrol/wiki/Reverse-Proxy-Traefik).

The defaults suit about 50 machines. For more, see
[Host Requirements](https://github.com/sparkycz1/debcontrol/wiki/Host-Requirements).
Update later with `./scripts/upgrade.sh`, or in **Settings → Update**.

## Documentation

- [Installation](https://github.com/sparkycz1/debcontrol/wiki/Installation): setup by hand, choice of database, every setting, backups
- [Machine Requirements](https://github.com/sparkycz1/debcontrol/wiki/Machine-Requirements): supported systems, what a managed machine needs
- [REST API](https://github.com/sparkycz1/debcontrol/wiki/REST-API): everything the web can do, from a script
- [Everything else](https://github.com/sparkycz1/debcontrol/wiki), feature by feature

## Security, contributing, license

Report a vulnerability privately, see [SECURITY.md](.github/SECURITY.md).
Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).
debcontrol started as a tool for my own homelab, and much of it was written
with AI assistance.

[PolyForm Noncommercial 1.0.0](LICENSE): free for noncommercial use.
Commercial use needs a separate agreement.
