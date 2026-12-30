# CLAUDE.md

debcontrol: a FastAPI + htmx web app that manages Debian, Ubuntu, Proxmox and similar machines over SSH:
facts, updates, monitoring, Docker, a browser terminal, scheduled actions, RBAC, an AI assistant and a
REST API that mirrors the web.

Python 3.15, SQLAlchemy 2.1 async, PostgreSQL, Celery + Redis, Jinja2 + htmx 4, Docker Compose only.

## Standing rules from the maintainer

- **Security, speed and efficiency come first**, in that order.
- **Merge a PR only after the maintainer has reviewed it**, unless they say otherwise for that PR. Open it, get CI green, answer
  comments, then stop and wait.
- **Use the skills available** (code review, security review, docs, design) for the work they cover.
- **Latest stable versions only.** Close a Dependabot PR that proposes an alpha, beta or rc, with a
  one-line comment saying why.
- **Ask when something is unclear** instead of guessing.
- **Pushing the wiki needs no approval.** The maintainer allows `git push` of the wiki from their own
  PC once the version it describes is released.

## Read first

The [wiki](https://github.com/sparkycz1/debcontrol/wiki) is the source of truth. Read the page before
changing what it describes:

- [Development](https://github.com/sparkycz1/debcontrol/wiki/Development): recipes for a page, permission,
  machine action, task, setting, audit entry. Follow the recipe.
- [Architecture](https://github.com/sparkycz1/debcontrol/wiki/Architecture): structure and security model.
- The page of the feature itself, listed in [Home](https://github.com/sparkycz1/debcontrol/wiki/Home).

## Commands

```bash
uv sync
uv run pytest -n auto                      # no Postgres, Redis or SSH needed
uv run pytest tests/test_x.py::test_name
uv run ruff check .
uv run mypy app alembic tests
uv run ty check
uv run alembic revision --autogenerate -m "..."   # then READ the generated file
uv run --group e2e pytest e2e              # every page in a real browser
uv run --group e2e python -m e2e.screenshots ../debcontrol.wiki/images
UV_PYTHON=3.14 uv run python -m fuzz.run <target> -max_total_time=60   # Linux only
uvx pip-audit --strict -r <(uv export --frozen --no-hashes --all-groups)
```

**Gate before a commit**, all clean: `ruff check .`, `mypy app alembic tests`, `pytest -n auto`,
`alembic heads` (exactly one), `ty check`. The app itself runs only in Docker.

**One PR per change, based on `main`.** A PR stacked on another one's branch lands there, and its
release goes missing.

**Every round bumps the version**: `APP_VERSION` in `app/core/version.py` and `version` in
`pyproject.toml` (patch for a fix, minor for a feature, major only when asked), then `uv lock`, all
in one commit. Without `uv lock` the Docker build fails for everyone.

## What the code does not tell you

- **One action, three callers, one code path.** A machine action lives in
  `app/services/machine_actions.py`; the button, the API and `app/scheduling/` call it.
- **The API mirrors the web**, with the same `Permission` and functions. The exceptions are in the docstring
  of `api_v1.py`; a new one needs a reason there.
- **Celery**: the work is `async def _do_thing` in `app/tasks/*_jobs.py`, wrapped by a one-line task; tests
  call the coroutine. A task's name is its address in the queue and never changes (older ones keep
  `app.tasks.jobs.<name>`). A new module goes into `include=` in `celery_app.py`.
- **Fork safety**: open sessions as `db_session.AsyncSessionLocal()` through the module. An imported name
  keeps the parent's pool, and no test catches it.
- **Regular read-only collectors** use `run_in_worker_loop`, `app.ssh.pool.machine_connection` and
  `with_root_shim`. Fan out one task per machine.
- **Waiting in a request**: `await task_answer(...)` for a task, `release_request_connection()` before any
  other long wait. Both give the database connection back.
- **Lists of machines** load with `without_details(...)`; a column left out raises when read. A new list page
  gets a budget in `tests/test_page_budgets.py`.
- **A new setting** needs an `id` and an entry in `app/services/settings_index.py`.
- **WebSockets skip the auth middleware.** Each handler calls `signed_in_user`, then checks the permission,
  before `accept()`; a long-lived one also runs `wait_for_access_end`.
- **Live updates carry only `{"kind": ...}`**; the page then runs its own checked fetch.
- **CSP and Trusted Types**: no inline scripts or styles, no CDN. Build nodes with `createElement` and
  `textContent`, or parse with `DOMParser`. htmx expressions (`hx-on`, `js:`, trigger filters) are off. A
  violation is silent on the server, so check in a browser (`e2e`).
- **CSS** uses `--color-*` variables; both themes come from them.
- **Outgoing HTTP** is `httpx2`; plain `httpx` only in `app/ai/providers.py`. Its logger stays silenced: URLs
  hold secrets.
- **`scripts/upgrade.sh` runs its old copy during an upgrade**: everything up to and including the `git pull`
  block stays byte for byte the same (a test checks the hash).
- **A new model** is imported in `app/db/models/__init__.py` and `alembic/env.py`, or autogenerate misses it.

## Shared with honeypot-shelf

The two apps look and work alike. Files in `shared-ui.json` are identical in both and hold nothing specific
to one app. Change them here, then `python scripts/sync_shared_ui.py --update` and `--to <honeypot-shelf
checkout>`, and open a PR there too.

## Checklist for every change

1. **API**: what the web can do, the API can too.
2. **Wiki**: its own repository (`https://github.com/sparkycz1/debcontrol.wiki.git`, checked out next to this
   one as `../debcontrol.wiki`). Short sentences and tables. Link pages without `.md`, repo files with a full
   `blob/main` URL. Retake a screenshot when its page changed.
3. **Translations**: every text through `t()`, with the key in every `app/i18n/locales/*.json`. Counts pass
   `count=` and have `.one` / `.few` / `.other`. Errors from forms and jobs are English where they arise and
   translated through `message.*`. Czech uses *vykání*. When a guard test fails, fix the locale file.
4. **Upgrade safety**: real installations update in place. A new column is nullable or has a server default; a
   renamed route, permission, setting or task keeps working. New defaults that affect existing installations
   are named in the release notes.
5. **Security**: CSRF and the exact `Permission` on web and API, secrets through `encrypt_secret` or hashed.
6. **Audit**: `app.audit.log_event(...)` once, after the commit, for each action by a person or schedule and
   each refusal; periodic sweeps stay out. A new code needs `audit.action_label.<code>`.
7. **Size**: the defaults fit 50 machines in 4 GB, and it must still work with thousands. Something that needs
   more memory changes the limits in `docker-compose.yml`, `.env.example` and the wiki's Host Requirements
   together.

A push to `main` that changes `app/core/version.py` is tagged and released by `release.yml`, with the
commit messages as release notes. So the version commit has a subject users understand and a body
listing **everything** that changed under short headings: features, changed behavior, moved pages,
fixes, API, migrations, upgrade notes. Keep that body in a squash merge, and check that the workflow
went green. A missed version: Actions → Release → Run workflow.

- **Pins**: Docker images by tag *and* digest, Actions by commit SHA with `# vX.Y.Z`. Vendored JS/CSS is
  copied verbatim from the npm tarball after checking `dist.integrity`.
- **CodeQL blocks a PR.** Usual catches: a regex with a nested quantifier, logging something named like a
  secret, an empty `except`. Fix the code instead of dismissing the alert.
