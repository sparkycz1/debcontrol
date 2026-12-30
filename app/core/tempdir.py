"""Big temporary files on the data volume, not in the container's small
in-memory /tmp (docker-compose.yml runs the app containers read-only with
a 64 MB tmpfs /tmp).

Compose sets `TMPDIR=/app/data/tmp`; Python's `tempfile` only uses it once
the directory exists, falling back to /tmp until then. `ensure()` creates
it, at the start of the web app and of each Celery process, and removes
what a killed process left there more than a day ago. Outside
Docker (no `TMPDIR` pointing into the data volume) it does nothing.
"""

from __future__ import annotations

import logging
import os
import tempfile
import time
from pathlib import Path

# Every named temporary file starts with this, or it is never cleaned up.
PREFIX = "debcontrol-"
_LEFTOVER_AFTER_SECONDS = 24 * 60 * 60

logger = logging.getLogger(__name__)


def ensure() -> None:
    target = os.environ.get("TMPDIR")
    if not target:
        return
    try:
        Path(target).mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        logger.warning("Temporary directory %s is not writable; using /tmp", target)
        return
    _remove_leftovers(Path(target))
    # tempfile caches its choice on first use; make sure it is this one.
    tempfile.tempdir = None


def _remove_leftovers(directory: Path) -> None:
    # Only this app's own files: outside Docker, TMPDIR is everybody's.
    oldest = time.time() - _LEFTOVER_AFTER_SECONDS
    for entry in directory.glob(f"{PREFIX}*"):
        try:
            if entry.is_file() and entry.stat().st_mtime < oldest:
                entry.unlink()
        except OSError as exc:  # another process may have just removed it
            logger.debug("Could not remove temporary file %s: %s", entry, exc)
