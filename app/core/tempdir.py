"""Big temporary files on the data volume, not in the container's small
in-memory /tmp (docker-compose.yml runs the app containers read-only with
a 64 MB tmpfs /tmp).

Compose sets `TMPDIR=/app/data/tmp`; Python's `tempfile` only uses it once
the directory exists, falling back to /tmp until then. `ensure()` creates
it, at the start of the web app and of each Celery process. Outside
Docker (no `TMPDIR` pointing into the data volume) it does nothing.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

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
    # tempfile caches its choice on first use; make sure it is this one.
    tempfile.tempdir = None
