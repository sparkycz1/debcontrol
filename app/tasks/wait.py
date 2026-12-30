"""Waiting, inside a web request, for a Celery task's answer.

A button like "Check now" starts a task and waits for its answer so that the
page can show it. Two things must not be held while it waits — an
unreachable machine makes that a minute or more:

- **The request's database connection.** The web process has
  `DB_POOL_SIZE + DB_MAX_OVERFLOW` of them (30 by default); a few open tabs
  asking machines that are switched off used to take them all, and every
  other page then waited for its turn. `release_request_connection`
  (`app.db.session`) gives it back; the next query takes a new one.
- **A thread of asyncio's shared pool**, which has only `CPUs + 4` threads
  and also hashes passwords and reads files. These waits get their own.
"""

from __future__ import annotations

import asyncio
import contextlib
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.db.session import release_request_connection

# Threads that only sleep on a Redis answer, created as they are needed.
_MAX_WAITING = 64
_waiting = ThreadPoolExecutor(max_workers=_MAX_WAITING, thread_name_prefix="task-wait")


def _get_and_forget(async_result: Any, timeout: float) -> Any:
    answer = async_result.get(timeout=timeout)
    # An answer can be a 50 MB file, and Redis would keep it for an hour.
    # If this fails, it expires by itself (`result_expires`).
    with contextlib.suppress(Exception):
        async_result.forget()
    return answer


async def task_answer(
    async_result: Any,
    *,
    timeout: float,  # noqa: ASYNC109 - Celery's result timeout, not a deadline here
) -> Any:
    """`async_result.get(timeout=...)` without blocking anything else.

    Raises what `get` raises: `celery.exceptions.TimeoutError`, or the
    task's own exception. The answer can be read only once.
    """
    await release_request_connection()
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_waiting, _get_and_forget, async_result, timeout)
