"""
NVD's request limit, shared by every NVD lookup in the process.

NVD allows 5 requests per rolling 30 seconds without an API key and 50 with
one (NVD_API_KEY). Going over returns HTTP 403/429 and the lookup fails, so
the finding is scored without NVD data. Instead, each request reserves a
slot here and waits for one when the window is full.

An upload must not wait minutes for NVD. It sets a deadline with
nvd_deadline(); a request that would only get a slot after the deadline
raises NvdBusy at once, and the upload completes that finding's NVD data in
the background afterwards (see app/main.py). The scheduled refresh sets no
deadline and simply waits.
"""

import asyncio
import contextvars
import os
import threading
import time
from collections import deque
from contextlib import contextmanager

WINDOW_SECONDS = 30.5

_slots: deque[float] = deque()
_guard = threading.Lock()
_deadline: contextvars.ContextVar[float | None] = contextvars.ContextVar("nvd_deadline", default=None)


class NvdBusy(Exception):
    """No NVD slot before the caller's deadline."""


def requests_per_window() -> int:
    return 50 if os.getenv("NVD_API_KEY", "").strip() else 5


@contextmanager
def nvd_deadline(seconds: float):
    """NVD lookups in this context give up (NvdBusy) rather than wait past `seconds` from now."""
    token = _deadline.set(time.monotonic() + seconds)
    try:
        yield
    finally:
        _deadline.reset(token)


async def acquire() -> None:
    """Wait for a free NVD request slot (or raise NvdBusy past the deadline)."""
    while True:
        with _guard:
            now = time.monotonic()
            while _slots and now - _slots[0] >= WINDOW_SECONDS:
                _slots.popleft()
            if len(_slots) < requests_per_window():
                _slots.append(now)
                return
            wait = _slots[0] + WINDOW_SECONDS - now
        deadline = _deadline.get()
        if deadline is not None and now + wait > deadline:
            raise NvdBusy(wait)
        await asyncio.sleep(min(wait, 5.0) + 0.05)


def throttled() -> None:
    """NVD answered 403/429: treat the window as full from now."""
    with _guard:
        now = time.monotonic()
        while len(_slots) < requests_per_window():
            _slots.append(now)
