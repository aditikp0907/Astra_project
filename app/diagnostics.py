"""
Debug timings: how long each step of a slow operation took.

    with trace("upload", file="report.pdf"):
        with step("Read PDF text", pages=12):
            ...

Each traced operation (an upload, an intelligence refresh, server start-up)
records its steps with durations, nested steps included. The last
operations are kept in memory for GET /api/debug/timings, and any step
slower than ASTRA_SLOW_STEP_SECONDS (default 3) is logged as a warning, so
"the upload takes ages" becomes "the NVD lookup took 14 s".

Steps outside a trace cost almost nothing and are only logged when slow.
Nothing here changes what ASTRA computes.
"""

import contextvars
import logging
import os
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone

log = logging.getLogger("astra.timing")

MAX_RECENT = 40
MAX_STEPS = 3000  # per trace; a 400-finding report has about 2,500


def slow_step_seconds() -> float:
    try:
        return float(os.getenv("ASTRA_SLOW_STEP_SECONDS", "3"))
    except ValueError:
        return 3.0


class Trace:
    def __init__(self, name: str, **meta):
        self.name = name
        self.meta = {key: value for key, value in meta.items() if value is not None}
        self.started_at = datetime.now(timezone.utc)
        self._start = time.perf_counter()
        self.seconds: float | None = None
        self.steps: list[dict] = []
        self.truncated = False

    def add(self, label: str, started: float, seconds: float, depth: int, meta: dict, error: str | None) -> None:
        if len(self.steps) >= MAX_STEPS:
            self.truncated = True
            return
        entry = {
            "step": label,
            # Seconds after the operation began, so steps list top-down.
            "at": round(started - self._start, 3),
            "seconds": round(seconds, 3),
            "depth": depth,
            "slow": seconds >= slow_step_seconds(),
        }
        if meta:
            entry["meta"] = meta
        if error:
            entry["error"] = error
        self.steps.append(entry)

    def to_dict(self) -> dict:
        slowest = max(
            (s for s in self.steps if s["depth"] == 1), key=lambda s: s["seconds"], default=None
        )
        return {
            "name": self.name,
            "meta": self.meta,
            "started_at": self.started_at.isoformat(timespec="seconds"),
            "seconds": round(self.seconds if self.seconds is not None else time.perf_counter() - self._start, 3),
            "slowest_step": slowest["step"] if slowest else None,
            "steps": sorted(self.steps, key=lambda s: (s["at"], s["depth"])),
            "truncated": self.truncated,
        }


_current: contextvars.ContextVar[Trace | None] = contextvars.ContextVar("astra_trace", default=None)
# Nesting depth per task: findings assessed in parallel each nest their own steps.
_depth: contextvars.ContextVar[int] = contextvars.ContextVar("astra_step_depth", default=0)
_recent: deque[dict] = deque(maxlen=MAX_RECENT)
_startup: list[dict] = []


@contextmanager
def trace(name: str, **meta):
    """Time an operation and its steps; keep it in the recent list."""
    current = Trace(name, **meta)
    token = _current.set(current)
    depth_token = _depth.set(0)
    try:
        yield current
    finally:
        current.seconds = time.perf_counter() - current._start
        _depth.reset(depth_token)
        _current.reset(token)
        _recent.appendleft(current.to_dict())
        if current.seconds >= slow_step_seconds():
            summary = current.to_dict()
            log.warning(
                "slow operation %s took %.1fs; slowest step: %s",
                name,
                current.seconds,
                summary["slowest_step"],
            )


@contextmanager
def step(label: str, **meta):
    """Time one step; nested steps are indented under it."""
    current = _current.get()
    start = time.perf_counter()
    error = None
    depth = _depth.get() + 1
    token = _depth.set(depth)
    try:
        yield
    except Exception as exc:
        error = type(exc).__name__
        raise
    finally:
        seconds = time.perf_counter() - start
        _depth.reset(token)
        if current is not None:
            current.add(label, start, seconds, depth, {k: v for k, v in meta.items() if v is not None}, error)
        if seconds >= slow_step_seconds():
            log.warning("slow step %s took %.1fs %s", label, seconds, meta or "")


def record_startup(label: str, seconds: float) -> None:
    _startup.append({"step": label, "seconds": round(seconds, 3), "slow": seconds >= slow_step_seconds()})


@contextmanager
def startup_step(label: str):
    start = time.perf_counter()
    try:
        yield
    finally:
        record_startup(label, time.perf_counter() - start)


def snapshot() -> dict:
    return {
        "slow_step_seconds": slow_step_seconds(),
        "startup": list(_startup),
        "startup_seconds": round(sum(item["seconds"] for item in _startup), 3),
        "recent": list(_recent),
    }
