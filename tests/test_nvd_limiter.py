"""NVD's request limit: wait for a slot, or defer an upload's lookup past its budget."""

import asyncio

import pytest

from app.enrichment import nvd_limiter


@pytest.fixture(autouse=True)
def empty_window(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    nvd_limiter._slots.clear()
    yield
    nvd_limiter._slots.clear()


def test_five_requests_per_window_without_key():
    async def run():
        for _ in range(5):
            await nvd_limiter.acquire()
        with nvd_limiter.nvd_deadline(1.0):
            with pytest.raises(nvd_limiter.NvdBusy):
                await nvd_limiter.acquire()

    asyncio.run(run())


def test_api_key_raises_the_limit(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "test-key")

    async def run():
        with nvd_limiter.nvd_deadline(0.0):
            for _ in range(50):
                await nvd_limiter.acquire()

    asyncio.run(run())


def test_throttle_fills_the_window():
    nvd_limiter.throttled()

    async def run():
        with nvd_limiter.nvd_deadline(0.5):
            with pytest.raises(nvd_limiter.NvdBusy):
                await nvd_limiter.acquire()

    asyncio.run(run())
