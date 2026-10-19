"""
CERT-In vulnerability notes (Indian Computer Emergency Response Team).

CERT-In publishes a Vulnerability Note for important vulnerabilities
(CIVN-YYYY-NNNN): a severity rating, the affected software, the CVE IDs,
the fix, and, when it applies, a statement such as "CVE-2026-85046 is being
actively exploited in the wild". ASTRA uses those notes next to CISA's
Known Exploited Vulnerabilities list:

- a finding's CVE is matched to the CERT-In notes that name it;
- a CVE CERT-In says is actively exploited counts as exploitation in the
  wild (evidence of real attacks, like a CISA KEV listing);
- the note number, severity and link are shown with the finding.

CERT-In offers no machine-readable feed, so ASTRA reads the public note
pages, a few at a time, and keeps them in a local cache
(data/knowledge/certin_notes.json). Notes are numbered in order, so after
the first sync only new notes are fetched. The sync runs in the background
(at start-up and with the daily refresh) and never delays an upload.
"""

from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

log = logging.getLogger("astra.certin")

BASE = "https://www.cert-in.org.in/s2cMainServlet"
NOTE_URL = BASE + "?pageid=PUBVLNOTES01&VLCODE={code}"
YEAR_URL = BASE + "?pageid=VLNLIST02&year={year}"
CACHE = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "certin_notes.json"
YEARS_BACK = int(os.getenv("ASTRA_CERTIN_YEARS", "3") or 3)
CONCURRENCY = 3
HEADERS = {"User-Agent": "ASTRA vulnerability prioritisation (research; caches notes locally)"}

_lock = threading.Lock()
_state: dict = {"notes": {}, "by_cve": {}, "synced_at": None, "loaded": False, "running": False, "error": None}

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_EXPLOITED = re.compile(
    r"(?:exploited in the wild|being (?:actively )?exploited|actively exploited|exploitation in the wild)",
    re.IGNORECASE,
)


def enabled() -> bool:
    return os.getenv("ASTRA_CERTIN", "on").strip().lower() not in ("0", "off", "false", "no")


# ============================================================
# Parsing
# ============================================================

def _text(page: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page))).strip()


def parse_note(code: str, page: str) -> dict | None:
    """One note's facts from its page; None for a missing note."""
    text = _text(page)
    start = text.find(code)
    if start < 0:
        return None
    body = text[start:]
    title = re.match(rf"{re.escape(code)}\s+(.+?)\s+Original Issue Date", body)
    date = re.search(r"Original Issue Date:\s*([A-Za-z]+ \d{1,2}, \d{4})", body)
    severity = re.search(r"Severity Rating:\s*(CRITICAL|HIGH|MEDIUM|LOW)", body, re.IGNORECASE)
    cve_part = body[body.find("CVE Name"):] if "CVE Name" in body else body
    cves = list(dict.fromkeys(_CVE.findall(cve_part) or _CVE.findall(body)))

    # "Note: CVE-X is being actively exploited" names the CVE; "This
    # vulnerability is being actively exploited" applies to all of the note.
    exploited: list[str] = []
    for sentence in re.split(r"(?<=[.!])\s+|\bNote\s*[:\-]", body, flags=re.IGNORECASE):
        if _EXPLOITED.search(sentence):
            named = _CVE.findall(sentence)
            exploited.extend(named or cves)
    solution = re.search(r"Solution\s+(.{0,300}?)(?:\s+Vendor Information|\s+References|$)", body)
    return {
        "code": code,
        "title": title.group(1).strip()[:200] if title else None,
        "date": _iso(date.group(1)) if date else None,
        "severity": severity.group(1).upper() if severity else None,
        "cves": cves[:200],
        "exploited_cves": list(dict.fromkeys(exploited)),
        "solution": solution.group(1).strip() if solution else None,
        "url": NOTE_URL.format(code=code),
    }


def _iso(value: str) -> str | None:
    try:
        return datetime.strptime(value, "%B %d, %Y").date().isoformat()
    except ValueError:
        return None


# ============================================================
# Cache and lookup
# ============================================================

def _load() -> None:
    if _state["loaded"]:
        return
    with _lock:
        if _state["loaded"]:
            return
        try:
            data = json.loads(CACHE.read_text(encoding="utf-8"))
            _state["notes"] = data.get("notes", {})
            _state["synced_at"] = data.get("synced_at")
        except (OSError, ValueError):
            pass
        _reindex()
        _state["loaded"] = True


def _reindex() -> None:
    by_cve: dict[str, list[str]] = {}
    for code, note in _state["notes"].items():
        if not note:
            continue
        for cve in note.get("cves", []):
            by_cve.setdefault(cve, []).append(code)
    _state["by_cve"] = by_cve


def _save() -> None:
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CACHE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"synced_at": _state["synced_at"], "notes": _state["notes"]}), encoding="utf-8")
    tmp.replace(CACHE)


def lookup(cve_id: str | None) -> dict | None:
    """
    The CERT-In view of a CVE: the most relevant note (one that reports
    active exploitation first, then the highest severity, then the newest),
    whether CERT-In reports it exploited, and all note numbers.
    """
    if not cve_id or not enabled():
        return None
    _load()
    cve = cve_id.strip().upper()
    codes = _state["by_cve"].get(cve, [])
    if not codes:
        return None
    notes = [_state["notes"][code] for code in codes if _state["notes"].get(code)]
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    notes.sort(key=lambda n: (cve not in n["exploited_cves"], rank.get(n.get("severity") or "", 4), n.get("date") or ""), reverse=False)
    best = notes[0]
    return {
        "code": best["code"],
        "title": best.get("title"),
        "date": best.get("date"),
        "severity": best.get("severity"),
        "exploited": any(cve in n["exploited_cves"] for n in notes),
        "url": best["url"],
        "solution": best.get("solution"),
        "notes": [n["code"] for n in notes][:10],
    }


def status() -> dict:
    _load()
    return {
        "enabled": enabled(),
        "notes": sum(1 for n in _state["notes"].values() if n),
        "cves": len(_state["by_cve"]),
        "synced_at": _state["synced_at"],
        "running": _state["running"],
        "error": _state["error"],
    }


# ============================================================
# Sync
# ============================================================

async def sync(years_back: int = YEARS_BACK) -> dict:
    """Fetch CERT-In notes not yet in the cache, for this year and the years before."""
    if not enabled():
        return status()
    _load()
    if _state["running"]:
        return status()
    _state["running"] = True
    _state["error"] = None
    fetched = 0
    try:
        async with httpx.AsyncClient(timeout=45, follow_redirects=True, headers=HEADERS) as client:
            this_year = datetime.now(timezone.utc).year
            wanted: list[str] = []
            for year in range(this_year, this_year - years_back, -1):
                latest = await _latest_number(client, year)
                for number in range(1, latest + 1):
                    code = f"CIVN-{year}-{number:04d}"
                    # Missing notes are re-checked only for the current year.
                    if code not in _state["notes"] or (_state["notes"][code] is None and year == this_year):
                        wanted.append(code)
            semaphore = asyncio.Semaphore(CONCURRENCY)

            async def fetch(code: str) -> None:
                nonlocal fetched
                async with semaphore:
                    try:
                        response = await client.get(NOTE_URL.format(code=code))
                        response.raise_for_status()
                        _state["notes"][code] = parse_note(code, response.text)
                        fetched += 1
                    except httpx.HTTPError as error:
                        log.info("CERT-In note %s not fetched: %s", code, error)
                    await asyncio.sleep(0.2)  # be polite to a public site

            for start in range(0, len(wanted), 60):
                await asyncio.gather(*(fetch(code) for code in wanted[start:start + 60]))
                with _lock:
                    _reindex()
                    _save()
        _state["synced_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with _lock:
            _reindex()
            _save()
        log.info("CERT-In sync: %s new notes, %s CVEs indexed", fetched, len(_state["by_cve"]))
    except Exception as error:  # the site is down or changed: keep the cache
        _state["error"] = f"{type(error).__name__}: {error}"[:300]
        log.warning("CERT-In sync failed: %s", _state["error"])
    finally:
        _state["running"] = False
    return {**status(), "fetched": fetched}


async def _latest_number(client: httpx.AsyncClient, year: int) -> int:
    """The highest note number CERT-In lists for a year."""
    response = await client.get(YEAR_URL.format(year=year))
    response.raise_for_status()
    numbers = [int(n) for n in re.findall(rf"CIVN-{year}-(\d{{3,4}})", response.text)]
    return max(numbers) if numbers else 0


def sync_in_background(max_age_hours: float = 20) -> None:
    """Start a sync in a background thread if the cache is older than max_age_hours."""
    if not enabled():
        return
    _load()
    synced = _state["synced_at"]
    if synced:
        try:
            age = time.time() - datetime.fromisoformat(synced).timestamp()
            if age < max_age_hours * 3600:
                return
        except ValueError:
            pass
    threading.Thread(target=lambda: asyncio.run(sync()), name="certin-sync", daemon=True).start()


async def sync_if_stale(max_age_hours: float = 20) -> dict | None:
    """Sync now (awaited) if the cache is older than max_age_hours."""
    if not enabled():
        return None
    _load()
    synced = _state["synced_at"]
    if synced:
        try:
            if time.time() - datetime.fromisoformat(synced).timestamp() < max_age_hours * 3600:
                return None
        except ValueError:
            pass
    return await sync()
