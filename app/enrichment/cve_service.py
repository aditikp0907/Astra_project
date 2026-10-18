import asyncio
import os
import time

import httpx

from app.domain.errors.models import AstraError, AstraErrorCode
from app.enrichment import nvd_limiter


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# A CVE's NVD record changes rarely; the same CVE appears in many findings
# and uploads. Cached per process so a large report asks NVD once per CVE.
CACHE_SECONDS = 12 * 3600
_cache: dict[str, tuple[float, dict]] = {}


def nvd_headers() -> dict[str, str]:
    """NVD_API_KEY raises NVD's limit from 5 to 50 requests per 30 seconds."""
    key = os.getenv("NVD_API_KEY", "").strip()
    return {"apiKey": key} if key else {}


async def get_cve(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()
    cached = _cache.get(cve_id)
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    # Findings assessed in parallel often share a CVE: one request for all.
    key = (id(asyncio.get_running_loop()), cve_id)
    task = _inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(_fetch_with_limit(cve_id))
        _inflight[key] = task
        task.add_done_callback(lambda _t: _inflight.pop(key, None))
    result = await asyncio.shield(task)
    _cache[cve_id] = (time.monotonic(), result)
    return result


_inflight: dict[tuple[int, str], asyncio.Future] = {}


async def _fetch_with_limit(cve_id: str) -> dict:
    """One NVD request within NVD's rate limit; one retry after a throttle."""
    for attempt in range(2):
        try:
            await nvd_limiter.acquire()
        except nvd_limiter.NvdBusy as busy:
            raise AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message="NVD is busy; its details are added in the background.",
                source="NVD",
                details={"cve_id": cve_id, "deferred": True, "wait_seconds": round(busy.args[0], 1)},
                retryable=True,
            ) from busy
        try:
            return await _fetch_cve(cve_id)
        except AstraError as error:
            if error.code != AstraErrorCode.RATE_LIMITED or attempt:
                raise
            nvd_limiter.throttled()
    raise AssertionError("unreachable")


async def _fetch_cve(cve_id: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                NVD_API_URL,
                params={"cveId": cve_id},
                headers=nvd_headers(),
            )

        if response.status_code == 404:
            raise AstraError(
                code=AstraErrorCode.NOT_FOUND,
                message=f"CVE not found: {cve_id}",
                source="NVD",
                details={"cve_id": cve_id},
            )

        if response.status_code in (403, 429):
            raise AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message="NVD rate limit reached.",
                source="NVD",
                details={"cve_id": cve_id},
                retryable=True,
            )

        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as exc:
            raise AstraError(
                code=AstraErrorCode.PARSE_ERROR,
                message="NVD returned invalid JSON.",
                source="NVD",
                details={"cve_id": cve_id},
            ) from exc

    except AstraError:
        raise

    except httpx.TimeoutException as exc:
        raise AstraError(
            code=AstraErrorCode.TIMEOUT,
            message="NVD request timed out.",
            source="NVD",
            details={"cve_id": cve_id},
            retryable=True,
        ) from exc

    except httpx.HTTPError as exc:
        raise AstraError(
            code=AstraErrorCode.SOURCE_UNAVAILABLE,
            message="NVD could not be reached.",
            source="NVD",
            details={"cve_id": cve_id, "error": str(exc)},
            retryable=True,
        ) from exc

    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        raise AstraError(
            code=AstraErrorCode.NOT_FOUND,
            message=f"CVE not found: {cve_id}",
            source="NVD",
            details={"cve_id": cve_id},
        )

    cve = vulnerabilities[0].get("cve", {})

    descriptions = cve.get("descriptions", [])

    description = next(
        (
            item["value"]
            for item in descriptions
            if item.get("lang") == "en"
        ),
        None,
    )

    weaknesses = []

    for weakness in cve.get("weaknesses", []):
        for description_item in weakness.get("description", []):
            value = description_item.get("value")

            if value and value.startswith("CWE-"):
                weaknesses.append(value)

    metrics = cve.get("metrics", {})

    cvss_score = None
    cvss_vector = None

    for metric_name in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):
        metrics_list = metrics.get(metric_name, [])

        if metrics_list:
            metric = metrics_list[0]
            cvss_data = metric.get("cvssData", {})

            cvss_score = cvss_data.get("baseScore")
            cvss_vector = cvss_data.get("vectorString")
            break

    return {
        "cve_id": cve.get("id"),
        "description": description,
        "fixed_versions": fixed_versions(cve),
        "cwe_ids": list(dict.fromkeys(weaknesses)),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "source_url": NVD_API_URL,
    }


def fixed_versions(cve: dict) -> list[dict]:
    """
    The first fixed version of each affected product, from NVD's
    configurations ("versionEndExcluding": affected up to, not including;
    "versionEndIncluding": affected up to and including, fix not named).
    [{"vendor", "product", "fixed_in", "affected_to", "affected_from"}]
    """
    found: dict[tuple, dict] = {}
    for configuration in cve.get("configurations", []) or []:
        for node in configuration.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                if not match.get("vulnerable"):
                    continue
                fixed = match.get("versionEndExcluding")
                upto = match.get("versionEndIncluding")
                if not fixed and not upto:
                    continue
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) < 5:
                    continue
                vendor, product = parts[3], parts[4]
                key = (vendor, product, fixed, upto)
                found.setdefault(
                    key,
                    {
                        "vendor": vendor,
                        "product": product,
                        "fixed_in": fixed,
                        # Only "affected up to and including": no fixed version named.
                        "affected_to": None if fixed else upto,
                        "affected_from": match.get("versionStartIncluding"),
                    },
                )
    return list(found.values())[:12]
