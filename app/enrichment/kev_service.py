import time
from datetime import datetime, timezone

import httpx

from app.domain.errors.models import AstraError, AstraErrorCode


KEV_API_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


# The catalogue is one ~1.5 MB file; fetch it once per hour, not per CVE.
CACHE_SECONDS = 3600
_cache: dict = {"fetched_at": 0.0, "catalog": None}


async def fetch_kev_catalog() -> dict:
    """
    The CISA KEV catalogue indexed by CVE, cached for CACHE_SECONDS.

    Returns {"catalog_version", "date_released", "retrieved_at", "by_cve"}.
    Raises AstraError when CISA cannot be reached and nothing is cached.
    """
    now = time.monotonic()
    cached = _cache["catalog"]
    if cached is not None and now - _cache["fetched_at"] < CACHE_SECONDS:
        return cached

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(KEV_API_URL)

        if response.status_code == 429:
            raise AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message="CISA KEV rate limit reached.",
                source="CISA_KEV",
                retryable=True,
            )

        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as exc:
            raise AstraError(
                code=AstraErrorCode.PARSE_ERROR,
                message="CISA KEV returned invalid JSON.",
                source="CISA_KEV",
            ) from exc

    except AstraError:
        if cached is not None:
            return cached
        raise

    except httpx.TimeoutException as exc:
        if cached is not None:
            return cached
        raise AstraError(
            code=AstraErrorCode.TIMEOUT,
            message="CISA KEV request timed out.",
            source="CISA_KEV",
            retryable=True,
        ) from exc

    except httpx.HTTPError as exc:
        if cached is not None:
            return cached
        raise AstraError(
            code=AstraErrorCode.SOURCE_UNAVAILABLE,
            message="CISA KEV could not be reached.",
            source="CISA_KEV",
            details={"error": str(exc)},
            retryable=True,
        ) from exc

    catalog = {
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "by_cve": {
            str(entry.get("cveID", "")).upper(): entry
            for entry in data.get("vulnerabilities", [])
            if entry.get("cveID")
        },
    }
    _cache.update(fetched_at=now, catalog=catalog)
    return catalog


async def get_kev(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

    try:
        catalog = await fetch_kev_catalog()
    except AstraError as error:
        error.details = {**(error.details or {}), "cve_id": cve_id}
        raise

    vulnerability = catalog["by_cve"].get(cve_id)
    if vulnerability is not None:
        return {
            "cve_id": cve_id,
            "kev_listed": True,
            "vendor_project": vulnerability.get("vendorProject"),
            "product": vulnerability.get("product"),
            "vulnerability_name": vulnerability.get("vulnerabilityName"),
            "date_added": vulnerability.get("dateAdded"),
            "due_date": vulnerability.get("dueDate"),
            "required_action": vulnerability.get("requiredAction"),
            "known_ransomware_use": vulnerability.get(
                "knownRansomwareCampaignUse"
            ),
            "source_url": KEV_API_URL,
        }

    return {
        "cve_id": cve_id,
        "kev_listed": False,
        "vendor_project": None,
        "product": None,
        "vulnerability_name": None,
        "date_added": None,
        "due_date": None,
        "required_action": None,
        "known_ransomware_use": None,
        "source_url": KEV_API_URL,
    }
