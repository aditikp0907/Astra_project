import time
import httpx

from app.domain.errors.models import AstraError, AstraErrorCode


EPSS_API_URL = "https://api.first.org/data/v1/epss"


# EPSS is published daily; one lookup per CVE per few hours is enough.
_CACHE_SECONDS = 6 * 3600
_cache: dict[str, tuple[float, dict]] = {}


async def get_epss(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()
    cached = _cache.get(cve_id)
    if cached and time.monotonic() - cached[0] < _CACHE_SECONDS:
        return cached[1]
    result = await _fetch_epss(cve_id)
    _cache[cve_id] = (time.monotonic(), result)
    return result


async def _fetch_epss(cve_id: str) -> dict:

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                EPSS_API_URL,
                params={"cve": cve_id},
            )

        if response.status_code == 429:
            raise AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message="EPSS rate limit reached.",
                source="EPSS",
                details={"cve_id": cve_id},
                retryable=True,
            )

        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as exc:
            raise AstraError(
                code=AstraErrorCode.PARSE_ERROR,
                message="EPSS returned invalid JSON.",
                source="EPSS",
                details={"cve_id": cve_id},
            ) from exc

    except AstraError:
        raise

    except httpx.TimeoutException as exc:
        raise AstraError(
            code=AstraErrorCode.TIMEOUT,
            message="EPSS request timed out.",
            source="EPSS",
            details={"cve_id": cve_id},
            retryable=True,
        ) from exc

    except httpx.HTTPError as exc:
        raise AstraError(
            code=AstraErrorCode.SOURCE_UNAVAILABLE,
            message="EPSS could not be reached.",
            source="EPSS",
            details={"cve_id": cve_id, "error": str(exc)},
            retryable=True,
        ) from exc

    results = data.get("data", [])

    if not results:
        raise AstraError(
            code=AstraErrorCode.NOT_FOUND,
            message=f"EPSS data not found: {cve_id}",
            source="EPSS",
            details={"cve_id": cve_id},
        )

    result = results[0]

    try:
        epss_score = (
            float(result["epss"])
            if result.get("epss") is not None
            else None
        )

        percentile = (
            float(result["percentile"])
            if result.get("percentile") is not None
            else None
        )

    except (TypeError, ValueError) as exc:
        raise AstraError(
            code=AstraErrorCode.PARSE_ERROR,
            message="EPSS returned an invalid score.",
            source="EPSS",
            details={"cve_id": cve_id},
        ) from exc

    return {
        "cve_id": result.get("cve"),
        "epss_score": epss_score,
        "percentile": percentile,
        "date": result.get("date"),
        "source_url": EPSS_API_URL,
    }


EPSS_BATCH_SIZE = 100


async def get_epss_batch(cve_ids: list[str]) -> tuple[dict[str, dict], list[AstraError]]:
    """
    EPSS for many CVEs in batches of EPSS_BATCH_SIZE.

    Returns ({cve_id: {"epss_score", "percentile", "date"}}, errors). A failed
    batch is reported in `errors` and its CVEs are simply absent, so callers
    show them as unknown.
    """
    unique = sorted({cve.strip().upper() for cve in cve_ids if cve})
    results: dict[str, dict] = {}
    errors: list[AstraError] = []

    async with httpx.AsyncClient(timeout=20.0) as client:
        for start in range(0, len(unique), EPSS_BATCH_SIZE):
            batch = unique[start:start + EPSS_BATCH_SIZE]
            try:
                response = await client.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(batch), "limit": len(batch)},
                )
                response.raise_for_status()
                rows = response.json().get("data", [])
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(
                    AstraError(
                        code=AstraErrorCode.SOURCE_UNAVAILABLE,
                        message="EPSS could not be reached for part of the list.",
                        source="EPSS",
                        details={"cves": len(batch), "error": str(exc)},
                        retryable=True,
                    )
                )
                continue

            for row in rows:
                try:
                    results[str(row["cve"]).upper()] = {
                        "epss_score": float(row["epss"]),
                        "percentile": float(row["percentile"]),
                        "date": row.get("date"),
                    }
                except (KeyError, TypeError, ValueError):
                    continue

    return results, errors


def remember(results: dict[str, dict]) -> None:
    """Cache batch results so per-finding get_epss() calls need no request."""
    now = time.monotonic()
    for cve_id, row in results.items():
        _cache[cve_id] = (
            now,
            {
                "cve_id": cve_id,
                "epss_score": row.get("epss_score"),
                "percentile": row.get("percentile"),
                "date": row.get("date"),
                "source_url": EPSS_API_URL,
            },
        )
