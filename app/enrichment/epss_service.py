import httpx

from app.domain.errors.models import AstraError, AstraErrorCode


EPSS_API_URL = "https://api.first.org/data/v1/epss"


async def get_epss(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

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
