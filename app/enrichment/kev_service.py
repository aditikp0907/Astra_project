import httpx

from app.domain.errors.models import AstraError, AstraErrorCode


KEV_API_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


async def get_kev(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            response = await client.get(KEV_API_URL)

        if response.status_code == 429:
            raise AstraError(
                code=AstraErrorCode.RATE_LIMITED,
                message="CISA KEV rate limit reached.",
                source="CISA_KEV",
                details={"cve_id": cve_id},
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
                details={"cve_id": cve_id},
            ) from exc

    except AstraError:
        raise

    except httpx.TimeoutException as exc:
        raise AstraError(
            code=AstraErrorCode.TIMEOUT,
            message="CISA KEV request timed out.",
            source="CISA_KEV",
            details={"cve_id": cve_id},
            retryable=True,
        ) from exc

    except httpx.HTTPError as exc:
        raise AstraError(
            code=AstraErrorCode.SOURCE_UNAVAILABLE,
            message="CISA KEV could not be reached.",
            source="CISA_KEV",
            details={"cve_id": cve_id, "error": str(exc)},
            retryable=True,
        ) from exc

    for vulnerability in data.get("vulnerabilities", []):
        if vulnerability.get("cveID", "").upper() == cve_id:
            return {
                "cve_id": cve_id,
                "kev_listed": True,
                "vendor_project": vulnerability.get("vendorProject"),
                "product": vulnerability.get("product"),
                "vulnerability_name": vulnerability.get(
                    "vulnerabilityName"
                ),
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


