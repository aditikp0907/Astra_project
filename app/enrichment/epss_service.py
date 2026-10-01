import httpx

EPSS_API_URL = "https://api.first.org/data/v1/epss"


async def get_epss(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.get(
            EPSS_API_URL,
            params={"cve": cve_id},
        )

        response.raise_for_status()
        data = response.json()

    results = data.get("data", [])

    if not results:
        raise ValueError(f"EPSS data not found: {cve_id}")

    result = results[0]

    return {
        "cve_id": result.get("cve"),
        "epss_score": float(result["epss"]) if result.get("epss") else None,
        "percentile": float(result["percentile"]) if result.get("percentile") else None,
        "date": result.get("date"),
    }
