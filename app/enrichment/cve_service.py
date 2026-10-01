import httpx


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


async def get_cve(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.get(
            NVD_API_URL,
            params={"cveId": cve_id},
        )

        response.raise_for_status()
        data = response.json()

    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        raise ValueError(f"CVE not found: {cve_id}")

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
        "cwe_ids": list(dict.fromkeys(weaknesses)),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
    }
