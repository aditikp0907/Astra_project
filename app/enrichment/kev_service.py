import httpx

KEV_API_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def get_kev(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(KEV_API_URL)
        response.raise_for_status()
        data = response.json()

    for vulnerability in data.get("vulnerabilities", []):
        if vulnerability.get("cveID", "").upper() == cve_id:
            return {
                "cve_id": cve_id,
                "kev_listed": True,
                "vendor_project": vulnerability.get("vendorProject"),
                "product": vulnerability.get("product"),
                "vulnerability_name": vulnerability.get("vulnerabilityName"),
                "date_added": vulnerability.get("dateAdded"),
                "due_date": vulnerability.get("dueDate"),
                "required_action": vulnerability.get("requiredAction"),
                "known_ransomware_use": vulnerability.get("knownRansomwareCampaignUse"),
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
    }
