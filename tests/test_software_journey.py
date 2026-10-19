"""Software journey: findings traced across versions, builds, features and SDLC stages."""

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.persistence import database
from app.persistence.schema import initialize_database
from app.sdlc import service as sdlc

FINDINGS = {
    "sqli": "Finding {n}: SQL Injection in Checkout\nRisk: High\nHost: 10.0.0.15\nCVSS: 8.6\n",
    "xss": "Finding {n}: Reflected XSS in Search\nRisk: Medium\nHost: 10.0.0.15\n",
    "tls": "Finding {n}: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.15\n",
    "idor": "Finding {n}: IDOR in Order History\nRisk: High\nHost: 10.0.0.15\nCVSS: 7.5\n",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "journey.db")
    initialize_database()
    sdlc.ensure_sdlc_schema()
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    report = {"text": ""}
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {"text": report["text"], "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": []},
    )

    async def no_network(finding):
        from app.persistence.repository import FindingRepository
        from app.reasoning.engine import calculate_priority

        finding.assessment = calculate_priority(finding)
        FindingRepository().save(finding)
        return finding, []

    monkeypatch.setattr(main, "assess_canonical_finding", no_network)
    uploads = main.Path(main.__file__).resolve().parents[1] / "data" / "uploads"
    before = set(uploads.glob("*"))
    test_client = TestClient(main.app, raise_server_exceptions=False)
    test_client.report = report
    yield test_client
    for path in set(uploads.glob("*")) - before:
        path.unlink()


def upload(client, keys, version, stage=None, build=None, product="Contoso Shop"):
    client.report["text"] = "\n".join(FINDINGS[key].format(n=i + 1) for i, key in enumerate(keys))
    data = {"organisation": "Contoso", "uploaded_by": "Analyst", "product": product, "product_version": version}
    if stage:
        data["sdlc_stage"] = stage
    if build:
        data["build"] = build
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": ("report.pdf", f"%PDF-1.4\n%{version}\n".encode(), "application/pdf")},
        data=data,
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def titles(items):
    return sorted(item["title"] for item in items)


def test_versions_compare_new_still_open_fixed_and_reopened(client):
    first = upload(client, ["sqli", "xss", "tls"], "1.0", stage="testing", build="120")
    software = first["software"]
    assert software["previous_version"] is None
    assert len(software["new"]) == 3
    assert software["version"]["stage"] == "testing"
    assert software["version"]["build"] == "120"

    second = upload(client, ["sqli", "tls", "idor"], "1.5", stage="production")
    software = second["software"]
    assert software["previous_version"]["version"] == "1.0"
    assert titles(software["new"]) == ["IDOR in Order History"]
    assert titles(software["still_open"]) == ["SQL Injection in Checkout", "Weak TLS Configuration"]
    assert titles(software["likely_fixed"]) == ["Reflected XSS in Search"]

    third = upload(client, ["sqli", "xss"], "2.0", stage="testing")
    software = third["software"]
    assert titles(software["reopened"]) == ["Reflected XSS in Search"]
    assert titles(software["likely_fixed"]) == ["IDOR in Order History", "Weak TLS Configuration"]

    product_id = software["product"]["product_id"]
    journey = client.get(f"/api/products/{product_id}/journey").json()
    versions = {v["version"]: v for v in journey["versions"]}
    assert [v["version"] for v in journey["versions"]] == ["1.0", "1.5", "2.0"]
    assert (versions["1.0"]["open"], versions["1.5"]["open"], versions["2.0"]["open"]) == (3, 3, 2)
    assert (versions["1.5"]["new"], versions["1.5"]["gone"]) == (1, 1)
    assert versions["1.0"]["risk"] > 0

    xss = next(f for f in journey["findings"] if f["title"] == "Reflected XSS in Search")
    assert xss["reopened"] is True
    assert xss["fixed_version_id"] is None
    by_version = {v["version_id"]: v["version"] for v in journey["versions"]}
    assert {by_version[k]: s for k, s in xss["states"].items()} == {"1.0": "present", "1.5": "absent", "2.0": "present"}
    assert by_version[xss["introduced_version_id"]] == "1.0"
    assert xss["found_stage"] == "testing"

    tls = next(f for f in journey["findings"] if f["title"] == "Weak TLS Configuration")
    assert by_version[tls["fixed_version_id"]] == "2.0"
    assert tls["fix_confirmed"] is False  # a suggestion until an analyst confirms

    # Found in testing (1.0, 2.0 findings) or production (IDOR in 1.5).
    funnel = {row["stage"]: row["count"] for row in journey["funnel"]}
    assert funnel["testing"] == 3 and funnel["production"] == 1
    assert journey["shift_left_percent"] == 75

    # Forecast: the open High findings in 2.0 fixed in the next version.
    forecast = journey["forecast"]
    assert forecast["open_now"] == 2
    open_now = [f for f in journey["findings"] if f["finding_id"] in journey["open_finding_ids"]]
    high = [f for f in open_now if f["priority"] == "HIGH"]
    assert forecast["suggested_fix_ids"] == [f["finding_id"] for f in high]
    assert forecast["risk_now"] == sum(f["astra_score"] for f in open_now)
    assert forecast["risk_if_suggested_fixed"] == forecast["risk_now"] - sum(f["astra_score"] for f in high)


def test_features_segments_and_analyst_trace(client):
    upload(client, ["sqli", "idor"], "1.2", stage="staging")
    product = client.get("/api/products").json()["products"][0]
    product_id = product["product_id"]
    assert product["latest_version"]["version"] == "1.2"

    v10 = client.post(f"/api/products/{product_id}/versions", json={"version": "1.0", "stage": "production"}).json()
    checkout = client.post(
        f"/api/products/{product_id}/features",
        json={"name": "One-click checkout", "segment": "Payments", "introduced_version_id": v10["version_id"]},
    ).json()
    assert checkout["segment"] == "Payments"

    journey = client.get(f"/api/products/{product_id}/journey").json()
    sqli = next(f for f in journey["findings"] if f["title"] == "SQL Injection in Checkout")
    response = client.put(
        f"/api/findings/{sqli['finding_id']}/trace",
        json={
            "product_id": product_id,
            "feature_id": checkout["feature_id"],
            "introduced_version_id": v10["version_id"],
            "cause": "Order total built into SQL with string concatenation.",
        },
    )
    assert response.status_code == 200, response.text
    trace = response.json()["trace"]
    assert trace["feature_id"] == checkout["feature_id"]
    assert trace["cause"].startswith("Order total")
    assert trace["found_stage"] == "staging"  # kept from the upload
    assert [s["version"] for s in trace["seen_in"]] == ["1.2"]

    journey = client.get(f"/api/products/{product_id}/journey").json()
    feature = journey["features"][0]
    assert (feature["findings"], feature["open"]) == (1, 1)
    segments = {s["segment"]: s for s in journey["segments"]}
    assert segments["Payments"]["open"] == 1
    assert segments["Not assigned"]["open"] == 1

    # Confirming the fix in a later version.
    v13 = client.post(f"/api/products/{product_id}/versions", json={"version": "1.3"}).json()
    trace = client.put(
        f"/api/findings/{sqli['finding_id']}/trace",
        json={"product_id": product_id, "fixed_version_id": v13["version_id"], "fix_confirmed": True},
    ).json()["trace"]
    assert trace["fix_confirmed"] is True


def test_validation(client):
    response = client.post(
        "/api/documents/upload",
        files={"file": ("r.pdf", b"%PDF-1.4\n", "application/pdf")},
        data={"organisation": "Contoso", "uploaded_by": "A", "product": "Shop"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 400  # product without version
    response = client.post(
        "/api/documents/upload",
        files={"file": ("r.pdf", b"%PDF-1.4\n", "application/pdf")},
        data={"organisation": "Contoso", "uploaded_by": "A", "product": "Shop", "product_version": "1", "sdlc_stage": "someday"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 400
    assert client.get("/api/products/nope/journey").status_code == 404
    product = client.post("/api/products", json={"name": "Shop", "organisation": "Contoso"}).json()
    again = client.post("/api/products", json={"name": " shop ", "organisation": "contoso"}).json()
    assert again["product_id"] == product["product_id"]
    bad = client.post(f"/api/products/{product['product_id']}/versions", json={"version": "1", "stage": "later"})
    assert bad.status_code == 400
    assert client.put(
        "/api/findings/missing/trace", json={"product_id": product["product_id"]}
    ).status_code == 404


def test_upload_without_product_is_unchanged(client):
    client.report["text"] = FINDINGS["sqli"].format(n=1)
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": ("r.pdf", b"%PDF-1.4\n%plain\n", "application/pdf")},
        data={"organisation": "Contoso", "uploaded_by": "A"},
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200
    assert response.json()["software"] is None


def test_inferred_cve_does_not_split_a_finding_across_versions(client, monkeypatch):
    """A CVE ASTRA added (from a version) must not make the next upload a new finding."""
    original = main.assess_canonical_finding

    async def infer_cve(finding):
        if "Apache 2.4.49" in (finding.title or ""):
            finding.vulnerability.cve_id = "CVE-2021-41773"  # as version matching does
        return await original(finding)

    monkeypatch.setattr(main, "assess_canonical_finding", infer_cve)
    FINDINGS["apache"] = "Finding {n}: Outdated Web Server (Apache 2.4.49)\nRisk: Medium\nHost: 10.0.0.21\n"
    try:
        upload(client, ["apache", "xss"], "1.0")
        software = upload(client, ["apache", "xss"], "1.1")["software"]
    finally:
        FINDINGS.pop("apache")
    assert titles(software["still_open"]) == ["Outdated Web Server (Apache 2.4.49)", "Reflected XSS in Search"]
    assert software["new"] == [] and software["likely_fixed"] == []


def test_versions_are_ordered_by_number_not_upload_order(client):
    """The 1.5 report arrives first, then the 1.0 report: 1.0 still comes first."""
    upload(client, ["sqli", "tls", "idor"], "1.5", stage="staging")
    software = upload(client, ["sqli", "xss", "tls"], "1.0", stage="testing")["software"]
    # 1.0 has no earlier version, so nothing is compared with 1.5 by mistake.
    assert software["previous_version"] is None
    product_id = software["product"]["product_id"]
    journey = client.get(f"/api/products/{product_id}/journey").json()
    assert [v["version"] for v in journey["versions"]] == ["1.0", "1.5"]
    products = client.get("/api/products").json()["products"]
    assert products[0]["latest_version"]["version"] == "1.5"
