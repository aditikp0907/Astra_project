"""Deleting a finding, an uploaded report, a product, or everything."""

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.persistence import database, deletion
from app.persistence.schema import initialize_database

REPORTS = {
    "a": "Finding 1: SQL Injection in Login\nRisk: High\nHost: 10.0.0.5\n\nFinding 2: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n",
    "b": "Finding 1: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n\nFinding 2: Missing Security Headers\nRisk: Low\nHost: 10.0.0.6\n",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "delete.db")
    initialize_database()
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    monkeypatch.setattr(deletion, "UPLOAD_DIR", tmp_path)
    current = {"text": ""}
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {"text": current["text"], "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": []},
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
    test_client.current = current
    yield test_client
    for path in set(uploads.glob("*")) - before:
        path.unlink()


def upload(client, key, extra=None):
    client.current["text"] = REPORTS[key]
    data = {"organisation": "Contoso", "uploaded_by": "Analyst", **(extra or {})}
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (f"{key}.pdf", f"%PDF-1.4\n%{key}\n".encode(), "application/pdf")},
        data=data,
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def titles(client):
    return sorted(f["title"] for f in client.get("/api/findings").json()["findings"])


def headers():
    return {"Origin": "http://localhost:5173"}


def test_delete_one_finding_removes_its_history(client):
    upload(client, "a")
    finding = next(f for f in client.get("/api/findings").json()["findings"] if f["title"] == "SQL Injection in Login")
    response = client.delete(f"/api/findings/{finding['finding_id']}", headers=headers())
    assert response.status_code == 200 and response.json()["title"] == "SQL Injection in Login"
    assert titles(client) == ["Weak TLS Configuration"]
    with database.get_connection() as connection:
        left = connection.execute(
            "SELECT COUNT(*) AS n FROM prioritization_history WHERE finding_id = ?", (finding["finding_id"],)
        ).fetchone()["n"]
    assert left == 0
    assert client.delete(f"/api/findings/{finding['finding_id']}", headers=headers()).status_code == 404


def test_delete_upload_keeps_findings_another_report_also_has(client):
    first = upload(client, "a")
    upload(client, "b")  # "Weak TLS Configuration" is in both reports
    response = client.delete(f"/api/uploads/{first['document_id']}", headers=headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["deleted_findings"] == 1  # SQL injection was only in report a
    assert body["kept_findings"] == 1  # TLS is also in report b
    assert titles(client) == ["Missing Security Headers", "Weak TLS Configuration"]
    uploads = client.get("/api/uploads").json()["uploads"]
    assert [u["filename"] for u in uploads] == ["b.pdf"]


def test_delete_upload_but_keep_its_findings(client):
    first = upload(client, "a")
    body = client.delete(f"/api/uploads/{first['document_id']}?keep_findings=true", headers=headers()).json()
    assert body["deleted_findings"] == 0 and body["kept_findings"] == 2
    assert titles(client) == ["SQL Injection in Login", "Weak TLS Configuration"]
    assert client.get("/api/uploads").json()["uploads"] == []


def test_delete_product_keeps_findings(client):
    result = upload(client, "a", {"product": "Shop", "product_version": "1.0"})
    product_id = result["software"]["product"]["product_id"]
    assert client.delete(f"/api/products/{product_id}", headers=headers()).status_code == 200
    assert client.get("/api/products").json()["products"] == []
    assert len(titles(client)) == 2


def test_delete_everything_needs_confirmation(client):
    upload(client, "a")
    upload(client, "b", {"product": "Shop", "product_version": "1.0"})
    refused = client.post("/api/data/delete-all", json={"confirm": "yes"}, headers=headers())
    assert refused.status_code == 400
    response = client.post("/api/data/delete-all", json={"confirm": "DELETE ALL"}, headers=headers())
    assert response.status_code == 200
    assert response.json()["deleted"]["findings"] == 3
    assert titles(client) == []
    assert client.get("/api/uploads").json()["uploads"] == []
    assert client.get("/api/products").json()["products"] == []


def test_bad_identifiers_are_rejected(client):
    assert client.delete("/api/uploads/..%2F..%2Fetc", headers=headers()).status_code in (400, 404)
    assert client.delete("/api/findings/a;b", headers=headers()).status_code == 400
