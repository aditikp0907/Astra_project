"""Compliance evidence pack: contents, integrity, scope and safe output."""

import base64
import csv
import hashlib
import io
import json
import zipfile
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.auth import workspaces
from app.compliance import evidence
from app.persistence import database, deletion
from app.persistence.repository import FindingRepository
from app.persistence.schema import initialize_database

HEADERS = {"Origin": "http://localhost:5173"}
REPORTS = {
    "original": "Finding 1: SQL Injection in Login\nRisk: High\nHost: 10.0.0.5\n\nFinding 2: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n",
    "retest": "Finding 1: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n",
    "other": "Finding 1: Default Admin Password\nRisk: High\nHost: 10.9.9.9\n",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "evidence.db")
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


def upload(client, key, organisation="Contoso"):
    client.current["text"] = REPORTS[key]
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (f"{key}.pdf", f"%PDF-1.4\n%{key}\n".encode(), "application/pdf")},
        data={"organisation": organisation, "uploaded_by": "Analyst", "assessor": "Fabrikam Labs"},
        headers=HEADERS,
    )
    assert response.status_code == 200, response.text
    return response.json()["document_id"]


def pack(client, organisation):
    response = client.post("/api/compliance/evidence-pack", json={"organisation": organisation}, headers=HEADERS)
    assert response.status_code == 200, response.text
    body = response.json()
    archive = zipfile.ZipFile(io.BytesIO(base64.b64decode(body["content_base64"])))
    return body, archive


def rows(archive, name):
    return list(csv.DictReader(io.StringIO(archive.read(name).decode("utf-8-sig"))))


def test_pack_contains_every_file_with_matching_hashes(client):
    original = upload(client, "original")
    retest = upload(client, "retest")
    client.post("/api/tracker/retest/apply", json={"original_id": original, "retest_id": retest}, headers=HEADERS)
    body, archive = pack(client, "Contoso")
    assert body["filename"].startswith("astra-evidence-contoso-") and body["filename"].endswith(".zip")
    assert sorted(archive.namelist()) == sorted(
        ["index.html", "findings.csv", "history.csv", "risk_acceptances.csv", "reports.csv", "manifest.json"]
    )
    manifest = json.loads(archive.read("manifest.json"))
    for name, info in manifest["files"].items():
        assert hashlib.sha256(archive.read(name)).hexdigest() == info["sha256"]
    findings = {r["title"]: r for r in rows(archive, "findings.csv")}
    assert set(findings) == {"SQL Injection in Login", "Weak TLS Configuration"}
    sqli = findings["SQL Injection in Login"]
    assert sqli["status"] == "remediated" and sqli["closed_on_time"] == "yes"
    assert sqli["fix_verified_by_retest"] == "yes" and sqli["days_to_close"] == "0"
    assert findings["Weak TLS Configuration"]["closed_on_time"] == "not yet due"
    assert any(r["event_type"] == "retest_verified" for r in rows(archive, "history.csv"))
    assert [r["filename"] for r in rows(archive, "reports.csv")] == ["original.pdf", "retest.pdf"]
    page = archive.read("index.html").decode()
    assert "ISO/IEC 27001:2022" in page and "does not certify compliance" in page
    assert manifest["summary"]["verified_by_retest"] == 1


def test_pack_is_limited_to_one_organisation(client):
    upload(client, "original", "Contoso")
    upload(client, "other", "Fabrikam")
    _, archive = pack(client, "Fabrikam")
    assert [r["title"] for r in rows(archive, "findings.csv")] == ["Default Admin Password"]
    _, everything = pack(client, None)
    assert len(rows(everything, "findings.csv")) == 3


def test_summary_and_overdue_are_counted_from_first_recorded(client):
    upload(client, "original")
    summary = client.post("/api/compliance/summary", json={"organisation": "Contoso"}, headers=HEADERS).json()
    assert summary["summary"]["findings"] == 2 and summary["summary"]["overdue"] == 0
    assert any(f["framework"].startswith("PCI DSS") for f in summary["frameworks"])
    later = evidence.collect("Contoso", today=date.today() + timedelta(days=120))
    assert later["summary"]["overdue"] == 2  # High (7 days) and Low (90 days) both passed


def test_empty_and_other_workspace_requests(client):
    upload(client, "original", "Contoso")
    empty = client.post("/api/compliance/evidence-pack", json={"organisation": "Nobody Ltd"}, headers=HEADERS)
    assert empty.status_code == 400
    token = workspaces.set_scope(frozenset({"contoso"}))
    try:
        with pytest.raises(workspaces.WorkspaceDenied):
            evidence.collect("Fabrikam")
        assert len(evidence.collect(None)["findings"]) == 2
    finally:
        workspaces.reset_scope(token)


def test_output_is_safe_for_spreadsheets_and_browsers(client):
    upload(client, "original")
    repository = FindingRepository()
    finding = next(f for f in repository.list_all() if f.title == "SQL Injection in Login")
    finding.title = '=HYPERLINK("http://evil.example") <script>alert(1)</script>'
    repository.save(finding)
    _, archive = pack(client, "Contoso")
    titles = [r["title"] for r in rows(archive, "findings.csv")]
    assert any(t.startswith("'=HYPERLINK") for t in titles)
    page = archive.read("index.html").decode()
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
