"""Upload register: who uploaded which report, for which organisation."""

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.documents import upload_registry
from app.persistence import database
from app.persistence.schema import initialize_database


REPORT = """\
Finding 1: SMB Signing Not Required
Risk: Medium
Host: 10.0.0.15
Solution: Enable SMB signing.

Finding 2: Default Credentials on Jenkins
Risk: Critical
Host: 10.0.0.40 Port 8080
"""

PDF = b"%PDF-1.4\n%register test\n"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "register.db")
    initialize_database()
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {"text": REPORT, "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": []},
    )
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())

    # No network: report findings here have no CVEs anyway.
    async def no_assessment_network(finding):
        from app.reasoning.engine import calculate_priority
        from app.persistence.repository import FindingRepository

        finding.assessment = calculate_priority(finding)
        FindingRepository().save(finding)
        return finding, []

    monkeypatch.setattr(main, "assess_canonical_finding", no_assessment_network)
    yield TestClient(main.app, raise_server_exceptions=False)
    for path in (main.Path(main.__file__).resolve().parents[1] / "data" / "uploads").glob("*.pdf"):
        if path.read_bytes() == PDF:
            path.unlink()


def upload(client, **fields):
    return client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": ("globex.pdf", PDF, "application/pdf")},
        data=fields,
        headers={"Origin": "http://localhost:5173"},
    )


def test_upload_records_who_and_which_organisation(client):
    response = upload(
        client,
        organisation="Globex Corp",
        engagement="Internal VAPT Q4",
        uploaded_by="Aditi",
        assessor="Fabrikam Labs",
        test_date="2026-10-01",
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["upload"]["organisation"] == "Globex Corp"
    assert body["upload"]["uploaded_by"] == "Aditi"

    uploads = client.get("/api/uploads").json()["uploads"]
    assert len(uploads) == 1
    record = uploads[0]
    assert record["status"] == "completed"
    assert record["findings_found"] == 2
    assert record["findings_new"] == 2
    assert record["engagement"] == "Internal VAPT Q4"
    assert record["test_date"] == "2026-10-01"
    assert "client" not in record  # kept for the audit trail only

    # Every finding carries the upload context.
    findings = client.get("/api/findings").json()["findings"]
    assert {f["raw_fields"]["organisation"] for f in findings} == {"Globex Corp"}
    assert {f["raw_fields"]["uploaded_by"] for f in findings} == {"Aditi"}


def test_same_file_again_is_flagged_and_updates_findings(client):
    upload(client, organisation="Globex Corp", uploaded_by="Aditi", assessor="Fabrikam Labs")
    second = upload(client, organisation="Globex Corp", uploaded_by="Ravi").json()

    assert second["updated_existing"] == 2
    assert second["extraction_warnings"][0].startswith("This exact file was uploaded before")
    assert "by Aditi" in second["extraction_warnings"][0]

    findings = client.get("/api/findings").json()["findings"]
    assert len(findings) == 2
    assert {f["raw_fields"]["uploaded_by"] for f in findings} == {"Ravi"}
    assert {f["raw_fields"]["first_uploaded_by"] for f in findings} == {"Aditi"}
    # A detail the second upload left blank is not wiped.
    assert {f["raw_fields"]["assessor"] for f in findings} == {"Fabrikam Labs"}


def test_organisations_are_kept_apart(client):
    # Same private addresses, different organisations: separate findings.
    upload(client, organisation="Globex Corp", uploaded_by="Aditi")
    upload(client, organisation="Initech", uploaded_by="Aditi")

    assert len(client.get("/api/findings").json()["findings"]) == 4
    names = {item["organisation"]: item for item in client.get("/api/organisations").json()["organisations"]}
    assert set(names) == {"Globex Corp", "Initech"}
    assert names["Initech"]["uploads"] == 1
    assert len(client.get("/api/uploads", params={"organisation": "initech"}).json()["uploads"]) == 1


def test_metadata_is_cleaned():
    cleaned = upload_registry.clean_metadata(
        {"organisation": "  Globex   Corp ", "uploaded_by": "", "test_date": "01/10/2026"}
    )
    assert cleaned["organisation"] == "Globex Corp"
    assert cleaned["uploaded_by"] is None
    # Ambiguous dates are not guessed.
    assert cleaned["test_date"] is None


def test_manual_finding_records_organisation_and_who_entered_it(client):
    response = client.post(
        "/api/assess",
        json={
            "title": "Weak admin password",
            "asset": {"asset_name": "hr-portal"},
            "raw_fields": {"organisation": "  Globex   Corp ", "entered_by": "Aditi", "entered_at": "1999-01-01"},
        },
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200, response.text
    raw = response.json()["finding"]["raw_fields"]
    assert raw["organisation"] == "Globex Corp"
    assert raw["entered_by"] == "Aditi"
    # The entry time comes from the server, not the client.
    assert raw["entered_at"] != "1999-01-01"
