"""Fix Tracker: work packages, ticket/calendar exports and the re-test check."""

import csv
import io
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.persistence import database, deletion
from app.persistence.schema import initialize_database
from app.remediation import tracker

REPORTS = {
    # Original test: three findings on two hosts.
    "original": (
        "Finding 1: SQL Injection in Login\nRisk: High\nHost: 10.0.0.5\n\n"
        "Finding 2: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n\n"
        "Finding 3: Missing Security Headers\nRisk: Low\nHost: 10.0.0.6\n"
    ),
    # Re-test: TLS still there, SQL injection gone (host still tested), 10.0.0.6 not
    # reported at all, and one new finding.
    "retest": (
        "Finding 1: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n\n"
        "Finding 2: Stored Cross-Site Scripting in Reviews\nRisk: High\nHost: 10.0.0.5\n"
    ),
    "other_org": "Finding 1: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.5\n",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "tracker.db")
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


HEADERS = {"Origin": "http://localhost:5173"}


def upload(client, key, organisation="Contoso"):
    client.current["text"] = REPORTS[key]
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (f"{key}.pdf", f"%PDF-1.4\n%{key}\n".encode(), "application/pdf")},
        data={"organisation": organisation, "uploaded_by": "Analyst"},
        headers=HEADERS,
    )
    assert response.status_code == 200, response.text
    return response.json()["document_id"]


def finding_id(client, title):
    return next(f["finding_id"] for f in client.get("/api/findings").json()["findings"] if f["title"] == title)


def status_of(client, title):
    return next(f["status"] for f in client.get("/api/findings").json()["findings"] if f["title"] == title)


# ------------------------------------------------------------------ work packages

def test_work_packages_group_actions_by_owner(client):
    document = upload(client, "original")
    body = client.post("/api/tracker/packages", json={"document_id": document}, headers=HEADERS).json()
    assert body["upload"]["filename"] == "original.pdf"
    assert body["progress"] == {
        "findings": 3, "open": 3, "in_progress": 0, "fixed": 0, "false_positive": 0,
        "fixed_percent": 0, "risk_removed_percent": 0,
    }
    owners = {p["owner"] for p in body["packages"]}
    assert any("10.0.0.5" in owner for owner in owners) and any("10.0.0.6" in owner for owner in owners)
    orders = sorted(a["order"] for p in body["packages"] for a in p["actions"])
    assert orders == list(range(1, len(orders) + 1))
    assert sum(len(a["findings"]) for p in body["packages"] for a in p["actions"]) == 3


def test_owner_comes_from_the_asset_inventory(client):
    document = upload(client, "original")
    saved = client.put(
        "/api/assets/10.0.0.6",
        json={"asset_ip": "10.0.0.6", "owner": "Web Platform Team"},
        headers=HEADERS,
    )
    assert saved.status_code == 200, saved.text
    body = client.post("/api/tracker/packages", json={"document_id": document}, headers=HEADERS).json()
    team = next(p for p in body["packages"] if p["owner"] == "Web Platform Team")
    assert team["from_inventory"] is True
    assert [f["title"] for a in team["actions"] for f in a["findings"]] == ["Missing Security Headers"]


def test_progress_counts_fixed_findings(client):
    document = upload(client, "original")
    fid = finding_id(client, "SQL Injection in Login")
    assert client.patch(f"/api/findings/{fid}/status", json={"status": "remediated"}, headers=HEADERS).status_code == 200
    body = client.post("/api/tracker/packages", json={"document_id": document}, headers=HEADERS).json()
    assert body["progress"]["fixed"] == 1 and body["progress"]["fixed_percent"] == 33
    assert body["progress"]["risk_removed_percent"] > 33  # the fixed finding was the riskiest
    titles = [f["title"] for p in body["packages"] for a in p["actions"] for f in a["findings"]]
    assert "SQL Injection in Login" not in titles  # done work leaves the plan


# ------------------------------------------------------------------ exports

def test_csv_export_has_one_ticket_per_action(client):
    document = upload(client, "original")
    body = client.post("/api/tracker/export", json={"document_id": document, "format": "csv"}, headers=HEADERS).json()
    assert body["filename"].endswith(".csv") and body["media_type"] == "text/csv"
    rows = list(csv.DictReader(io.StringIO(body["content"])))
    plan = client.post("/api/tracker/packages", json={"document_id": document}, headers=HEADERS).json()
    assert len(rows) == sum(len(p["actions"]) for p in plan["packages"])
    first = rows[0]
    assert first["Summary"].startswith("1. ")
    assert first["Priority"] in {"Highest", "High", "Medium", "Low"}
    assert "How to check the fix worked:" in first["Description"] or "What to do:" in first["Description"]
    assert first["Labels"].startswith("astra")


def test_csv_cells_cannot_run_as_formulas():
    assert tracker._cell("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    assert tracker._cell("+1") == "'+1"
    assert tracker._cell("-cmd") == "'-cmd"
    assert tracker._cell("@SUM(A1)") == "'@SUM(A1)"
    assert tracker._cell("Upgrade Apache") == "Upgrade Apache"
    assert tracker._cell(None) == ""


def test_ics_export_is_valid_calendar(client):
    document = upload(client, "original")
    plan = tracker.work_packages(document)
    text = tracker.export_ics(plan, now=datetime(2026, 10, 21, tzinfo=timezone.utc))
    assert text.startswith("BEGIN:VCALENDAR\r\n") and text.endswith("END:VCALENDAR\r\n")
    assert text.count("BEGIN:VEVENT") == sum(len(p["actions"]) for p in plan["packages"])
    for line in text.split("\r\n"):
        assert len(line.encode("utf-8")) <= 75
    assert "DTSTART;VALUE=DATE:" in text and "DTSTAMP:20261021T000000Z" in text


def test_ics_folding_and_escaping():
    long = "A" * 200 + "é" * 50
    folded = tracker._fold("DESCRIPTION:" + long)
    assert all(len(part.encode("utf-8")) <= 75 for part in folded)
    assert all(part.startswith(" ") for part in folded[1:])
    assert "".join(p[1:] if i else p for i, p in enumerate(folded)) == "DESCRIPTION:" + long
    assert tracker._ics_text("a;b,c\\d\ne") == "a\\;b\\,c\\\\d\\ne"


# ------------------------------------------------------------------ re-test check

def test_retest_comparison_sorts_findings(client):
    original = upload(client, "original")
    retest = upload(client, "retest")
    body = client.post("/api/tracker/retest", json={"original_id": original, "retest_id": retest}, headers=HEADERS).json()
    titles = {group: [row["title"] for row in body[group]] for group in ("fixed", "not_found", "still_open", "new")}
    assert titles == {
        "fixed": ["SQL Injection in Login"],          # 10.0.0.5 was re-tested
        "not_found": ["Missing Security Headers"],    # 10.0.0.6 had nothing in the re-test
        "still_open": ["Weak TLS Configuration"],
        "new": ["Stored Cross-Site Scripting in Reviews"],
    }
    assert body["counts"] == {"still_open": 1, "fixed": 1, "not_found": 1, "new": 1}
    assert body["fix_rate_percent"] == 33 and body["likely_fix_rate_percent"] == 67
    assert body["warnings"] == []


def test_apply_closes_confirmed_fixes_only_by_default(client):
    original = upload(client, "original")
    retest = upload(client, "retest")
    body = client.post(
        "/api/tracker/retest/apply", json={"original_id": original, "retest_id": retest}, headers=HEADERS
    ).json()
    assert len(body["closed"]) == 1 and body["reopened"] == []
    assert status_of(client, "SQL Injection in Login") == "remediated"
    assert status_of(client, "Missing Security Headers") == "open"
    assert status_of(client, "Weak TLS Configuration") == "open"

    with database.get_connection() as connection:
        events = connection.execute(
            "SELECT event_type, reason FROM prioritization_history WHERE finding_id = ?",
            (finding_id(client, "SQL Injection in Login"),),
        ).fetchall()
    verified = [e for e in events if e["event_type"] == "retest_verified"]
    assert len(verified) == 1 and "retest.pdf" in verified[0]["reason"]

    # Applying again changes nothing.
    again = client.post(
        "/api/tracker/retest/apply", json={"original_id": original, "retest_id": retest}, headers=HEADERS
    ).json()
    assert again["closed"] == [] and again["reopened"] == []


def test_apply_can_include_not_found_and_reopens_failed_fixes(client):
    original = upload(client, "original")
    retest = upload(client, "retest")
    tls = finding_id(client, "Weak TLS Configuration")
    client.patch(f"/api/findings/{tls}/status", json={"status": "remediated"}, headers=HEADERS)

    body = client.post(
        "/api/tracker/retest/apply",
        json={"original_id": original, "retest_id": retest, "include_not_found": True},
        headers=HEADERS,
    ).json()
    assert len(body["closed"]) == 2 and body["reopened"] == [tls]
    assert status_of(client, "Missing Security Headers") == "remediated"
    assert status_of(client, "Weak TLS Configuration") == "open"


def test_retest_warns_about_mismatched_uploads(client):
    original = upload(client, "original")
    other = upload(client, "other_org", organisation="Fabrikam")
    body = client.post("/api/tracker/retest", json={"original_id": original, "retest_id": other}, headers=HEADERS).json()
    assert any("different organisations" in w for w in body["warnings"])


def test_bad_requests_are_rejected(client):
    original = upload(client, "original")
    same = client.post("/api/tracker/retest", json={"original_id": original, "retest_id": original}, headers=HEADERS)
    assert same.status_code == 400
    missing = client.post("/api/tracker/retest", json={"original_id": original, "retest_id": "nope"}, headers=HEADERS)
    assert missing.status_code == 404
    bad = client.post("/api/tracker/packages", json={"document_id": "../etc"}, headers=HEADERS)
    assert bad.status_code == 400
    wrong_format = client.post("/api/tracker/export", json={"format": "pdf"}, headers=HEADERS)
    assert wrong_format.status_code == 422
