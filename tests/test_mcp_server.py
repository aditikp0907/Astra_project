"""ASTRA MCP server: the tools read ASTRA through its API, stay read-only and respect workspaces."""

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.persistence import database, deletion
from app.persistence.schema import initialize_database
from astra_mcp import server as astra_mcp

ORIGIN = {"Origin": "http://localhost:5173"}
REPORT = """\
Finding 1: SQL Injection in Transaction Search
Severity: Critical
Affected host: netbanking.example (198.51.100.10)
Evidence: With a UNION payload the tester
was able to extract other customers' account numbers.

Finding 2: Missing HTTP Security Headers
Severity: Low
Affected host: netbanking.example (198.51.100.10)
"""


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "mcp.db")
    initialize_database()
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    monkeypatch.setattr(deletion, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {"text": REPORT, "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": []},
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
    astra_mcp.use_client(test_client)
    yield test_client
    astra_mcp.use_client(None)
    for path in set(uploads.glob("*")) - before:
        path.unlink()


def upload(client, organisation="Woodgrove Bank", name="report"):
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (f"{name}.pdf", f"%PDF-1.4\n%{name}\n".encode(), "application/pdf")},
        data={"organisation": organisation, "uploaded_by": "Analyst", "assessor": "Tailspin Security Labs"},
        headers=ORIGIN,
    )
    assert response.status_code == 200, response.text
    return response.json()["document_id"]


def call(name, **arguments):
    """Call a tool the way an MCP client does and return its structured result."""
    result = asyncio.run(astra_mcp.server.call_tool(name, arguments))
    assert not result.is_error, result
    return json.loads(result.content[0].text)


def test_every_tool_is_read_only():
    tools = asyncio.run(astra_mcp.server.list_tools())
    names = {tool.name for tool in tools}
    assert {"list_findings", "explain_finding", "fix_plan", "compare_retest", "decision_integrity",
            "audit_evidence_summary", "software_journey"} <= names
    for tool in tools:
        assert tool.annotations.read_only_hint is True, tool.name
        assert tool.annotations.destructive_hint is False, tool.name


def test_findings_are_listed_most_urgent_first_and_explained(client):
    upload(client)
    listed = call("list_findings")
    assert listed["total"] == 2
    top = listed["findings"][0]
    assert top["title"] == "SQL Injection in Transaction Search"
    assert top["priority"] == "HIGH" and top["exploited_in_test"] is True
    assert call("list_findings", priority="LOW")["total"] == 1
    assert call("list_findings", search="headers")["findings"][0]["report_rating"] == "LOW"

    explained = call("explain_finding", finding_id=top["finding_id"])
    factors = {f["name"]: f for f in explained["factors"]}
    assert set(factors) == {"technical_severity", "exploitation_likelihood", "exposure", "business_impact"}
    assert round(sum(f["contribution"] for f in explained["factors"])) == explained["astra_score"]
    assert "tester" in explained["evidence_from_report"]


def test_plan_reports_and_retest_comparison(client):
    original = upload(client)
    reports = call("list_reports", organisation="Woodgrove Bank")["reports"]
    assert [r["document_id"] for r in reports] == [original]
    assert reports[0]["findings_found"] == 2
    plan = call("fix_plan", document_id=original)
    assert plan["summary"]["findings"] == 2
    assert plan["work_packages"][0]["actions"][0]["steps"]
    retest = upload(client, name="retest")
    comparison = call("compare_retest", original_id=original, retest_id=retest)
    assert comparison["counts"]["still_open"] == 2
    # Comparing changes nothing.
    assert call("list_findings")["total"] == 2


def test_errors_are_clear(client):
    with pytest.raises(Exception, match="Not found"):
        asyncio.run(astra_mcp.server.call_tool("explain_finding", {"finding_id": "ASTRA-NOPE"}))
    astra_mcp.use_client(httpx.Client(base_url="http://127.0.0.1:9"))
    with pytest.raises(Exception, match="not reachable"):
        asyncio.run(astra_mcp.server.call_tool("astra_status", {}))
