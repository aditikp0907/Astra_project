"""
Security tests for the ASTRA API (OWASP Top 10 controls).

Each test attempts the attack and asserts it is blocked.
"""

import pytest
from fastapi.testclient import TestClient

import app.main as main
import app.persistence.database as database
import app.security as security
from app.domain.errors.models import AstraError, AstraErrorCode
from app.persistence.schema import initialize_database

UPLOADS = main.Path(main.__file__).resolve().parents[1] / "data" / "uploads"
UI_ORIGIN = "http://localhost:5173"
PDF = b"%PDF-1.4\n%test\n"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "security.db")
    initialize_database()
    # No real PDF parsing, AI or network in these tests.
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {"text": "", "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": []},
    )
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    return TestClient(main.app, raise_server_exceptions=False)


def upload(client, filename, content=PDF, origin=UI_ORIGIN, **headers):
    if origin:
        headers["Origin"] = origin
    return client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (filename, content, "application/pdf")},
        headers=headers,
    )


def stored_pdfs():
    return set(UPLOADS.glob("*.pdf")) if UPLOADS.exists() else set()


def remove_new(before):
    for path in stored_pdfs() - before:
        path.unlink(missing_ok=True)


# ------------------------------------------------------------
# A01 / A03: path traversal in uploads
# ------------------------------------------------------------

@pytest.mark.parametrize(
    "filename",
    [
        "../../escape_test.pdf",
        "..\\..\\escape_test.pdf",
        "C:\\Windows\\Temp\\escape_test.pdf",
        "/tmp/escape_test.pdf",
    ],
)
def test_upload_filename_cannot_escape_upload_folder(client, filename):
    before = stored_pdfs()
    project_root = UPLOADS.parents[1]

    response = upload(client, filename)

    assert response.status_code == 200
    body = response.json()
    assert body["filename"] == "escape_test.pdf"
    assert "path" not in body

    new_files = stored_pdfs() - before
    assert [p.name for p in new_files] == [f"{body['document_id']}.pdf"]
    assert not (project_root / "escape_test.pdf").exists()
    assert not (project_root.parent / "escape_test.pdf").exists()
    remove_new(before)


# ------------------------------------------------------------
# A04: upload validation and limits
# ------------------------------------------------------------

def test_non_pdf_content_is_rejected(client):
    before = stored_pdfs()
    response = upload(client, "report.pdf", content=b"MZ\x90\x00 not a pdf")
    assert response.status_code == 400
    assert stored_pdfs() == before


def test_oversized_upload_is_rejected(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 1024)
    before = stored_pdfs()
    response = upload(client, "big.pdf", content=PDF + b"0" * 4096)
    assert response.status_code == 413
    assert stored_pdfs() == before


def test_oversized_request_is_rejected_before_processing(client, monkeypatch):
    monkeypatch.setattr(security, "MAX_REQUEST_BYTES", 100)
    response = client.post(
        "/api/assess",
        json={"title": "x" * 500},
        headers={"Origin": UI_ORIGIN},
    )
    assert response.status_code == 413


def test_upload_rate_limit(client, monkeypatch):
    monkeypatch.setitem(security.RATE_LIMITS, "upload", (2, 60))
    before = stored_pdfs()
    statuses = [upload(client, "r.pdf").status_code for _ in range(3)]
    remove_new(before)
    assert statuses == [200, 200, 429]


# ------------------------------------------------------------
# A01: cross-site request forgery
# ------------------------------------------------------------

def test_cross_origin_write_is_blocked(client):
    response = client.post(
        "/api/findings/reassess", headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "origin_not_allowed"


def test_cross_origin_form_upload_is_blocked(client):
    before = stored_pdfs()
    response = upload(client, "r.pdf", origin="https://evil.example")
    assert response.status_code == 403
    assert stored_pdfs() == before


def test_cross_site_request_without_origin_is_blocked(client):
    response = client.post(
        "/api/findings/reassess", headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert response.status_code == 403


def test_ui_origin_and_non_browser_clients_are_allowed(client):
    assert client.post(
        "/api/findings/reassess", headers={"Origin": UI_ORIGIN}
    ).status_code == 200
    assert client.post("/api/findings/reassess").status_code == 200


def test_reads_are_not_origin_restricted(client):
    response = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert response.status_code == 200
    # ...but CORS does not let that origin read the response.
    assert "access-control-allow-origin" not in response.headers


# ------------------------------------------------------------
# A05: security headers and error handling
# ------------------------------------------------------------

def test_security_headers_present(client):
    response = client.get("/api/health")
    for header in (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Content-Security-Policy",
        "Referrer-Policy",
        "X-Request-ID",
    ):
        assert header in response.headers


def test_cors_allows_ui_origin_only(client):
    allowed = client.options(
        "/api/assess",
        headers={"Origin": UI_ORIGIN, "Access-Control-Request-Method": "POST"},
    )
    denied = client.options(
        "/api/assess",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == UI_ORIGIN
    assert "access-control-allow-origin" not in denied.headers
    assert allowed.headers.get("access-control-allow-credentials") != "true"


def test_unhandled_errors_do_not_leak_details(client, monkeypatch):
    def explode():
        raise RuntimeError("secret internal path C:/astra/db")

    monkeypatch.setattr(main.FindingRepository, "list_all", lambda self: explode())
    response = client.get("/api/findings")

    assert response.status_code == 500
    assert "secret internal path" not in response.text
    assert response.json()["detail"]["request_id"] == response.headers["X-Request-ID"]


def test_pipeline_error_details_are_stripped():
    error = AstraError(
        code=AstraErrorCode.DATABASE_ERROR,
        message="Failed to persist ASTRA finding.",
        details={"finding_id": "F1", "error": "sqlite3.OperationalError: disk I/O"},
    )
    data = main.serialize_error(error)
    assert "error" not in data["details"]
    assert data["details"]["finding_id"] == "F1"


# ------------------------------------------------------------
# A03: input validation
# ------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_id",
    ["../../etc/passwd", "CVE-2024-1&apiKey=x", "notacve", "CVE-24-1"],
)
def test_invalid_cve_ids_are_rejected_before_any_lookup(client, monkeypatch, bad_id):
    async def must_not_call(cve_id):
        raise AssertionError("external lookup attempted")

    monkeypatch.setattr(main, "get_cve", must_not_call)
    response = client.get(f"/api/enrichment/cve/{bad_id}")
    assert response.status_code in (404, 422)


def test_overlong_text_fields_are_rejected(client):
    response = client.post(
        "/api/findings/X/review",
        json={"decision": "accept", "notes": "x" * 6000},
        headers={"Origin": UI_ORIGIN},
    )
    assert response.status_code == 422


def test_display_names_are_sanitised():
    assert security.safe_display_name("..\\..\\a\x00b.pdf") == "ab.pdf"
    assert security.safe_display_name("") == "upload.pdf"
    assert len(security.safe_display_name("a" * 500 + ".pdf")) == 200
