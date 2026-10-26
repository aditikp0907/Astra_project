"""Workspaces: a signed-in user sees only their organisations' data (ASTRA_AUTH=on)."""

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.auth import service, workspaces
from app.persistence import database, deletion
from app.persistence.schema import initialize_database

ORIGIN = {"Origin": "http://localhost:5173"}
ADMIN_PASSWORD = "correct-horse-battery"
PASSWORD = "analyst-password-123"

REPORTS = {
    "contoso": "Finding 1: SQL Injection in Login\nRisk: High\nHost: 10.0.0.5\n\nFinding 2: Weak TLS Configuration\nRisk: Low\nHost: 10.0.0.7\n",
    "fabrikam": "Finding 1: Default Admin Password\nRisk: High\nHost: 10.0.0.5\n\nFinding 2: Directory Listing Enabled\nRisk: Low\nHost: 10.0.0.9\n",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "workspaces.db")
    monkeypatch.setenv("ASTRA_AUTH", "on")
    monkeypatch.setenv("ASTRA_ADMIN_USERNAME", "Admin")
    monkeypatch.setenv("ASTRA_ADMIN_PASSWORD", ADMIN_PASSWORD)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)
    monkeypatch.setattr(deletion, "UPLOAD_DIR", tmp_path)
    initialize_database()
    service.ensure_auth_schema()
    service.bootstrap_admin()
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


def token_for(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password}, headers=ORIGIN)
    assert response.status_code == 200, response.text
    return {**ORIGIN, "Authorization": f"Bearer {response.json()['token']}"}


def upload(client, headers, key, organisation, **extra):
    client.current["text"] = REPORTS[key]
    return client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": (f"{key}.pdf", f"%PDF-1.4\n%{key}\n".encode(), "application/pdf")},
        data={"organisation": organisation, "uploaded_by": "Analyst", **extra},
        headers=headers,
    )


@pytest.fixture
def world(client):
    """Two client organisations; Ravi works only for Contoso, Meera for everyone."""
    admin = token_for(client, "admin", ADMIN_PASSWORD)
    contoso = upload(client, admin, "contoso", "Contoso", product="Contoso Shop", product_version="1.0")
    fabrikam = upload(client, admin, "fabrikam", "Fabrikam", product="Fabrikam Portal", product_version="2.0")
    assert contoso.status_code == fabrikam.status_code == 200
    for username, names in (("ravi", ["Contoso"]), ("meera", [])):
        created = client.post(
            "/api/users",
            json={"username": username, "display_name": username.title(), "password": PASSWORD, "role": "analyst", "workspaces": names},
            headers=admin,
        )
        assert created.status_code == 200, created.text
    findings = {f["title"]: f["finding_id"] for f in client.get("/api/findings", headers=admin).json()["findings"]}
    return {
        "admin": admin,
        "ravi": token_for(client, "ravi", PASSWORD),
        "meera": token_for(client, "meera", PASSWORD),
        "contoso_doc": contoso.json()["document_id"],
        "fabrikam_doc": fabrikam.json()["document_id"],
        "findings": findings,
    }


def titles(client, headers):
    return sorted(f["title"] for f in client.get("/api/findings", headers=headers).json()["findings"])


def test_restricted_user_sees_only_their_workspace(client, world):
    assert titles(client, world["ravi"]) == ["SQL Injection in Login", "Weak TLS Configuration"]
    assert len(titles(client, world["meera"])) == 4  # no workspaces assigned: every workspace
    assert len(titles(client, world["admin"])) == 4
    uploads = client.get("/api/uploads", headers=world["ravi"]).json()["uploads"]
    assert [u["organisation"] for u in uploads] == ["Contoso"]
    orgs = client.get("/api/organisations", headers=world["ravi"]).json()["organisations"]
    assert [o["organisation"] for o in orgs] == ["Contoso"]
    me = client.get("/api/auth/me", headers=world["ravi"]).json()["user"]
    assert me["workspaces"] == ["Contoso"] and me["all_workspaces"] is False


def test_other_workspace_findings_do_not_exist_for_them(client, world):
    other = world["findings"]["Default Admin Password"]
    ravi = world["ravi"]
    assert client.get(f"/api/findings/{other}", headers=ravi).status_code == 404
    assert client.get(f"/api/findings/{other}/remediation", headers=ravi).status_code == 404
    assert client.get(f"/api/remediation-actions/{other}", headers=ravi).status_code == 404
    assert client.get(f"/api/attack-paths/{other}", headers=ravi).status_code == 404
    assert client.get(f"/api/sla/{other}", headers=ravi).status_code == 404
    assert client.get(f"/api/decision-lab/history/{other}", headers=ravi).status_code == 404
    assert client.get(f"/api/findings/{other}/trace", headers=ravi).json()["trace"] is None
    assert client.patch(f"/api/findings/{other}/status", json={"status": "remediated"}, headers=ravi).status_code == 404
    assert client.post(
        "/api/remediation-actions", json={"finding_id": other, "action_title": "x"}, headers=ravi
    ).status_code == 404
    assert client.delete(f"/api/findings/{other}", headers=ravi).status_code == 404
    plan = client.post("/api/remediation/plan", json={"finding_ids": [other]}, headers=ravi).json()
    assert plan["plans"] == {}
    # Still there for the admin.
    assert client.get(f"/api/findings/{other}", headers=world["admin"]).status_code == 200


def test_uploads_products_and_tracker_respect_workspaces(client, world):
    ravi = world["ravi"]
    assert client.post("/api/tracker/packages", json={"document_id": world["fabrikam_doc"]}, headers=ravi).status_code == 404
    assert client.post(
        "/api/tracker/retest", json={"original_id": world["contoso_doc"], "retest_id": world["fabrikam_doc"]}, headers=ravi
    ).status_code == 404
    assert client.delete(f"/api/uploads/{world['fabrikam_doc']}", headers=ravi).status_code == 404
    products = client.get("/api/products", headers=ravi).json()["products"]
    assert [p["name"] for p in products] == ["Contoso Shop"]
    fabrikam_product = next(
        p["product_id"] for p in client.get("/api/products", headers=world["admin"]).json()["products"] if p["name"] == "Fabrikam Portal"
    )
    assert client.get(f"/api/products/{fabrikam_product}/journey", headers=ravi).status_code == 404
    assert client.delete(f"/api/products/{fabrikam_product}", headers=ravi).status_code == 404
    packages = client.post("/api/tracker/packages", json={}, headers=ravi).json()
    assert packages["progress"]["findings"] == 2


def test_cannot_upload_or_enter_into_another_workspace(client, world):
    denied = upload(client, world["ravi"], "fabrikam", "Fabrikam")
    assert denied.status_code == 403
    assert upload(client, world["ravi"], "contoso", "Contoso").status_code == 200
    assert upload(client, world["meera"], "fabrikam", "Fabrikam").status_code == 200


def test_cross_workspace_actions_need_full_access(client, world):
    ravi = world["ravi"]
    assert client.post("/api/data/delete-all", json={"confirm": "DELETE ALL"}, headers=ravi).status_code == 403
    assert client.post("/api/findings/correlate", headers=ravi).status_code == 403
    assert client.post("/api/audit/risk-register/import", json={"entries": [{"cve_id": "CVE-2021-44228"}]}, headers=ravi).status_code == 403
    assert len(titles(client, world["admin"])) == 4  # nothing was deleted


def test_assets_are_limited_and_shared_hosts_are_protected(client, world):
    ravi = world["ravi"]
    keys = sorted(a["asset_key"] for a in client.get("/api/assets", headers=ravi).json()["assets"])
    assert keys == ["10.0.0.5", "10.0.0.7"]
    # 10.0.0.9 belongs to Fabrikam only.
    assert client.put("/api/assets/10.0.0.9", json={"owner": "x"}, headers=ravi).status_code == 404
    # 10.0.0.5 has findings in both workspaces, so only someone who sees both may change it.
    assert client.put("/api/assets/10.0.0.5", json={"owner": "x"}, headers=ravi).status_code == 403
    assert client.put("/api/assets/10.0.0.7", json={"owner": "Web Team"}, headers=ravi).status_code == 200


def test_admin_assigns_and_changes_workspaces(client, world):
    admin = world["admin"]
    users = client.get("/api/users", headers=admin).json()
    assert {"Contoso", "Fabrikam"} <= set(users["organisations"])
    ravi = next(u for u in users["users"] if u["username"] == "ravi")
    assert ravi["workspaces"] == ["Contoso"]
    changed = client.patch(f"/api/users/{ravi['id']}", json={"workspaces": ["Fabrikam"]}, headers=admin)
    assert changed.status_code == 200 and changed.json()["user"]["workspaces"] == ["Fabrikam"]
    assert titles(client, world["ravi"]) == ["Default Admin Password", "Directory Listing Enabled"]
    # A non-admin cannot change workspaces.
    assert client.patch(f"/api/users/{ravi['id']}", json={"workspaces": []}, headers=world["meera"]).status_code == 403


def test_without_sign_in_there_is_no_scope():
    assert workspaces.current_scope() is None
    assert workspaces.allows("anything")
    token = workspaces.set_scope(frozenset({"contoso"}))
    try:
        assert workspaces.allows(" Contoso ") and not workspaces.allows("Fabrikam") and not workspaces.allows(None)
        with workspaces.unscoped():
            assert workspaces.allows("Fabrikam")
        assert not workspaces.allows("Fabrikam")
    finally:
        workspaces.reset_scope(token)
