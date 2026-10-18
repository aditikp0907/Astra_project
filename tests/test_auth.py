"""Sign-in, roles and user management (ASTRA_AUTH=on)."""

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import security
from app.auth import service
from app.persistence import database
from app.persistence.schema import initialize_database

ORIGIN = {"Origin": "http://localhost:5173"}
ADMIN_PASSWORD = "correct-horse-battery"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "auth.db")
    monkeypatch.setenv("ASTRA_AUTH", "on")
    monkeypatch.setenv("ASTRA_ADMIN_USERNAME", "Admin")
    monkeypatch.setenv("ASTRA_ADMIN_PASSWORD", ADMIN_PASSWORD)
    monkeypatch.setattr(security, "_rate_limiter", security._RateLimiter())
    initialize_database()
    service.ensure_auth_schema()
    service.bootstrap_admin()
    return TestClient(main.app, raise_server_exceptions=False)


def sign_in(client, username, password):
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}, headers=ORIGIN
    )
    return response


def bearer(token):
    return {**ORIGIN, "Authorization": f"Bearer {token}"}


def admin_token(client):
    response = sign_in(client, "admin", ADMIN_PASSWORD)
    assert response.status_code == 200, response.text
    return response.json()["token"]


def test_everything_needs_sign_in_except_the_public_endpoints(client):
    assert client.get("/api/findings").status_code == 401
    assert client.post("/api/findings/reassess", headers=ORIGIN).status_code == 401
    assert client.get("/api/auth/config").json() == {"auth_enabled": True}
    assert client.get("/api/health").status_code == 200


def test_admin_is_created_from_the_environment_and_can_sign_in(client):
    token = admin_token(client)
    me = client.get("/api/auth/me", headers=bearer(token)).json()
    assert me["user"]["username"] == "admin"
    assert me["user"]["role"] == "admin"
    assert client.get("/api/findings", headers=bearer(token)).status_code == 200


def test_wrong_password_and_unknown_user_look_the_same(client):
    wrong = sign_in(client, "admin", "not-the-password")
    unknown = sign_in(client, "nobody", "not-the-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]


def test_passwords_and_tokens_are_not_stored_in_plain_text(client):
    token = admin_token(client)
    with database.get_connection() as connection:
        user = connection.execute("SELECT password_hash FROM users").fetchone()
        session = connection.execute("SELECT token_hash FROM user_sessions").fetchone()
    assert ADMIN_PASSWORD not in user["password_hash"]
    assert user["password_hash"].startswith("scrypt$")
    assert session["token_hash"] != token


def test_viewer_can_read_but_not_change(client):
    admin = admin_token(client)
    created = client.post(
        "/api/users",
        json={"username": "ravi", "display_name": "Ravi Kumar", "password": "viewer-password-1", "role": "viewer"},
        headers=bearer(admin),
    )
    assert created.status_code == 200, created.text

    viewer = sign_in(client, "ravi", "viewer-password-1").json()["token"]
    assert client.get("/api/findings", headers=bearer(viewer)).status_code == 200
    blocked = client.post("/api/findings/reassess", headers=bearer(viewer))
    assert blocked.status_code == 403
    assert client.get("/api/users", headers=bearer(viewer)).status_code == 403


def test_signed_in_user_is_recorded_as_the_uploader(client, monkeypatch):
    monkeypatch.setattr(
        main,
        "extract_pdf_document",
        lambda path: {
            "text": "Finding 1: Weak TLS\nSeverity: Low\nHost: 10.0.0.9\n",
            "page_count": 1, "ocr_pages": [], "ocr_engine": None, "warnings": [],
        },
    )
    monkeypatch.setattr(main, "ai_extraction_available", lambda: False)

    async def no_network(finding):
        from app.persistence.repository import FindingRepository
        from app.reasoning.engine import calculate_priority

        finding.assessment = calculate_priority(finding)
        FindingRepository().save(finding)
        return finding, []

    monkeypatch.setattr(main, "assess_canonical_finding", no_network)
    token = admin_token(client)
    response = client.post(
        "/api/documents/upload?extraction=rules",
        files={"file": ("r.pdf", b"%PDF-1.4\n%auth test\n", "application/pdf")},
        # A typed name is ignored: the account decides who uploaded.
        data={"organisation": "Globex", "uploaded_by": "Someone Else"},
        headers=bearer(token),
    )
    assert response.status_code == 200, response.text
    assert response.json()["upload"]["uploaded_by"] == "admin"
    for path in (main.Path(main.__file__).resolve().parents[1] / "data" / "uploads").glob("*.pdf"):
        if path.read_bytes() == b"%PDF-1.4\n%auth test\n":
            path.unlink()


def test_disabling_a_user_ends_their_sessions(client):
    admin = admin_token(client)
    user = client.post(
        "/api/users",
        json={"username": "temp", "display_name": "Temp", "password": "temp-password-1", "role": "analyst"},
        headers=bearer(admin),
    ).json()["user"]
    temp = sign_in(client, "temp", "temp-password-1").json()["token"]
    assert client.get("/api/findings", headers=bearer(temp)).status_code == 200

    client.patch(f"/api/users/{user['id']}", json={"disabled": True}, headers=bearer(admin))

    assert client.get("/api/findings", headers=bearer(temp)).status_code == 401
    assert sign_in(client, "temp", "temp-password-1").status_code == 401


def test_the_last_admin_cannot_lock_everyone_out(client):
    admin = admin_token(client)
    me = client.get("/api/auth/me", headers=bearer(admin)).json()["user"]
    response = client.patch(f"/api/users/{me['id']}", json={"role": "viewer"}, headers=bearer(admin))
    assert response.status_code == 400


def test_weak_passwords_are_rejected(client):
    admin = admin_token(client)
    response = client.post(
        "/api/users",
        json={"username": "weak", "display_name": "Weak", "password": "short", "role": "analyst"},
        headers=bearer(admin),
    )
    assert response.status_code == 400


def test_sign_out_ends_the_session(client):
    token = admin_token(client)
    client.post("/api/auth/logout", headers=bearer(token))
    assert client.get("/api/findings", headers=bearer(token)).status_code == 401


def test_sign_in_is_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("ASTRA_AUTH", raising=False)
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "open.db")
    initialize_database()
    client = TestClient(main.app)
    assert client.get("/api/findings").status_code == 200
    assert client.get("/api/auth/config").json() == {"auth_enabled": False}
