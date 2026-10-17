"""Tests for the risk register audit (KEV and EPSS are stubbed)."""

import asyncio
from datetime import date

import pytest
from fastapi.testclient import TestClient

import app.enrichment.kev_service as kev_service
import app.governance.risk_register_audit as audit
from app.domain.errors.models import AstraError, AstraErrorCode
from app.governance.decision_integrity import decision_status
from app.main import app
from app.persistence.repository import FindingRepository
from tests.test_refresh import sources  # noqa: F401

TODAY = date(2026, 6, 1)
client = TestClient(app)

KEV = {
    # Listed after the register's decision date, used by ransomware.
    "CVE-2023-4966": {
        "cveID": "CVE-2023-4966",
        "dateAdded": "2023-10-18",
        "dueDate": "2023-11-08",
        "knownRansomwareCampaignUse": "Known",
        "vulnerabilityName": "Citrix Bleed",
        "requiredAction": "Apply updates.",
    },
    # Listed before the register's decision date.
    "CVE-2021-44228": {
        "cveID": "CVE-2021-44228",
        "dateAdded": "2021-12-10",
        "dueDate": "2021-12-24",
        "knownRansomwareCampaignUse": "Unknown",
        "vulnerabilityName": "Log4Shell",
    },
}

EPSS = {
    "CVE-2023-4966": {"epss_score": 0.97, "percentile": 0.999, "date": "2026-05-31"},
    "CVE-2024-6387": {"epss_score": 0.45, "percentile": 0.97, "date": "2026-05-31"},
    "CVE-2023-38545": {"epss_score": 0.01, "percentile": 0.70, "date": "2026-05-31"},
}

REGISTER = b"""CVE,Asset,Decision,Decision Date,Expiry Date,Justification
CVE-2023-4966,citrix-gw,Risk accepted,2023-09-01,2027-01-01,Replacement planned
CVE-2021-44228,legacy-erp,Exception approved,2022-03-15,2023-03-15,Vendor out of support
CVE-2024-6387,bastion,Deferred,2024-07-15,,VPN only
CVE-2023-38545,build-agent,Deferred,2023-10-20,,No SOCKS proxy
CVE-2019-0708,old-host,Remediated,2019-06-01,,Patched
,no-cve-row,Accepted,2024-01-01,,
"""


@pytest.fixture
def feeds(monkeypatch):
    state = {"kev_down": False, "epss_down": False}

    async def fake_catalog():
        if state["kev_down"]:
            raise AstraError(
                code=AstraErrorCode.SOURCE_UNAVAILABLE,
                message="CISA KEV could not be reached.",
                source="CISA_KEV",
            )
        return {
            "catalog_version": "test",
            "date_released": "2026-05-31",
            "retrieved_at": "2026-06-01T00:00:00+00:00",
            "by_cve": KEV,
        }

    async def fake_epss(cve_ids):
        if state["epss_down"]:
            return {}, [AstraError(code=AstraErrorCode.SOURCE_UNAVAILABLE,
                                   message="EPSS could not be reached.", source="EPSS")]
        return {c: EPSS[c] for c in cve_ids if c in EPSS}, []

    monkeypatch.setattr(audit, "fetch_kev_catalog", fake_catalog)
    monkeypatch.setattr(audit, "get_epss_batch", fake_epss)
    return state


def run_audit(content=REGISTER):
    return asyncio.run(audit.audit_register(content, today=TODAY))


def by_cve(result):
    return {entry["cve_id"]: entry for entry in result["entries"]}


# ---------------------------------------------------------------- parsing

def test_columns_are_recognised_by_common_names():
    rows, _ = audit.parse_register(
        b"cve_id;hostname;Status;Accepted On;Valid Until\n"
        b"CVE-2024-3400;fw-01;Accepted;2024-02-10;2024-12-31\n"
    )
    assert rows[0]["cve_id"] == "CVE-2024-3400"
    assert rows[0]["asset"] == "fw-01"
    assert rows[0]["decision"] == "accepted"
    assert rows[0]["decision_date"] == "2024-02-10"
    assert rows[0]["expiry_date"] == "2024-12-31"


def test_a_cell_with_several_cves_becomes_several_entries():
    rows, _ = audit.parse_register(b"CVE\n\"CVE-2021-44228, cve-2021-45046\"\n")
    assert [row["cve_id"] for row in rows] == ["CVE-2021-44228", "CVE-2021-45046"]


def test_rows_without_cve_are_skipped_with_a_warning():
    _, warnings = audit.parse_register(REGISTER)
    assert any("without a CVE" in warning for warning in warnings)


def test_missing_cve_column_is_rejected():
    with pytest.raises(audit.RegisterError, match="No CVE column"):
        audit.parse_register(b"Asset,Decision\nhost,accepted\n")


@pytest.mark.parametrize(
    "text, expected, ambiguous",
    [
        ("2024-02-10", date(2024, 2, 10), False),
        ("2024-02-10T08:00:00Z", date(2024, 2, 10), False),
        ("25/12/2023", date(2023, 12, 25), False),
        ("12/25/2023", date(2023, 12, 25), False),
        ("10-Oct-2023", date(2023, 10, 10), False),
        ("03/10/2023", None, True),  # day/month or month/day: unknown
        ("soon", None, False),
        ("", None, False),
    ],
)
def test_dates_are_parsed_without_guessing(text, expected, ambiguous):
    assert audit.parse_date(text) == (expected, ambiguous)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Risk accepted", "accepted"),
        ("Exception approved", "accepted"),
        ("Deferred to Q3", "deferred"),
        ("Remediated", "closed"),
        ("False positive", "closed"),
        ("", "unknown"),
        ("In review", "unknown"),
    ],
)
def test_decisions_are_normalised(raw, expected):
    assert audit.normalise_decision(raw) == expected


# ---------------------------------------------------------------- verdicts

def test_exploited_after_acceptance(feeds):
    entry = by_cve(run_audit())["CVE-2023-4966"]
    assert entry["verdict"] == "exploited_after_decision"
    assert entry["exposed_since"] == "2023-10-18"
    assert entry["days_exposed"] == (TODAY - date(2023, 10, 18)).days
    assert entry["known_ransomware_use"] is True
    assert entry["past_cisa_due_date"] is True
    assert entry["expired"] is False


def test_accepted_while_already_exploited(feeds):
    entry = by_cve(run_audit())["CVE-2021-44228"]
    assert entry["verdict"] == "accepted_while_exploited"
    assert entry["accepted_after_listing_days"] == (date(2022, 3, 15) - date(2021, 12, 10)).days
    assert entry["days_exposed"] == (TODAY - date(2022, 3, 15)).days
    assert entry["known_ransomware_use"] is False
    assert entry["expired"] is True


def test_not_listed_entries_use_epss(feeds):
    entries = by_cve(run_audit())
    assert entries["CVE-2024-6387"]["verdict"] == "elevated_likelihood"
    assert entries["CVE-2023-38545"]["verdict"] == "no_known_exploitation"
    assert entries["CVE-2024-6387"]["days_exposed"] is None


def test_closed_entries_are_not_counted(feeds):
    result = run_audit()
    assert by_cve(result)["CVE-2019-0708"]["verdict"] == "closed"
    summary = result["summary"]
    assert summary["total_entries"] == 5
    assert summary["open_risks"] == 4
    assert summary["known_exploited"] == 2
    assert summary["exploited_after_decision"] == 1
    assert summary["accepted_while_exploited"] == 1
    assert summary["ransomware_linked"] == 1
    assert summary["longest_exposure_cve"] == "CVE-2021-44228"


def test_most_serious_entries_come_first(feeds):
    verdicts = [entry["verdict"] for entry in run_audit()["entries"]]
    assert verdicts[:2] == ["accepted_while_exploited", "exploited_after_decision"]
    assert verdicts[-1] == "closed"


def test_kev_outage_leaves_exploitation_unknown(feeds):
    feeds["kev_down"] = True
    result = run_audit()
    entry = by_cve(result)["CVE-2023-4966"]
    assert entry["kev_listed"] is None
    assert entry["known_ransomware_use"] is None
    assert result["summary"]["known_exploited"] == 0
    assert result["sources"]["kev"]["available"] is False
    assert any("CISA KEV" in error for error in result["source_errors"])


def test_epss_outage_leaves_scores_unknown(feeds):
    feeds["epss_down"] = True
    result = run_audit()
    assert by_cve(result)["CVE-2024-6387"]["verdict"] == "unknown"
    assert result["summary"]["epss_unavailable"] == 4  # open risks only


# ---------------------------------------------------------------- API

def test_audit_endpoint(feeds):
    response = client.post(
        "/api/audit/risk-register",
        files={"file": ("register.csv", REGISTER, "text/csv")},
    )
    assert response.status_code == 200
    assert response.json()["summary"]["known_exploited"] == 2


def test_audit_endpoint_rejects_other_files(feeds):
    response = client.post(
        "/api/audit/risk-register",
        files={"file": ("report.pdf", b"%PDF-1.7", "application/pdf")},
    )
    assert response.status_code == 400


def test_audit_endpoint_explains_unreadable_registers(feeds):
    response = client.post(
        "/api/audit/risk-register",
        files={"file": ("register.csv", b"Asset\nhost\n", "text/csv")},
    )
    assert response.status_code == 400
    assert "No CVE column" in response.json()["detail"]


def test_sample_register_is_auditable():
    response = client.get("/api/audit/sample-register")
    assert response.status_code == 200
    rows, _ = audit.parse_register(response.text.encode())
    assert len(rows) >= 10


# ---------------------------------------------------------------- import

def test_import_tracks_entries_and_flags_stale_decisions(feeds, sources):
    sources.kev = True  # the enrichment pipeline now sees both as KEV-listed
    entries = [
        e for e in run_audit()["entries"]
        if e["cve_id"] in ("CVE-2023-4966", "CVE-2021-44228")
    ]

    result = asyncio.run(audit.import_entries(entries, today=TODAY))
    assert result["imported"] == 2

    repository = FindingRepository()
    citrix = repository.get_canonical(audit.register_finding_id("CVE-2023-4966", "citrix-gw"))
    log4j = repository.get_canonical(audit.register_finding_id("CVE-2021-44228", "legacy-erp"))

    # Listed after acceptance: the decision is stale.
    citrix_status = decision_status(citrix, today=TODAY)
    assert citrix_status["status"] == "stale"
    assert "newly_kev_listed" in citrix_status["reasons"]
    assert citrix_status["decided_at"].startswith("2023-09-01")

    # Accepted while already listed: KEV did not change since the decision.
    log4j_status = decision_status(log4j, today=TODAY)
    assert "newly_kev_listed" not in log4j_status["reasons"]
    assert log4j_status["evidence_at_decision"]["kev_listed"] is True

    assert result["decisions_flagged"] >= 1


def test_reimport_does_not_duplicate(feeds, sources):
    entries = [e for e in run_audit()["entries"] if e["cve_id"] == "CVE-2023-4966"]
    asyncio.run(audit.import_entries(entries, today=TODAY))
    second = asyncio.run(audit.import_entries(entries, today=TODAY))
    assert second["imported"] == 0
    assert second["already_tracked"] == 1


def test_import_endpoint_skips_closed_entries(feeds, sources):
    response = client.post(
        "/api/audit/risk-register/import",
        json={"entries": [{"cve_id": "CVE-2019-0708", "decision": "closed"}]},
    )
    assert response.status_code == 200
    assert response.json()["skipped"] == 1


# ---------------------------------------------------------------- KEV cache

def test_kev_catalog_is_cached_and_survives_an_outage(monkeypatch):
    calls = {"count": 0, "fail": False}

    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "catalogVersion": "v1",
                "dateReleased": "2026-05-31",
                "vulnerabilities": [{"cveID": "CVE-2023-4966", "dateAdded": "2023-10-18"}],
            }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            calls["count"] += 1
            if calls["fail"]:
                raise kev_service.httpx.ConnectError("down")
            return FakeResponse()

    monkeypatch.setattr(kev_service.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(kev_service, "_cache", {"fetched_at": 0.0, "catalog": None})

    first = asyncio.run(kev_service.get_kev("cve-2023-4966"))
    asyncio.run(kev_service.get_kev("CVE-2021-44228"))
    assert first["kev_listed"] is True
    assert calls["count"] == 1

    # Expired cache plus an outage: the last good catalogue is used.
    kev_service._cache["fetched_at"] = -kev_service.CACHE_SECONDS * 2
    calls["fail"] = True
    assert asyncio.run(kev_service.get_kev("CVE-2023-4966"))["kev_listed"] is True
