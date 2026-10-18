"""
Demo environment: a fictional organisation with real CVEs.

For demonstrations and talks. Everything ASTRA would normally receive from
an organisation is fictional and labelled as such: the company (Northwind
Health), its assets (documentation-range IP addresses), the report findings
and the risk decisions. Everything ASTRA would look up is real:

- No CVSS, EPSS or KEV value is written here. Findings with a CVE start
  with that evidence unknown, and the normal intelligence refresh fetches
  it from NVD, FIRST EPSS and CISA KEV, so the demo shows ASTRA's
  continuous reassessment happening live.
- The two report findings without a CVE carry the CVSS a penetration
  tester assigned in the (fictional) report, as real report findings do.
- KEV status at each risk decision's date is derived from the CVE's real
  KEV listing date, exactly as the risk register import does, so decision
  integrity flags only decisions that the real evidence has overtaken.

The demo is idempotent (loading twice changes nothing) and removable.
"""

from datetime import date, datetime, timedelta, timezone

from app.assets.inventory import apply_inventory, save_asset_context
from app.domain.errors.models import AstraError
from app.domain.models.canonical_finding import (
    AssetContext,
    CanonicalFinding,
    VulnerabilityContext,
)
from app.enrichment.kev_service import fetch_kev_catalog
from app.governance.decision_integrity import record_risk_decision, review_decisions
from app.governance.risk_register_audit import parse_date
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema
from app.persistence.repository import FindingRepository
from app.reasoning.engine import LOW_CONFIDENCE, calculate_priority

ORGANISATION = "Northwind Health (fictional)"
SOURCE = "Demo VAPT report: Northwind Health (fictional)"
PREFIX = "DEMO-"

# Organisational context: what an analyst would record in the inventory.
# 203.0.113.0/24 is a documentation range (RFC 5737) and never routable.
ASSETS = [
    {"asset_name": "patient-portal", "asset_ip": "203.0.113.10", "internet_facing": True,
     "criticality": "critical", "data_sensitivity": "critical", "owner": "Digital Services",
     "notes": "Public patient portal; stores appointment and health records."},
    {"asset_name": "vpn-gateway", "asset_ip": "203.0.113.20", "internet_facing": True,
     "criticality": "critical", "data_sensitivity": "high", "owner": "Network Engineering",
     "notes": "Remote access for all staff."},
    {"asset_name": "mail-gateway", "asset_ip": "203.0.113.30", "internet_facing": True,
     "criticality": "high", "data_sensitivity": "high", "owner": "IT Operations",
     "notes": "Inbound and outbound mail."},
    {"asset_name": "hr-system", "asset_ip": "10.20.4.15", "internet_facing": False,
     "criticality": "high", "data_sensitivity": "critical", "owner": "People Systems",
     "notes": "HR application and employee records."},
    {"asset_name": "build-server", "asset_ip": "10.20.8.40", "internet_facing": False,
     "criticality": "medium", "data_sensitivity": "medium", "owner": "Platform Engineering",
     "notes": "CI pipelines and the internal message broker."},
    {"asset_name": "print-server", "asset_ip": "10.20.9.12", "internet_facing": False,
     "criticality": "low", "data_sensitivity": "low", "owner": "IT Operations",
     "notes": "Office printing."},
    {"asset_name": "legacy-file-share", "asset_ip": "10.20.2.7", "internet_facing": False,
     "criticality": "medium", "data_sensitivity": "high", "owner": "IT Operations",
     "notes": "Windows file server awaiting decommission."},
    # dev-sandbox (10.30.1.50) is deliberately left out of the inventory, so
    # the demo shows a finding whose context is unknown.
]

ASSET_IPS = {asset["asset_name"]: asset["asset_ip"] for asset in ASSETS}
ASSET_IPS["dev-sandbox"] = "10.30.1.50"

# (id, asset, CVE or None, title, report CVSS for findings without a CVE, CWE)
FINDINGS = [
    ("001", "patient-portal", "CVE-2021-44228", "Apache Log4j2 JNDI remote code execution (Log4Shell)", None, None),
    ("002", "patient-portal", "CVE-2023-44487", "HTTP/2 Rapid Reset denial of service", None, None),
    ("003", "vpn-gateway", "CVE-2023-4966", "Citrix NetScaler Gateway session token disclosure (Citrix Bleed)", None, None),
    ("004", "vpn-gateway", "CVE-2024-3400", "PAN-OS GlobalProtect command injection", None, None),
    ("005", "mail-gateway", "CVE-2021-26855", "Microsoft Exchange Server SSRF (ProxyLogon)", None, None),
    ("006", "mail-gateway", "CVE-2023-23397", "Microsoft Outlook elevation of privilege", None, None),
    ("007", "hr-system", "CVE-2022-22965", "Spring Framework remote code execution (Spring4Shell)", None, None),
    ("008", "hr-system", "CVE-2022-3602", "OpenSSL X.509 email address buffer overflow", None, None),
    ("009", "build-server", "CVE-2023-46604", "Apache ActiveMQ OpenWire remote code execution", None, None),
    ("010", "build-server", "CVE-2023-27522", "Apache HTTP Server mod_proxy_uwsgi HTTP response splitting", None, None),
    ("011", "print-server", "CVE-2021-34527", "Windows Print Spooler remote code execution (PrintNightmare)", None, None),
    ("012", "legacy-file-share", "CVE-2017-0144", "Windows SMBv1 remote code execution (EternalBlue)", None, None),
    ("013", "legacy-file-share", "CVE-2019-0708", "Remote Desktop Services remote code execution (BlueKeep)", None, None),
    ("014", "dev-sandbox", "CVE-2023-38545", "curl SOCKS5 heap buffer overflow", None, None),
    ("015", "build-server", None, "Jenkins administrator account uses default credentials", 9.8, "CWE-1392"),
    ("016", "mail-gateway", None, "TLS 1.0 and 1.1 enabled on the SMTP service", 5.3, "CWE-327"),
    # Severe on paper, little evidence of exploitation: these show ASTRA
    # ranking a "High" CVSS finding below an actively exploited one.
    ("017", "print-server", "CVE-2023-31484", "Perl CPAN.pm does not verify TLS certificates", None, None),
    ("018", "hr-system", "CVE-2022-40674", "libexpat use-after-free in doContent", None, None),
    ("019", "legacy-file-share", "CVE-2023-0464", "OpenSSL excessive resource use verifying X.509 policy constraints", None, None),
    ("020", "dev-sandbox", "CVE-2023-29491", "ncurses memory corruption via malformed terminfo", None, None),
]


def _decisions(today: date) -> list[dict]:
    """Risk decisions the fictional organisation recorded in the past."""
    return [
        {"id": "003", "decision": "accepted", "decided": "2023-09-15", "expiry": None,
         "reason": "Gateway replacement planned for Q1; MFA enforced for all remote users."},
        {"id": "009", "decision": "deferred", "decided": "2023-10-20", "expiry": None,
         "reason": "Broker reachable only from the build network; patch with the next platform upgrade."},
        {"id": "011", "decision": "accepted", "decided": "2024-02-01", "expiry": "2025-06-30",
         "reason": "Spooler required for legacy label printers until they are replaced."},
        {"id": "014", "decision": "accepted", "decided": "2024-06-01", "expiry": "2024-12-31",
         "reason": "Sandbox is isolated and rebuilt weekly."},
        {"id": "019", "decision": "deferred", "decided": (today - timedelta(days=30)).isoformat(),
         "expiry": (today + timedelta(days=120)).isoformat(),
         "reason": "Fix ships with the next quarterly HR system release."},
    ]


def _finding_id(suffix: str) -> str:
    return f"{PREFIX}{suffix}"


async def load_demo(today: date | None = None) -> dict:
    """Create the demo organisation. Safe to call more than once."""
    today = today or datetime.now(timezone.utc).date()
    repository = FindingRepository()
    ensure_history_schema()

    for asset in ASSETS:
        save_asset_context(asset["asset_name"], repository, **asset)

    created = 0
    for suffix, asset, cve_id, title, report_cvss, cwe in FINDINGS:
        finding_id = _finding_id(suffix)
        if repository.get_canonical(finding_id) is not None:
            continue

        finding = CanonicalFinding(
            finding_id=finding_id,
            title=title,
            description=(
                f"Demo finding for {ORGANISATION}. "
                + ("Threat intelligence is fetched live from NVD, EPSS and CISA KEV."
                   if cve_id
                   else "Severity as assigned in the fictional penetration-test report.")
            ),
            vulnerability=VulnerabilityContext(
                cve_id=cve_id, cvss_score=report_cvss, cwe_id=cwe
            ),
            asset=AssetContext(asset_name=asset, asset_ip=ASSET_IPS[asset]),
            source_name=SOURCE,
            requires_review=True,
        )
        apply_inventory(finding)
        finding.assessment = calculate_priority(finding)
        if (finding.assessment.confidence or 0) < LOW_CONFIDENCE:
            finding.requires_review = True
        repository.save(finding)
        created += 1

    # KEV status on each decision date comes from the real listing date.
    try:
        kev_by_cve = (await fetch_kev_catalog())["by_cve"]
        kev_available = True
    except AstraError:
        kev_by_cve, kev_available = {}, False

    decisions = 0
    with get_connection() as connection:
        existing = {
            row["finding_id"]
            for row in connection.execute(
                "SELECT DISTINCT finding_id FROM risk_acceptances WHERE finding_id LIKE ?",
                (f"{PREFIX}%",),
            )
        }

    for item in _decisions(today):
        finding_id = _finding_id(item["id"])
        if finding_id in existing:
            continue
        finding = repository.get_canonical(finding_id)
        if finding is None:
            continue

        decided = date.fromisoformat(item["decided"])
        kev_entry = kev_by_cve.get(finding.vulnerability.cve_id or "")
        kev_added, _ = parse_date(kev_entry.get("dateAdded")) if kev_entry else (None, False)
        if not kev_available:
            kev_at_decision = None
        elif kev_entry is None:
            kev_at_decision = False
        else:
            kev_at_decision = kev_added <= decided if kev_added else None

        record_risk_decision(
            finding,
            decision=item["decision"],
            reason=item["reason"],
            expiry_date=item["expiry"],
            evidence={
                "priority": None,
                "astra_score": None,
                "kev_listed": kev_at_decision,
                "epss_score": None,
                "model_version": None,
            },
            decided_at=decided.isoformat(),
            source="demo",
        )
        decisions += 1

    review = review_decisions(repository, today=today)

    return {
        "organisation": ORGANISATION,
        "findings": created,
        "assets": len(ASSETS) + 1,
        "decisions": decisions,
        "decisions_flagged": review["newly_flagged"],
        "kev_catalog": "available" if kev_available else "unavailable",
    }


def remove_demo() -> dict:
    """Delete every demo finding, its history and the demo assets."""
    ensure_history_schema()
    pattern = f"{PREFIX}%"
    keys = [asset["asset_name"] for asset in ASSETS]

    with get_connection() as connection:
        findings = connection.execute(
            "DELETE FROM findings WHERE finding_id LIKE ?", (pattern,)
        ).rowcount
        connection.execute("DELETE FROM risk_acceptances WHERE finding_id LIKE ?", (pattern,))
        connection.execute("DELETE FROM prioritization_history WHERE finding_id LIKE ?", (pattern,))
        # Only "?" placeholders are formatted in; the keys are bound.
        connection.execute(
            f"DELETE FROM assets WHERE asset_key IN ({', '.join('?' for _ in keys)})",  # nosec B608
            keys,
        )

    return {"removed_findings": findings}
