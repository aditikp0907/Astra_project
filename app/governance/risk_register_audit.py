"""
Risk register audit: are the risks you accepted being exploited right now?

Organisations keep lists of vulnerabilities they decided not to fix yet:
accepted risks, deferrals, exceptions. Those decisions are rarely revisited.
This audit takes such a list (CSV) and checks every CVE against the CISA
Known Exploited Vulnerabilities catalogue and FIRST EPSS, then reports:

- risks that became known-exploited AFTER they were accepted,
- risks that were accepted while ALREADY known-exploited,
- risks used in ransomware campaigns,
- how many days each one has been exploited while the decision stood,
- risks past the remediation deadline CISA set for US federal agencies.

Every fact comes from the official source and is returned with it. Values
the register does not contain (for example, an unreadable decision date)
stay unknown; the audit never guesses them.
"""

import csv
import io
import re
import statistics
from datetime import date, datetime, timezone

from app.domain.errors.models import AstraError
from app.enrichment.epss_service import EPSS_API_URL, get_epss_batch
from app.enrichment.kev_service import KEV_API_URL, fetch_kev_catalog

MAX_ROWS = 5000

# FIRST describes EPSS >= 0.1 as a common operational threshold; it is used
# here only to label "elevated" likelihood, never to set a score.
ELEVATED_EPSS = 0.10

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

COLUMN_ALIASES = {
    "cve": {"cve", "cve_id", "cve_ids", "cves", "cveid", "vulnerability", "vuln_id", "vulnerability_id"},
    "asset": {"asset", "asset_name", "hostname", "host", "system", "application", "app", "server", "target"},
    "title": {"title", "name", "finding", "summary", "issue"},
    "decision": {"decision", "status", "risk_decision", "treatment", "state", "risk_status", "resolution"},
    "decision_date": {
        "decision_date", "accepted_on", "accepted_date", "date_accepted", "acceptance_date",
        "decided_on", "approval_date", "approved_on", "date", "created", "created_at",
    },
    "expiry_date": {"expiry", "expiry_date", "expires", "expiration", "expiration_date", "valid_until", "review_date"},
    "owner": {"owner", "risk_owner", "approver", "approved_by", "accepted_by"},
    "reason": {"reason", "justification", "rationale", "notes", "comment", "comments"},
}

ACCEPTED_WORDS = ("accept", "exception", "waive", "tolerat", "risk owner")
DEFERRED_WORDS = ("defer", "postpone", "backlog", "later", "planned", "pending")
CLOSED_WORDS = ("fixed", "remediated", "resolved", "closed", "patched", "mitigated", "false positive")

VERDICT_ORDER = {
    "accepted_while_exploited": 0,
    "exploited_after_decision": 1,
    "exploited": 2,
    "elevated_likelihood": 3,
    "unknown": 4,
    "no_known_exploitation": 5,
    "closed": 6,
}

MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1
)}


class RegisterError(ValueError):
    """The uploaded file cannot be read as a risk register."""


def _normalise_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")


def _map_columns(headers: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for header in headers:
        key = _normalise_header(header)
        for field, aliases in COLUMN_ALIASES.items():
            if field not in mapping and key in aliases:
                mapping[field] = header
    return mapping


def parse_date(value) -> tuple[date | None, bool]:
    """
    Parse a register date. Returns (date, ambiguous).

    ISO and month-name formats are unambiguous. For a/b/yyyy, the order is
    inferred only when one part is above 12; otherwise the date is reported
    as ambiguous and left unknown.
    """
    text = str(value or "").strip()
    if not text:
        return None, False

    match = re.match(r"^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})", text)
    if match:
        try:
            return date(int(match[1]), int(match[2]), int(match[3])), False
        except ValueError:
            return None, False

    match = re.match(r"^(\d{1,2})[-/ ]([A-Za-z]{3})[A-Za-z]*[-/ ,]+(\d{4})$", text)
    if match and match[2].lower() in MONTHS:
        try:
            return date(int(match[3]), MONTHS[match[2].lower()], int(match[1])), False
        except ValueError:
            return None, False

    match = re.match(r"^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$", text)
    if match:
        a, b, year = int(match[1]), int(match[2]), int(match[3])
        try:
            if a > 12:
                return date(year, b, a), False
            if b > 12:
                return date(year, a, b), False
            if a == b:
                return date(year, a, b), False
        except ValueError:
            return None, False
        return None, True

    return None, False


def normalise_decision(value) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return "unknown"
    if any(word in text for word in CLOSED_WORDS):
        return "closed"
    if any(word in text for word in ACCEPTED_WORDS):
        return "accepted"
    if any(word in text for word in DEFERRED_WORDS):
        return "deferred"
    return "unknown"


def _decode(content: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return content.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise RegisterError("The file is not a readable text (CSV) file.")


def parse_register(content: bytes) -> tuple[list[dict], list[str]]:
    """Rows of the register, one per CVE, plus warnings about skipped data."""
    text = _decode(content)
    if not text.strip():
        raise RegisterError("The file is empty.")

    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    headers = reader.fieldnames or []
    columns = _map_columns(headers)
    if "cve" not in columns:
        raise RegisterError(
            "No CVE column found. Add a column named 'CVE' (or 'cve_id', "
            "'vulnerability') containing CVE identifiers."
        )

    rows: list[dict] = []
    warnings: list[str] = []
    skipped = 0
    ambiguous = 0

    for line_number, record in enumerate(reader, start=2):
        def cell(field):
            header = columns.get(field)
            value = record.get(header) if header else None
            return value.strip() if isinstance(value, str) else None

        cves = sorted({match.upper() for match in CVE_RE.findall(cell("cve") or "")})
        if not cves:
            skipped += 1
            continue

        decision_date, decision_ambiguous = parse_date(cell("decision_date"))
        expiry_date, expiry_ambiguous = parse_date(cell("expiry_date"))
        if decision_ambiguous or expiry_ambiguous:
            ambiguous += 1

        for cve in cves:
            rows.append({
                "line": line_number,
                "cve_id": cve,
                "asset": cell("asset") or None,
                "title": cell("title") or None,
                "decision_raw": cell("decision") or None,
                "decision": normalise_decision(cell("decision")),
                "decision_date": decision_date.isoformat() if decision_date else None,
                "expiry_date": expiry_date.isoformat() if expiry_date else None,
                "owner": cell("owner") or None,
                "reason": cell("reason") or None,
            })
            if len(rows) > MAX_ROWS:
                raise RegisterError(f"The register has more than {MAX_ROWS} CVE entries.")

    if not rows:
        raise RegisterError("No CVE identifiers were found in the CVE column.")
    if skipped:
        warnings.append(f"{skipped} row(s) without a CVE identifier were skipped.")
    if ambiguous:
        warnings.append(
            f"{ambiguous} row(s) have dates like 03/04/2024 that could be day/month "
            "or month/day; those dates are treated as unknown. Use YYYY-MM-DD."
        )
    if "decision_date" not in columns:
        warnings.append(
            "No decision date column found, so ASTRA cannot tell whether a CVE was "
            "exploited before or after it was accepted."
        )
    return rows, warnings


def audit_entry(row: dict, kev_entry: dict | None, kev_available: bool,
                epss: dict | None, today: date) -> dict:
    """Assess one register entry against KEV and EPSS."""
    decision_date = date.fromisoformat(row["decision_date"]) if row["decision_date"] else None
    expiry = date.fromisoformat(row["expiry_date"]) if row["expiry_date"] else None

    kev_listed = (kev_entry is not None) if kev_available else None
    kev_added, _ = parse_date(kev_entry.get("dateAdded")) if kev_entry else (None, False)
    kev_due, _ = parse_date(kev_entry.get("dueDate")) if kev_entry else (None, False)
    ransomware = (
        str(kev_entry.get("knownRansomwareCampaignUse", "")).lower() == "known"
        if kev_entry else (False if kev_available else None)
    )

    exposed_since = None
    accepted_after_listing_days = None

    if row["decision"] == "closed":
        verdict = "closed"
    elif kev_listed:
        if decision_date and kev_added and kev_added > decision_date:
            verdict = "exploited_after_decision"
            exposed_since = kev_added
        elif decision_date and kev_added:
            verdict = "accepted_while_exploited"
            exposed_since = decision_date
            accepted_after_listing_days = (decision_date - kev_added).days
        else:
            verdict = "exploited"
            exposed_since = kev_added
    elif kev_listed is None:
        verdict = "unknown"
    elif epss is not None and epss["epss_score"] >= ELEVATED_EPSS:
        verdict = "elevated_likelihood"
    elif epss is not None:
        verdict = "no_known_exploitation"
    else:
        verdict = "unknown"

    open_risk = verdict != "closed"
    return {
        **row,
        "verdict": verdict,
        "kev_listed": kev_listed,
        "kev_date_added": kev_added.isoformat() if kev_added else None,
        "kev_vulnerability_name": kev_entry.get("vulnerabilityName") if kev_entry else None,
        "kev_required_action": kev_entry.get("requiredAction") if kev_entry else None,
        "kev_due_date": kev_due.isoformat() if kev_due else None,
        "past_cisa_due_date": bool(open_risk and kev_due and kev_due < today),
        "known_ransomware_use": ransomware,
        "epss_score": epss["epss_score"] if epss else None,
        "epss_percentile": epss["percentile"] if epss else None,
        "exposed_since": exposed_since.isoformat() if exposed_since else None,
        "days_exposed": (today - exposed_since).days if open_risk and exposed_since else None,
        "accepted_after_listing_days": accepted_after_listing_days,
        "expired": bool(open_risk and expiry and expiry < today),
    }


def summarise(entries: list[dict]) -> dict:
    open_entries = [e for e in entries if e["verdict"] != "closed"]
    exploited = [e for e in open_entries if e["kev_listed"]]
    exposures = [e["days_exposed"] for e in exploited if e["days_exposed"] is not None]
    longest = max(exploited, key=lambda e: e["days_exposed"] or -1, default=None)

    def count(predicate):
        return sum(1 for e in open_entries if predicate(e))

    return {
        "total_entries": len(entries),
        "open_risks": len(open_entries),
        "closed": len(entries) - len(open_entries),
        "known_exploited": len(exploited),
        "exploited_after_decision": count(lambda e: e["verdict"] == "exploited_after_decision"),
        "accepted_while_exploited": count(lambda e: e["verdict"] == "accepted_while_exploited"),
        "ransomware_linked": count(lambda e: e["known_ransomware_use"] is True),
        "past_cisa_due_date": count(lambda e: e["past_cisa_due_date"]),
        "elevated_likelihood": count(lambda e: e["verdict"] == "elevated_likelihood"),
        "expired_decisions": count(lambda e: e["expired"]),
        "unknown": count(lambda e: e["verdict"] == "unknown"),
        "epss_unavailable": count(lambda e: e["epss_score"] is None),
        "longest_exposure_days": longest["days_exposed"] if longest and longest["days_exposed"] is not None else None,
        "longest_exposure_cve": longest["cve_id"] if longest and longest["days_exposed"] is not None else None,
        "median_exposure_days": int(statistics.median(exposures)) if exposures else None,
        "total_exposure_days": sum(exposures),
    }


async def audit_register(content: bytes, today: date | None = None) -> dict:
    """Parse a register and audit every entry. Source outages never fail it."""
    today = today or datetime.now(timezone.utc).date()
    rows, warnings = parse_register(content)
    source_errors: list[str] = []

    try:
        catalog = await fetch_kev_catalog()
        kev_by_cve = catalog["by_cve"]
        kev_available = True
    except AstraError as error:
        catalog, kev_by_cve, kev_available = None, {}, False
        source_errors.append(f"CISA KEV: {error.message}")

    epss_by_cve, epss_errors = await get_epss_batch([row["cve_id"] for row in rows])
    source_errors.extend(f"EPSS: {error.message}" for error in epss_errors)

    entries = [
        audit_entry(row, kev_by_cve.get(row["cve_id"]), kev_available,
                    epss_by_cve.get(row["cve_id"]), today)
        for row in rows
    ]
    entries.sort(key=lambda e: (
        VERDICT_ORDER[e["verdict"]],
        not e["known_ransomware_use"],
        -(e["days_exposed"] or 0),
        -(e["epss_score"] or 0),
    ))

    epss_dates = sorted({v["date"] for v in epss_by_cve.values() if v.get("date")})
    return {
        "audited_on": today.isoformat(),
        "summary": summarise(entries),
        "entries": entries,
        "warnings": warnings,
        "source_errors": source_errors,
        "sources": {
            "kev": {
                "name": "CISA Known Exploited Vulnerabilities",
                "url": KEV_API_URL,
                "available": kev_available,
                "catalog_version": catalog["catalog_version"] if catalog else None,
                "date_released": catalog["date_released"] if catalog else None,
                "retrieved_at": catalog["retrieved_at"] if catalog else None,
            },
            "epss": {
                "name": "FIRST Exploit Prediction Scoring System",
                "url": EPSS_API_URL,
                "available": bool(epss_by_cve) or not epss_errors,
                "score_date": epss_dates[-1] if epss_dates else None,
            },
        },
    }


MAX_IMPORT = 50


def register_finding_id(cve_id: str, asset: str | None) -> str:
    """Stable ID, so importing the same register twice does not duplicate."""
    import hashlib

    digest = hashlib.sha256(f"{cve_id}|{(asset or '').lower()}".encode()).hexdigest()
    return f"REG-{cve_id}-{digest[:6].upper()}"


async def import_entries(entries: list[dict], today: date | None = None) -> dict:
    """
    Track register entries in ASTRA: create a finding per entry (enriched
    and scored by the normal pipeline) and record the register's decision
    with the evidence that was true on the decision date. Decision
    integrity then flags the decisions that no longer hold.
    """
    from app.domain.models.canonical_finding import (
        AssetContext,
        CanonicalFinding,
        VulnerabilityContext,
    )
    from app.governance.decision_integrity import record_risk_decision, review_decisions
    from app.intelligence.pipeline.service import assess_canonical_finding
    from app.persistence.repository import FindingRepository

    today = today or datetime.now(timezone.utc).date()
    repository = FindingRepository()

    try:
        kev_by_cve = (await fetch_kev_catalog())["by_cve"]
        kev_available = True
    except AstraError:
        kev_by_cve, kev_available = {}, False

    result = {"imported": 0, "already_tracked": 0, "skipped": 0, "finding_ids": []}

    for entry in entries[:MAX_IMPORT]:
        cve_id = str(entry.get("cve_id") or "").strip().upper()
        if not CVE_RE.fullmatch(cve_id) or entry.get("decision") == "closed":
            result["skipped"] += 1
            continue

        asset = (str(entry.get("asset") or "").strip() or None)
        finding_id = register_finding_id(cve_id, asset)
        if repository.get_canonical(finding_id) is not None:
            result["already_tracked"] += 1
            continue

        decision_date, _ = parse_date(entry.get("decision_date"))
        expiry_date, _ = parse_date(entry.get("expiry_date"))
        kev_entry = kev_by_cve.get(cve_id)
        kev_added, _ = parse_date(kev_entry.get("dateAdded")) if kev_entry else (None, False)

        # KEV status on the decision date: derived from the listing date,
        # unknown when either date is missing.
        if not kev_available:
            kev_at_decision = None
        elif kev_entry is None:
            kev_at_decision = False
        elif kev_added and decision_date:
            kev_at_decision = kev_added <= decision_date
        else:
            kev_at_decision = None

        title = (str(entry.get("title") or "").strip()
                 or (kev_entry or {}).get("vulnerabilityName") or cve_id)
        finding = CanonicalFinding(
            finding_id=finding_id,
            title=title[:300],
            description="Imported from a risk register audit.",
            vulnerability=VulnerabilityContext(cve_id=cve_id),
            asset=AssetContext(asset_name=asset[:200] if asset else None),
            source_name="Risk register",
        )
        finding, _errors = await assess_canonical_finding(finding)

        decision = entry.get("decision")
        if decision not in ("accepted", "deferred"):
            decision = "deferred"  # listed but not fixed; the weaker claim
        reason = (str(entry.get("reason") or "").strip()
                  or "Imported from risk register")[:1000]

        record_risk_decision(
            finding,
            decision=decision,
            reason=reason,
            expiry_date=expiry_date.isoformat() if expiry_date else None,
            evidence={
                "priority": None,
                "astra_score": None,
                "kev_listed": kev_at_decision,
                "epss_score": None,
                "model_version": None,
            },
            decided_at=decision_date.isoformat() if decision_date else None,
            source="risk_register_import",
        )
        result["imported"] += 1
        result["finding_ids"].append(finding_id)

    review = review_decisions(repository, today=today)
    result["decisions_flagged"] = review["newly_flagged"]
    result["skipped"] += max(0, len(entries) - MAX_IMPORT)
    return result
