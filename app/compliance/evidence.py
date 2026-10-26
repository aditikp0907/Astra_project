"""
Compliance evidence pack: what an auditor asks for after a VAPT.

Regulators and standards (ISO/IEC 27001, PCI DSS, and in India SEBI's
cyber security framework, RBI's directions and CERT-In) expect more than a
test report: they expect proof that the findings were tracked, fixed within
a deadline or formally accepted, and that the fix was checked. ASTRA
already records all of that; this module collects it for one organisation
into a single ZIP file:

    index.html            readable evidence report (open in a browser, print to PDF)
    findings.csv          every finding: found, deadline, closed, on time?
    history.csv           every recorded event: reviews, status changes, re-test results
    risk_acceptances.csv  risks accepted or deferred, with reason and expiry
    reports.csv           the VAPT reports and scans the findings came from
    manifest.json         SHA-256 of every file, who generated the pack and when

Deadlines are counted from the day each finding was first recorded, with
ASTRA's rule (CISA's KEV due date if earlier; otherwise 48 hours, 7, 30 or
90 days by urgency). The pack states where the evidence is relevant to a
framework; it does not certify compliance, which is an auditor's decision.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import statistics
import zipfile
from datetime import date, datetime, timezone

from app.auth import workspaces
from app.domain.models.enums import FindingStatus
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema
from app.persistence.repository import FindingRepository
from app.reasoning.engine import MODEL_VERSION
from app.remediation.playbook import finding_plan
from app.remediation.tracker import _cell

CLOSED = {FindingStatus.REMEDIATED, FindingStatus.FALSE_POSITIVE}

# Where the evidence in this pack is relevant. Worded as support, not certification.
FRAMEWORKS = [
    {
        "framework": "ISO/IEC 27001:2022",
        "control": "Annex A 8.8, Management of technical vulnerabilities",
        "evidence": "Findings register with how each was evaluated, the deadline, the action taken and when it was closed; formally accepted risks with reasons and expiry.",
    },
    {
        "framework": "PCI DSS v4.0",
        "control": "Requirements 6.3.1 and 6.3.3 (identify and fix vulnerabilities; critical patches promptly), 11.3 and 11.4 (scans and penetration tests; fix and re-test)",
        "evidence": "Findings with risk ranking and deadlines; re-test results showing which findings were confirmed fixed and which came back.",
    },
    {
        "framework": "SEBI Cybersecurity and Cyber Resilience Framework (CSCRF)",
        "control": "Periodic VAPT, timely closure of findings, and re-validation of closure",
        "evidence": "The VAPT reports received, every finding's closure date against its deadline, and re-test verification.",
    },
    {
        "framework": "RBI directions on IT governance, risk, controls and assurance",
        "control": "Vulnerability assessment and penetration testing with tracked remediation",
        "evidence": "Findings register, remediation history with timestamps and people, overdue items.",
    },
    {
        "framework": "CERT-In",
        "control": "Vulnerability notes and advisories on actively exploited vulnerabilities",
        "evidence": "Findings flagged as exploited in the wild by CERT-In or CISA KEV, raised to the highest priority, with their fix dates.",
    },
    {
        "framework": "NIST SP 800-40 Rev. 4",
        "control": "Enterprise patch management: prioritise, remediate, verify, accept risk where needed",
        "evidence": "Priority with reasons, remediation and verification history, risk acceptances.",
    },
]


class EvidenceError(ValueError):
    """A request the evidence pack cannot answer (shown to the user)."""


# ============================================================
# Collect
# ============================================================

def _org_matches(finding, organisation: str | None) -> bool:
    if organisation is None:
        return True
    return workspaces.key(finding.raw_fields.get("organisation")) == workspaces.key(organisation)


def _iso_date(value) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date()
    except ValueError:
        return None


def collect(organisation: str | None, today: date | None = None) -> dict:
    """Everything the pack contains, as data (also used for the on-screen summary)."""
    today = today or date.today()
    if organisation is not None and not organisation.strip():
        organisation = None
    if organisation is not None:
        workspaces.require(organisation)

    findings = [f for f in FindingRepository().list_all() if _org_matches(f, organisation)]
    ids = [f.finding_id for f in findings]
    history = _history(ids)
    acceptances = _acceptances(ids)
    uploads = _uploads(findings)

    rows = []
    for finding in findings:
        found = _iso_date(finding.created_at) or today
        plan = finding_plan(finding, found)
        deadline = date.fromisoformat(plan["deadline"])
        closed = finding.status in CLOSED
        closed_on = _iso_date(finding.status_updated_at) if closed else None
        verified = any(e["event_type"] == "retest_verified" for e in history.get(finding.finding_id, []))
        if closed and closed_on:
            on_time = "yes" if closed_on <= deadline else "no"
        elif closed:
            on_time = "unknown"
        else:
            on_time = "overdue" if today > deadline else "not yet due"
        rows.append({
            "finding_id": finding.finding_id,
            "title": finding.title or "",
            "organisation": finding.raw_fields.get("organisation") or "",
            "host": finding.asset.hostname or finding.asset.asset_name or finding.asset.asset_ip or "",
            "cve": finding.vulnerability.cve_id or "",
            "cwe": finding.vulnerability.cwe_id or "",
            "reported_severity": str(finding.vulnerability.reported_severity or ""),
            "astra_priority": finding.assessment.priority.value if finding.assessment.priority else "",
            "astra_score": finding.assessment.astra_score if finding.assessment.astra_score is not None else "",
            "exploited_in_the_wild": "yes" if (finding.threat.kev_listed or finding.threat.exploited_in_wild) else "no",
            "status": finding.status.value,
            "first_recorded": found.isoformat(),
            "deadline": deadline.isoformat(),
            "deadline_rule": plan["deadline_reason"],
            "closed_on": closed_on.isoformat() if closed_on else "",
            "days_to_close": (closed_on - found).days if closed_on else "",
            "closed_on_time": on_time,
            "fix_verified_by_retest": "yes" if verified else "no",
            "reports": "; ".join(u["filename"] for u in uploads if u["document_id"] in _documents(finding)),
        })
    rows.sort(key=lambda r: (r["status"] in ("remediated", "false_positive"), r["deadline"]))

    return {
        "organisation": organisation,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "as_of": today.isoformat(),
        "summary": _summary(rows, acceptances, uploads),
        "frameworks": FRAMEWORKS,
        "findings": rows,
        "history": [event for finding_id in ids for event in history.get(finding_id, [])],
        "acceptances": acceptances,
        "uploads": uploads,
    }


def _documents(finding) -> list[str]:
    raw = finding.raw_fields
    return [d for d in (raw.get("document_ids") or [raw.get("document_id")]) if d]


def _history(ids: list[str]) -> dict[str, list[dict]]:
    ensure_history_schema()
    result: dict[str, list[dict]] = {}
    if not ids:
        return result
    with get_connection() as connection:
        for start in range(0, len(ids), 500):
            batch = ids[start:start + 500]
            marks = ", ".join("?" for _ in batch)
            rows = connection.execute(
                "SELECT finding_id, event_type, previous_priority, new_priority, decision, reason, created_at "
                f"FROM prioritization_history WHERE finding_id IN ({marks}) ORDER BY id",  # nosec B608
                batch,
            ).fetchall()
            for row in rows:
                result.setdefault(row["finding_id"], []).append(dict(row))
    return result


def _acceptances(ids: list[str]) -> list[dict]:
    ensure_history_schema()
    if not ids:
        return []
    found = []
    with get_connection() as connection:
        for start in range(0, len(ids), 500):
            batch = ids[start:start + 500]
            marks = ", ".join("?" for _ in batch)
            found += [dict(row) for row in connection.execute(
                "SELECT finding_id, decision, reason, expiry_date, created_at, updated_at "
                f"FROM risk_acceptances WHERE finding_id IN ({marks}) ORDER BY id",  # nosec B608
                batch,
            ).fetchall()]
    return found


def _uploads(findings) -> list[dict]:
    wanted = {d for f in findings for d in _documents(f)}
    if not wanted:
        return []
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT document_id, filename, organisation, engagement, assessor, test_date, uploaded_by, uploaded_at, sha256 "
            "FROM report_uploads ORDER BY uploaded_at"
        ).fetchall()
    return [dict(row) for row in rows if row["document_id"] in wanted and workspaces.allows(row["organisation"])]


def _summary(rows: list[dict], acceptances: list[dict], uploads: list[dict]) -> dict:
    closed = [r for r in rows if r["status"] in ("remediated", "false_positive")]
    timed = [r for r in closed if r["closed_on_time"] in ("yes", "no")]
    days: dict[str, list[int]] = {}
    for r in closed:
        if r["days_to_close"] != "":
            days.setdefault(r["astra_priority"] or "UNRATED", []).append(r["days_to_close"])
    return {
        "findings": len(rows),
        "closed": len(closed),
        "open": len(rows) - len(closed),
        "overdue": sum(r["closed_on_time"] == "overdue" for r in rows),
        "closed_on_time_percent": round(100 * sum(r["closed_on_time"] == "yes" for r in timed) / len(timed)) if timed else None,
        "verified_by_retest": sum(r["fix_verified_by_retest"] == "yes" for r in rows),
        "exploited_in_the_wild": sum(r["exploited_in_the_wild"] == "yes" for r in rows),
        "risk_acceptances": len(acceptances),
        "reports": len(uploads),
        "median_days_to_close": {k: statistics.median(v) for k, v in sorted(days.items())},
    }


# ============================================================
# Package
# ============================================================

FINDING_COLUMNS = [
    "finding_id", "title", "organisation", "host", "cve", "cwe", "reported_severity", "astra_priority",
    "astra_score", "exploited_in_the_wild", "status", "first_recorded", "deadline", "deadline_rule",
    "closed_on", "days_to_close", "closed_on_time", "fix_verified_by_retest", "reports",
]


def _csv(rows: list[dict], columns: list[str]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_cell(row.get(column, "")) for column in columns])
    # A UTF-8 BOM so Excel shows non-English characters correctly.
    return ("﻿" + buffer.getvalue()).encode("utf-8")


def build_pack(organisation: str | None, generated_by: str | None = None, today: date | None = None) -> tuple[str, bytes]:
    """(file name, ZIP bytes) for the organisation's evidence pack."""
    data = collect(organisation, today)
    if not data["findings"]:
        raise EvidenceError("There are no findings for this organisation yet.")

    files = {
        "findings.csv": _csv(data["findings"], FINDING_COLUMNS),
        "history.csv": _csv(data["history"], ["finding_id", "created_at", "event_type", "previous_priority", "new_priority", "decision", "reason"]),
        "risk_acceptances.csv": _csv(data["acceptances"], ["finding_id", "decision", "reason", "expiry_date", "created_at", "updated_at"]),
        "reports.csv": _csv(data["uploads"], ["document_id", "filename", "organisation", "engagement", "assessor", "test_date", "uploaded_by", "uploaded_at", "sha256"]),
    }
    files["index.html"] = _html(data, generated_by).encode("utf-8")
    manifest = {
        "title": "ASTRA compliance evidence pack",
        "organisation": data["organisation"] or "All workspaces",
        "generated_at": data["generated_at"],
        "generated_by": generated_by,
        "as_of": data["as_of"],
        "scoring_model": MODEL_VERSION,
        "summary": data["summary"],
        "files": {name: {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)} for name, content in files.items()},
        "note": "Re-compute each file's SHA-256 to confirm it has not been changed since the pack was generated.",
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("index.html", "findings.csv", "history.csv", "risk_acceptances.csv", "reports.csv", "manifest.json"):
            archive.writestr(name, files[name])
    slug = "".join(ch if ch.isalnum() else "-" for ch in (data["organisation"] or "all-workspaces")).strip("-").lower()[:60] or "workspace"
    return f"astra-evidence-{slug}-{data['as_of']}.zip", buffer.getvalue()


def _html(data: dict, generated_by: str | None) -> str:
    e = lambda value: html.escape("" if value is None else str(value))  # noqa: E731
    s = data["summary"]
    org = data["organisation"] or "All workspaces"
    on_time = "n/a" if s["closed_on_time_percent"] is None else f"{s['closed_on_time_percent']}%"
    median = ", ".join(f"{e(k)} {v:g} days" for k, v in s["median_days_to_close"].items()) or "n/a"

    def table(headers, rows):
        head = "".join(f"<th>{e(h)}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(cell)}</td>" for cell in row) + "</tr>" for row in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body or '<tr><td colspan=99>None</td></tr>'}</tbody></table>"

    findings = table(
        ["Finding", "Host", "Priority", "Status", "First recorded", "Deadline", "Closed", "On time", "Re-test verified"],
        [[f["title"], f["host"], f["astra_priority"], f["status"], f["first_recorded"], f["deadline"], f["closed_on"] or "—",
          f["closed_on_time"], f["fix_verified_by_retest"]] for f in data["findings"]],
    )
    titles = {f["finding_id"]: f["title"] for f in data["findings"]}
    events = table(
        ["When", "Finding", "Event", "Decision", "Reason"],
        [[ev["created_at"], titles.get(ev["finding_id"], ev["finding_id"]), ev["event_type"].replace("_", " "), ev["decision"] or "", ev["reason"] or ""]
         for ev in data["history"]],
    )
    accepted = table(
        ["Finding", "Decision", "Reason", "Expires", "Recorded"],
        [[titles.get(a["finding_id"], a["finding_id"]), a["decision"], a["reason"], a["expiry_date"] or "—", a["created_at"]] for a in data["acceptances"]],
    )
    reports = table(
        ["Report", "Tested by", "Test date", "Uploaded by", "Uploaded", "SHA-256"],
        [[u["filename"], u["assessor"] or "", u["test_date"] or "", u["uploaded_by"] or "", u["uploaded_at"], (u["sha256"] or "")[:16] + "…"] for u in data["uploads"]],
    )
    frameworks = table(["Framework", "Control or requirement", "Evidence in this pack"], [[f["framework"], f["control"], f["evidence"]] for f in data["frameworks"]])

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Evidence pack · {e(org)}</title>
<style>
body{{font-family:"Segoe UI",Arial,sans-serif;font-size:10.5pt;line-height:1.5;color:#111;max-width:1100px;margin:24px auto;padding:0 20px}}
h1{{font-size:20pt;margin:0}} h2{{font-size:13pt;border-bottom:1px solid #111;padding-bottom:3px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;margin:8px 0}} th,td{{border:1px solid #999;padding:4px 7px;text-align:left;vertical-align:top;font-size:9.5pt}} th{{background:#e8e8e8}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:12px 0}} .box{{border:1px solid #999;padding:8px 10px}} .box b{{display:block;font-size:16pt}}
.note{{font-size:9pt;color:#444}}
</style></head><body>
<h1>Compliance evidence pack</h1>
<p><b>{e(org)}</b> · as of {e(data["as_of"])} · generated {e(data["generated_at"])}{f" by {e(generated_by)}" if generated_by else ""} with ASTRA (scoring model {e(MODEL_VERSION)})</p>
<div class="grid">
<div class="box"><b>{s["findings"]}</b>findings recorded</div>
<div class="box"><b>{s["closed"]}</b>closed</div>
<div class="box"><b>{s["open"]}</b>still open ({s["overdue"]} overdue)</div>
<div class="box"><b>{e(on_time)}</b>closed within the deadline</div>
<div class="box"><b>{s["verified_by_retest"]}</b>fixes confirmed by re-test</div>
<div class="box"><b>{s["exploited_in_the_wild"]}</b>exploited in the wild (CISA KEV / CERT-In)</div>
<div class="box"><b>{s["risk_acceptances"]}</b>risk acceptances</div>
<div class="box"><b>{s["reports"]}</b>reports and scans</div>
</div>
<p>Median days to close, by priority: {median}.</p>

<h2>1. Where this evidence is relevant</h2>
{frameworks}
<p class="note">This pack collects evidence recorded in ASTRA. It shows where the evidence is relevant to each framework; it does not certify compliance, which is for the auditor to decide.</p>

<h2>2. Findings register</h2>
<p class="note">Deadlines are counted from the day each finding was first recorded: CISA's KEV due date when it is earlier, otherwise 48 hours for exploited findings on exposed systems, 7 days for High, 30 for Medium and 90 for Low.</p>
{findings}

<h2>3. Reports and scans received</h2>
{reports}

<h2>4. Risk acceptances</h2>
{accepted}

<h2>5. History of every finding</h2>
<p class="note">Reviews, status changes, re-test results and priority changes, in the order they were recorded.</p>
{events}

<h2>6. How to check this pack</h2>
<p>manifest.json lists the SHA-256 of every file in the pack. Re-compute them (for example <code>certutil -hashfile findings.csv SHA256</code> on Windows or <code>sha256sum findings.csv</code> on Linux) to confirm nothing was changed after the pack was generated. The CSV files hold the same data as this page for use in a spreadsheet.</p>
</body></html>"""
