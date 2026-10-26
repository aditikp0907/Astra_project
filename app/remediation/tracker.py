"""
Fix Tracker: from a report to work that gets done and checked.

A VAPT report leaves two jobs to people, by hand:

1. Turning the plan into work. work_packages() groups the decision plan's
   actions by owner (the asset inventory's owner, else the team that runs
   the host) and exports them as a CSV that Jira, Azure DevOps or
   ServiceNow can import, and as calendar deadlines (.ics). Nobody copies
   fixes out of a PDF.
2. Checking the fixes. compare_retest() matches a re-test upload against
   the original. Findings are matched by ASTRA's fingerprint, so the same
   issue on the same host is the same finding in both uploads:

   - still open   reported again: the fix did not work (or was not made)
   - fixed        not reported again, and the re-test still reported other
                  findings on that host, so the host was tested
   - not found    not reported again, but the re-test reported nothing on
                  that host: it may have been out of the re-test's scope,
                  so this needs a person to confirm
   - new          only in the re-test

   apply_retest() closes the fixed findings (and, only when asked, the
   not-found ones) and re-opens findings that were marked fixed but came
   back. Every change is recorded in the finding's history.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import date, datetime, timedelta, timezone

from app.auth import workspaces
from app.assets.inventory import asset_key, get_inventory
from app.domain.models.enums import FindingStatus
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema, record_history_event
from app.persistence.repository import FindingRepository
from app.remediation.playbook import finding_plan
from app.remediation.strategy import decision_plan


class TrackerError(ValueError):
    """A request the tracker cannot answer (shown to the user as-is)."""


class UploadNotFound(LookupError):
    pass


JIRA_PRIORITY = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
CLOSED = {FindingStatus.REMEDIATED, FindingStatus.FALSE_POSITIVE}


# ============================================================
# Which findings belong to an upload
# ============================================================

def _documents(raw_fields: str | None) -> list[str]:
    try:
        raw = json.loads(raw_fields or "{}")
    except ValueError:
        return []
    return [d for d in (raw.get("document_ids") or [raw.get("document_id")]) if d]


def upload_record(document_id: str) -> dict:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT document_id, filename, organisation, engagement, uploaded_at, test_date "
            "FROM report_uploads WHERE document_id = ?",
            (document_id,),
        ).fetchone()
    if row is None or not workspaces.allows(row["organisation"]):
        raise UploadNotFound(document_id)
    return {key: row[key] for key in ("document_id", "filename", "organisation", "engagement", "uploaded_at", "test_date")}


def upload_finding_ids(document_id: str) -> list[str]:
    """Findings reported by an upload (a finding can come from several uploads)."""
    with get_connection() as connection:
        rows = connection.execute("SELECT finding_id, raw_fields FROM findings").fetchall()
    return [row["finding_id"] for row in rows if document_id in _documents(row["raw_fields"])]


def _load(finding_ids: list[str]):
    repository = FindingRepository()
    findings = [repository.get_canonical(finding_id) for finding_id in finding_ids]
    return [finding for finding in findings if finding is not None]


def _all_finding_ids() -> list[str]:
    with get_connection() as connection:
        return [row["finding_id"] for row in connection.execute("SELECT finding_id FROM findings").fetchall()]


# ============================================================
# Work packages
# ============================================================

def work_packages(document_id: str | None = None, today: date | None = None) -> dict:
    """The plan's actions grouped by owner, with progress for the whole scope."""
    today = today or date.today()
    upload = upload_record(document_id) if document_id else None
    findings = _load(upload_finding_ids(document_id) if document_id else _all_finding_ids())

    plans = {finding.finding_id: finding_plan(finding, today) for finding in findings}
    strategy = decision_plan(findings, plans)
    owners = _owners(findings)

    packages: dict[str, dict] = {}
    for action in strategy["actions"]:
        members = [item["finding_id"] for item in action["findings"]]
        named = [owners[m] for m in members if owners.get(m)]
        owner = named[0] if named else action["owner"]
        action = {**action, "owner": owner, "owner_from_inventory": bool(named)}
        package = packages.setdefault(owner, {
            "owner": owner,
            "from_inventory": bool(named),
            "actions": [],
            "findings": 0,
            "risk_percent": 0,
            "next_deadline": action["deadline"],
        })
        package["actions"].append(action)
        package["findings"] += len(members)
        package["risk_percent"] += action["risk_percent"]
        package["next_deadline"] = min(package["next_deadline"], action["deadline"])

    ordered = sorted(packages.values(), key=lambda p: (p["actions"][0]["order"], p["owner"]))
    return {
        "upload": upload,
        "progress": _progress(findings),
        "summary": strategy["summary"],
        "packages": ordered,
        "overdue": sum(1 for p in ordered for a in p["actions"] if a["deadline"] < today.isoformat()),
    }


def _owners(findings) -> dict[str, str]:
    """finding_id -> owner recorded in the asset inventory (only where one is set)."""
    inventory = get_inventory()
    owners = {}
    for finding in findings:
        record = inventory.get(asset_key(finding.asset) or "")
        if record and record.get("owner"):
            owners[finding.finding_id] = record["owner"].strip()
    return owners


def _progress(findings) -> dict:
    counts = {status.value: 0 for status in FindingStatus}
    total_risk = fixed_risk = 0
    for finding in findings:
        counts[finding.status.value] += 1
        if finding.status == FindingStatus.FALSE_POSITIVE:
            continue
        score = finding.assessment.astra_score or 0
        total_risk += score
        if finding.status == FindingStatus.REMEDIATED:
            fixed_risk += score
    real = len(findings) - counts[FindingStatus.FALSE_POSITIVE.value]
    return {
        "findings": len(findings),
        "open": counts[FindingStatus.OPEN.value],
        "in_progress": counts[FindingStatus.IN_PROGRESS.value],
        "fixed": counts[FindingStatus.REMEDIATED.value],
        "false_positive": counts[FindingStatus.FALSE_POSITIVE.value],
        "fixed_percent": round(100 * counts[FindingStatus.REMEDIATED.value] / real) if real else 0,
        "risk_removed_percent": round(100 * fixed_risk / total_risk) if total_risk else 0,
    }


# ============================================================
# Exports: tickets (CSV) and deadlines (iCalendar)
# ============================================================

def _cell(value) -> str:
    """A CSV cell that a spreadsheet will not run as a formula (CSV injection)."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _description(action: dict) -> str:
    lines = [action["why_now"], "", "What to do:"]
    lines += [f"{n}. {step}" for n, step in enumerate(action["steps"], start=1)]
    if action["verify"]:
        lines += ["", "How to check the fix worked:"]
        lines += [f"- {check}" for check in action["verify"]]
    if action["hosts"]:
        lines += ["", "Hosts: " + ", ".join(action["hosts"]) + (f" and {action['more_hosts']} more" if action["more_hosts"] else "")]
    lines += ["", "Findings closed by this action:"]
    lines += [f"- {item['title']} ({item['urgency']}, ASTRA score {item['score']})" for item in action["findings"]]
    if action["breaks_chains"]:
        lines += ["", "Breaks attack chain: " + ", ".join(action["breaks_chains"])]
    return "\n".join(lines)


def export_csv(packages: dict) -> str:
    """One row per action, in fix order, with columns Jira/Azure DevOps/ServiceNow can map."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(["Summary", "Priority", "Due date", "Team", "Labels", "Description", "Effort", "Fix order"])
    rows = sorted((a for p in packages["packages"] for a in p["actions"]), key=lambda a: a["order"])
    for action in rows:
        labels = " ".join(["astra", f"astra-{action['theme']}", *(["attack-chain"] if action["breaks_chains"] else [])])
        writer.writerow([_cell(v) for v in (
            f"{action['order']}. {action['title']}",
            JIRA_PRIORITY.get(action["urgency"], "Medium"),
            action["deadline"],
            action["owner"],
            labels,
            _description(action),
            action["effort_label"],
            action["order"],
        )])
    return buffer.getvalue()


def _ics_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r\n", "\\n").replace("\n", "\\n")


def _fold(line: str) -> list[str]:
    """Split a content line into 75-octet pieces (RFC 5545 section 3.1)."""
    encoded = line.encode("utf-8")
    if len(encoded) <= 75:
        return [line]
    parts, current, limit = [], b"", 75
    for char in line:
        piece = char.encode("utf-8")
        if len(current) + len(piece) > limit:
            parts.append(current.decode("utf-8"))
            current, limit = b"", 74  # continuation lines start with a space
        current += piece
    parts.append(current.decode("utf-8"))
    return [parts[0], *(" " + part for part in parts[1:])]


def export_ics(packages: dict, now: datetime | None = None) -> str:
    """Each action's deadline as an all-day calendar event."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//ASTRA//Fix Tracker//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH"]
    rows = sorted((a for p in packages["packages"] for a in p["actions"]), key=lambda a: a["order"])
    for action in rows:
        day = date.fromisoformat(action["deadline"])
        uid = hashlib.sha256(f"{action['key']}|{action['deadline']}|{action['owner']}".encode()).hexdigest()[:24]
        summary = "Fix due: {} ({})".format(action["title"], action["owner"])
        lines += [
            "BEGIN:VEVENT",
            f"UID:astra-{uid}@astra.local",
            f"DTSTAMP:{stamp}",
            f"DTSTART;VALUE=DATE:{day.strftime('%Y%m%d')}",
            f"DTEND;VALUE=DATE:{(day + timedelta(days=1)).strftime('%Y%m%d')}",
            f"SUMMARY:{_ics_text(summary)}",
            f"DESCRIPTION:{_ics_text(_description(action))}",
            "END:VEVENT",
        ]
    lines.append("END:VCALENDAR")
    return "\r\n".join(part for line in lines for part in _fold(line)) + "\r\n"


# ============================================================
# Re-test check
# ============================================================

def _row(finding) -> dict:
    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "host": finding.asset.hostname or finding.asset.asset_name or finding.asset.asset_ip,
        "priority": finding.assessment.priority.value if finding.assessment.priority else None,
        "score": finding.assessment.astra_score,
        "status": finding.status.value,
    }


def compare_retest(original_id: str, retest_id: str) -> dict:
    if original_id == retest_id:
        raise TrackerError("Choose two different uploads: the original report and the re-test.")
    original, retest = upload_record(original_id), upload_record(retest_id)

    before = set(upload_finding_ids(original_id))
    after = set(upload_finding_ids(retest_id))
    findings = {f.finding_id: f for f in _load(sorted(before | after))}
    retested_hosts = {asset_key(findings[i].asset) for i in after if i in findings} - {None}

    groups: dict[str, list] = {"still_open": [], "fixed": [], "not_found": [], "new": []}
    for finding_id in sorted(before | after, key=lambda i: -(findings[i].assessment.astra_score or 0) if i in findings else 0):
        finding = findings.get(finding_id)
        if finding is None:
            continue
        if finding_id in before and finding_id in after:
            groups["still_open"].append(_row(finding))
        elif finding_id in before:
            host = asset_key(finding.asset)
            groups["fixed" if host and host in retested_hosts else "not_found"].append(_row(finding))
        else:
            groups["new"].append(_row(finding))

    warnings = []
    if (original["organisation"] or "").strip().lower() != (retest["organisation"] or "").strip().lower():
        warnings.append("The two uploads belong to different organisations, so their findings cannot match.")
    if retest["uploaded_at"] < original["uploaded_at"]:
        warnings.append("The re-test was uploaded before the original report. Check the order of the two uploads.")
    if before and not (before & after) and after:
        warnings.append("No finding appears in both uploads. If the re-test is of the same systems, check the organisation name and hosts match.")

    fixed_total = len(groups["fixed"]) + len(groups["not_found"])
    return {
        "original": original,
        "retest": retest,
        "counts": {name: len(rows) for name, rows in groups.items()},
        "fix_rate_percent": round(100 * len(groups["fixed"]) / len(before)) if before else 0,
        "likely_fix_rate_percent": round(100 * fixed_total / len(before)) if before else 0,
        "warnings": warnings,
        **groups,
    }


def apply_retest(original_id: str, retest_id: str, include_not_found: bool = False, actor: str | None = None) -> dict:
    """Close what the re-test shows fixed; re-open what was marked fixed but came back."""
    result = compare_retest(original_id, retest_id)
    repository = FindingRepository()
    ensure_history_schema()
    retest_name = result["retest"]["filename"]
    by = f" (applied by {actor})" if actor else ""

    closed, reopened = [], []
    to_close = result["fixed"] + (result["not_found"] if include_not_found else [])
    for row in to_close:
        finding = repository.get_canonical(row["finding_id"])
        if finding is None or finding.status in CLOSED:
            continue
        confirmed = row in result["fixed"]
        _set_status(
            repository, finding, FindingStatus.REMEDIATED, "retest_verified",
            (f"Not reported again in re-test {retest_name}; the host was re-tested." if confirmed
             else f"Not reported again in re-test {retest_name}; closed by the analyst although the host had no findings in the re-test.") + by,
        )
        closed.append(row["finding_id"])

    for row in result["still_open"]:
        finding = repository.get_canonical(row["finding_id"])
        if finding is None or finding.status != FindingStatus.REMEDIATED:
            continue
        _set_status(
            repository, finding, FindingStatus.OPEN, "retest_reopened",
            f"Reported again in re-test {retest_name}: the fix did not work." + by,
        )
        reopened.append(row["finding_id"])

    return {"closed": closed, "reopened": reopened, "comparison": compare_retest(original_id, retest_id)}


def _set_status(repository, finding, status: FindingStatus, event: str, reason: str) -> None:
    previous = finding.status.value
    updated = repository.set_status(finding.finding_id, status)
    priority = updated.assessment.priority.value if updated.assessment.priority else None
    record_history_event(
        finding_id=finding.finding_id,
        event_type=event,
        previous_score=updated.assessment.astra_score,
        new_score=updated.assessment.astra_score,
        previous_priority=priority,
        new_priority=priority,
        decision=status.value,
        reason=reason,
        metadata={"from": previous, "to": status.value},
    )
