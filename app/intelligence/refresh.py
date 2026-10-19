"""
Automatic threat-intelligence refresh ("dynamic reassessment").

EPSS scores change daily and CISA adds vulnerabilities to KEV over time, but
findings were enriched only once, when they were added. This service
re-enriches every finding that has a CVE, re-runs the scoring model, and
records each change in the prioritisation history - so a CVE that becomes
known-exploited moves to HIGH without anyone re-checking it.

A refresh runs on demand (POST /api/intelligence/refresh) and, by default,
every 24 hours (ASTRA_REFRESH_HOURS; 0 disables the schedule).

Source failures never lose data: a value and its provenance are replaced
only when the source returned fresh evidence.
"""

import asyncio
import logging
import os
from datetime import datetime, timezone

from app.governance.decision_integrity import review_decisions
from app.intelligence.enrichment.service import enrich_canonical_finding
from app.persistence.history import ensure_history_schema, record_history_event
from app.persistence.repository import FindingRepository
from app.reasoning.engine import LOW_CONFIDENCE, calculate_priority
from app.enrichment import certin
from app.diagnostics import trace

log = logging.getLogger("astra.refresh")

# NVD allows 5 unauthenticated requests per 30 seconds; stay below it.
REQUEST_DELAY_SECONDS = float(os.getenv("ASTRA_REFRESH_DELAY", "6.5"))
SCHEDULE_HOURS = float(os.getenv("ASTRA_REFRESH_HOURS", "24"))
FIRST_RUN_DELAY_SECONDS = 120

_lock = asyncio.Lock()
_status: dict = {
    "running": False,
    "last_started": None,
    "last_finished": None,
    "last_result": None,
    "schedule_hours": SCHEDULE_HOURS,
    "progress": None,
}


def refresh_status() -> dict:
    return dict(_status)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


async def refresh_all(delay_seconds: float | None = None) -> dict:
    """Re-enrich and re-score every finding with a CVE (timed for debug mode)."""
    with trace("Intelligence refresh"):
        return await _refresh_all(delay_seconds)


async def _refresh_all(delay_seconds: float | None = None) -> dict:
    if _lock.locked():
        return {"status": "already_running", **refresh_status()}

    delay = REQUEST_DELAY_SECONDS if delay_seconds is None else delay_seconds

    async with _lock:
        # India's CERT-In notes: fetch new ones before re-checking findings.
        try:
            await certin.sync_if_stale()
        except Exception:
            log.exception("CERT-In sync failed")
        _status.update(running=True, last_started=_now())
        result = {
            "checked": 0,
            "skipped_no_cve": 0,
            "skipped_closed": 0,
            "changed": 0,
            "failed": 0,
            "stale_decisions": 0,
            "decisions_flagged": 0,
            "changes": [],
        }

        try:
            ensure_history_schema()
            repository = FindingRepository()
            findings = repository.list_all()

            for index, finding in enumerate(findings):
                _status["progress"] = {"done": index, "total": len(findings)}

                # Remediated and false-positive findings carry no risk.
                if not finding.is_active:
                    result["skipped_closed"] += 1
                    continue

                if not finding.vulnerability.cve_id:
                    result["skipped_no_cve"] += 1
                    continue

                if index and delay:
                    await asyncio.sleep(delay)

                try:
                    change = await _refresh_one(repository, finding)
                except Exception:
                    log.exception("refresh failed finding=%s", finding.finding_id)
                    result["failed"] += 1
                    continue

                result["checked"] += 1
                if change:
                    result["changed"] += 1
                    result["changes"].append(change)

            # New evidence or a passed expiry date can invalidate analyst
            # risk decisions; flag those for re-review.
            try:
                decisions = review_decisions(repository)
                result["stale_decisions"] = decisions["stale"]
                result["decisions_flagged"] = decisions["newly_flagged"]
            except Exception:
                log.exception("decision review failed")

            log.info(
                "refresh complete checked=%s changed=%s failed=%s",
                result["checked"],
                result["changed"],
                result["failed"],
            )
            return {"status": "completed", **result}

        finally:
            _status.update(
                running=False,
                progress=None,
                last_finished=_now(),
                last_result={k: v for k, v in result.items() if k != "changes"},
            )


async def _refresh_one(repository: FindingRepository, finding) -> dict | None:
    old_provenance = list(finding.intelligence_provenance)
    enriched, errors = await enrich_canonical_finding(finding)

    # Enrichment waits on NVD, EPSS and KEV, and a full refresh takes
    # minutes. The analyst may have reviewed, closed or re-contextualised the
    # finding meanwhile, so apply only the refreshed evidence to the current
    # record instead of saving the copy read when the refresh started.
    finding = repository.get_canonical(enriched.finding_id)
    if finding is None or not finding.is_active:
        return None

    before = {
        "score": finding.assessment.astra_score,
        "priority": (
            finding.assessment.priority.value if finding.assessment.priority else None
        ),
        "kev_listed": finding.threat.kev_listed,
        "epss_score": finding.threat.epss_score,
        "cvss_score": finding.vulnerability.cvss_score,
    }

    finding.vulnerability = enriched.vulnerability
    finding.threat = enriched.threat
    if "certin" in enriched.raw_fields:
        finding.raw_fields["certin"] = enriched.raw_fields["certin"]
    # Evidence the enrichment keeps beside the finding (fix versions, CISA's
    # required action and due date, the CVEs of a matched product version).
    for key in (
        "fixed_versions", "kev_required_action", "kev_due_date", "kev_ransomware",
        "cvss_source", "related_cves", "version_match", "cve_source", "cwe_source",
    ):
        if key in enriched.raw_fields:
            finding.raw_fields[key] = enriched.raw_fields[key]
    finding.requires_review = finding.requires_review or enriched.requires_review

    # Replace provenance only for sources that answered this time.
    new_entries = enriched.intelligence_provenance[len(old_provenance):]
    refreshed_sources = {entry.source for entry in new_entries}
    finding.intelligence_provenance = [
        entry
        for entry in finding.intelligence_provenance
        if entry.source not in refreshed_sources
    ] + new_entries

    finding.assessment = calculate_priority(finding)
    if (finding.assessment.confidence or 0) < LOW_CONFIDENCE:
        finding.requires_review = True

    finding.updated_at = datetime.now(timezone.utc)
    repository.save(finding)

    after = {
        "score": finding.assessment.astra_score,
        "priority": finding.assessment.priority.value,
        "kev_listed": finding.threat.kev_listed,
        "epss_score": finding.threat.epss_score,
        "cvss_score": finding.vulnerability.cvss_score,
    }

    changed_evidence = {
        key: {"from": before[key], "to": after[key]}
        for key in ("kev_listed", "epss_score", "cvss_score")
        if before[key] != after[key]
    }

    if before["score"] == after["score"] and before["priority"] == after["priority"]:
        return None

    reasons = []
    kev_change = changed_evidence.get("kev_listed", {})
    if kev_change.get("to") is True:
        # Unknown -> listed is the first successful check, not a new listing.
        reasons.append(
            "newly listed in CISA KEV"
            if kev_change.get("from") is False
            else "confirmed in CISA KEV (first successful check)"
        )
    if "epss_score" in changed_evidence:
        reasons.append("EPSS changed")
    if "cvss_score" in changed_evidence:
        reasons.append("CVSS changed")

    record_history_event(
        finding_id=finding.finding_id,
        event_type="intelligence_refresh",
        previous_score=before["score"],
        new_score=after["score"],
        previous_priority=before["priority"],
        new_priority=after["priority"],
        reason="Threat intelligence refresh: "
        + (", ".join(reasons) if reasons else "re-scored"),
        metadata={
            "changed_evidence": changed_evidence,
            "source_errors": [error.message for error in errors],
            "model_version": finding.assessment.model_version,
        },
    )

    return {
        "finding_id": finding.finding_id,
        "cve_id": finding.vulnerability.cve_id,
        "previous_priority": before["priority"],
        "new_priority": after["priority"],
        "previous_score": before["score"],
        "new_score": after["score"],
        "changed_evidence": changed_evidence,
    }


async def run_schedule() -> None:
    """Background loop started with the API; never raises."""
    if SCHEDULE_HOURS <= 0:
        log.info("scheduled refresh disabled")
        return

    await asyncio.sleep(FIRST_RUN_DELAY_SECONDS)
    while True:
        try:
            await refresh_all()
        except Exception:
            log.exception("scheduled refresh crashed")
        await asyncio.sleep(SCHEDULE_HOURS * 3600)
