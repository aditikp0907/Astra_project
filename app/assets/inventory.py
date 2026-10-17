"""
Asset inventory: organisational context entered once per asset.

Exposure and business impact are 35% of the ASTRA score, but a VAPT report
or a CVE feed rarely says whether a server is internet-facing or how
important it is. The analyst records that context here, per asset, and it
applies to every finding on the asset:

- Each finding is matched to an asset by a key (asset name, else hostname,
  else IP), case-insensitive.
- A context value set in the inventory replaces the finding's own value.
  A value left unknown in the inventory keeps whatever the finding had, so
  the inventory never turns known evidence back into unknown.
- Changing the context re-scores the asset's findings, records each change
  in the prioritisation history, and re-checks risk decisions, because a
  higher priority can invalidate an accepted risk.
"""

from datetime import datetime, timezone

from app.governance.decision_integrity import review_decisions
from app.persistence.database import get_connection
from app.persistence.history import ensure_history_schema, record_history_event
from app.reasoning.engine import LEVELS, LOW_CONFIDENCE, calculate_priority

PRIORITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
CONTEXT_FIELDS = ("internet_facing", "criticality", "data_sensitivity")


class InvalidAssetContext(ValueError):
    pass


def asset_key(asset) -> str | None:
    """The inventory key for a finding's asset, or None if it has no identity."""
    for value in (asset.asset_name, asset.hostname, asset.asset_ip):
        if value and str(value).strip():
            return str(value).strip().lower()
    return None


def _row_to_asset(row) -> dict:
    internet_facing = row["internet_facing"]
    return {
        "asset_key": row["asset_key"],
        "asset_name": row["asset_name"],
        "asset_ip": row["asset_ip"],
        "internet_facing": None if internet_facing is None else bool(internet_facing),
        "criticality": row["criticality"],
        "data_sensitivity": row["data_sensitivity"],
        "owner": row["owner"],
        "notes": row["notes"],
        "updated_at": row["updated_at"],
    }


def get_inventory() -> dict[str, dict]:
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM assets").fetchall()
    return {row["asset_key"]: _row_to_asset(row) for row in rows}


def apply_inventory(finding, inventory: dict[str, dict] | None = None) -> bool:
    """Fill the finding's asset context from the inventory. True if it changed."""
    key = asset_key(finding.asset)
    if key is None:
        return False

    record = (inventory if inventory is not None else get_inventory()).get(key)
    if record is None:
        return False

    changed = False
    for field in CONTEXT_FIELDS:
        value = record[field]
        if value is not None and getattr(finding.asset, field) != value:
            setattr(finding.asset, field, value)
            changed = True
    return changed


def _validate_level(value, label):
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    if text not in LEVELS:
        raise InvalidAssetContext(
            f"{label} must be one of: {', '.join(LEVELS)} (or empty for unknown)."
        )
    return text


def list_assets(findings) -> list[dict]:
    """Every asset that has findings or an inventory record, with its risk."""
    inventory = get_inventory()
    assets: dict[str, dict] = {}

    def entry(key, name=None, ip=None):
        if key not in assets:
            record = inventory.get(key)
            assets[key] = {
                "asset_key": key,
                "asset_name": (record or {}).get("asset_name") or name or key,
                "asset_ip": (record or {}).get("asset_ip") or ip,
                "in_inventory": record is not None,
                "context": {
                    field: (record or {}).get(field) for field in CONTEXT_FIELDS
                },
                "owner": (record or {}).get("owner"),
                "notes": (record or {}).get("notes"),
                "updated_at": (record or {}).get("updated_at"),
                "finding_count": 0,
                "open_count": 0,
                "priorities": {"HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "kev_count": 0,
                "max_score": None,
                "finding_ids": [],
            }
        return assets[key]

    for key, record in inventory.items():
        entry(key, record["asset_name"], record["asset_ip"])

    for finding in findings:
        key = asset_key(finding.asset)
        if key is None:
            continue
        item = entry(key, finding.asset.asset_name, finding.asset.asset_ip)
        item["finding_count"] += 1
        item["finding_ids"].append(finding.finding_id)

        if not finding.is_active:
            continue

        item["open_count"] += 1
        priority = finding.assessment.priority
        if priority is not None:
            item["priorities"][priority.value] += 1
        if finding.threat.kev_listed:
            item["kev_count"] += 1
        score = finding.assessment.astra_score
        if score is not None and (item["max_score"] is None or score > item["max_score"]):
            item["max_score"] = score

        # Show context the findings carry when the inventory does not say.
        for field in CONTEXT_FIELDS:
            if item["context"][field] is None:
                value = getattr(finding.asset, field)
                if value is not None:
                    item["context"][field] = value

    return sorted(
        assets.values(),
        key=lambda item: (-(item["max_score"] or -1), item["asset_name"] or ""),
    )


def save_asset_context(
    key: str,
    repository,
    *,
    asset_name: str | None = None,
    asset_ip: str | None = None,
    internet_facing: bool | None = None,
    criticality: str | None = None,
    data_sensitivity: str | None = None,
    owner: str | None = None,
    notes: str | None = None,
) -> dict:
    """Store an asset's context and re-score every finding on the asset."""
    key = (key or "").strip().lower()
    if not key:
        raise InvalidAssetContext("An asset key is required.")

    criticality = _validate_level(criticality, "Criticality")
    data_sensitivity = _validate_level(data_sensitivity, "Data sensitivity")
    now = datetime.now(timezone.utc)

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO assets (
                asset_key, asset_name, asset_ip, internet_facing,
                criticality, data_sensitivity, owner, notes, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_key) DO UPDATE SET
                asset_name = excluded.asset_name,
                asset_ip = excluded.asset_ip,
                internet_facing = excluded.internet_facing,
                criticality = excluded.criticality,
                data_sensitivity = excluded.data_sensitivity,
                owner = excluded.owner,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (
                key,
                asset_name,
                asset_ip,
                None if internet_facing is None else int(internet_facing),
                criticality,
                data_sensitivity,
                owner,
                notes,
                now.isoformat(),
            ),
        )

    ensure_history_schema()
    inventory = get_inventory()
    changes = []

    for finding in repository.list_all():
        if asset_key(finding.asset) != key:
            continue

        before_score = finding.assessment.astra_score
        before_priority = (
            finding.assessment.priority.value if finding.assessment.priority else None
        )

        apply_inventory(finding, inventory)
        finding.assessment = calculate_priority(finding)
        if (finding.assessment.confidence or 0) < LOW_CONFIDENCE:
            finding.requires_review = True
        finding.updated_at = now
        repository.save(finding)

        after_priority = finding.assessment.priority.value
        if (
            before_score == finding.assessment.astra_score
            and before_priority == after_priority
        ):
            continue

        record_history_event(
            finding_id=finding.finding_id,
            event_type="context_change",
            previous_score=before_score,
            new_score=finding.assessment.astra_score,
            previous_priority=before_priority,
            new_priority=after_priority,
            reason=f"Asset context updated for {asset_name or key}",
            metadata={
                "asset_key": key,
                "context": {field: getattr(finding.asset, field) for field in CONTEXT_FIELDS},
                "model_version": finding.assessment.model_version,
            },
        )
        changes.append({
            "finding_id": finding.finding_id,
            "title": finding.title,
            "cve_id": finding.vulnerability.cve_id,
            "previous_score": before_score,
            "new_score": finding.assessment.astra_score,
            "previous_priority": before_priority,
            "new_priority": after_priority,
            "direction": (
                "up"
                if PRIORITY_RANK.get(after_priority, 0) > PRIORITY_RANK.get(before_priority, 0)
                or (finding.assessment.astra_score or 0) > (before_score or 0)
                else "down"
            ),
        })

    # A raised priority can invalidate an accepted or deferred risk.
    decisions = review_decisions(repository) if changes else {"newly_flagged": 0}

    return {
        "asset": inventory[key],
        "rescored": changes,
        "decisions_flagged": decisions["newly_flagged"],
    }
