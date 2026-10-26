"""
Software journey: vulnerabilities traced across versions, builds, features
and SDLC stages.

    Product            e.g. "Contoso Shop"
      Version / build  1.0 (build 120), 1.2, 1.5 ... each at an SDLC stage
      Feature          "Card payments", in segment "Payments", introduced in 1.2

For every finding ASTRA keeps a trace: which feature or change introduced
it, the version it was introduced in, the version, build and SDLC stage it
was found in, the version it was fixed in, and why it happened. A presence
record per version says whether the finding was seen in that version's
test, which gives the journey: new in 1.2, still open in 1.5, gone in 2.0.

When a report is uploaded for a version, its findings are compared with the
previous tested version:

    new          found now, not in the previous version
    still open   in both
    gone         in the previous version, not now: likely fixed. Only a
                 suggestion until an analyst confirms it, because a smaller
                 test scope also makes findings disappear.
    reopened     marked fixed earlier, found again: a regression

The same finding in two reports is one finding (see finding_fingerprint),
which is what lets a vulnerability be followed from version to version.
Scores in the journey are the findings' current ASTRA scores.
"""

import re
from datetime import datetime, timezone
from uuid import uuid4

from app.auth import workspaces
from app.persistence.database import get_connection

SDLC_STAGES = [
    ("requirements", "Requirements"),
    ("design", "Design"),
    ("development", "Development"),
    ("testing", "Testing / QA"),
    ("staging", "Staging / UAT"),
    ("production", "Production"),
]
STAGE_KEYS = [key for key, _label in SDLC_STAGES]
VERSION_STATUSES = ("planned", "in development", "in testing", "released", "retired")

LIMITS = {"name": 120, "organisation": 120, "description": 600, "version": 40, "build": 60,
          "segment": 80, "notes": 1000, "cause": 1000}


class SdlcError(ValueError):
    """A request that does not fit the product's data (bad stage, missing name)."""


class SdlcNotFound(SdlcError):
    """An unknown product, version, feature or finding."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(value, field: str) -> str | None:
    text = " ".join(str(value or "").split())
    return text[: LIMITS.get(field, 200)] or None


def _stage(value) -> str | None:
    if value in (None, ""):
        return None
    key = str(value).strip().lower()
    aliases = {"dev": "development", "qa": "testing", "test": "testing", "uat": "staging",
               "prod": "production", "live": "production", "release": "production"}
    key = aliases.get(key, key)
    if key not in STAGE_KEYS:
        raise SdlcError(f"Unknown SDLC stage '{value}'. Use one of: {', '.join(STAGE_KEYS)}.")
    return key


def ensure_sdlc_schema() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                product_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                organisation TEXT,
                description TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS product_versions (
                version_id TEXT PRIMARY KEY,
                product_id TEXT NOT NULL,
                version TEXT NOT NULL,
                build TEXT,
                stage TEXT,
                status TEXT,
                released_at TEXT,
                notes TEXT,
                seq_no INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_versions_product
                ON product_versions(product_id, seq_no);

            CREATE TABLE IF NOT EXISTS product_features (
                feature_id TEXT PRIMARY KEY,
                product_id TEXT NOT NULL,
                name TEXT NOT NULL,
                segment TEXT,
                introduced_version_id TEXT,
                notes TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS finding_trace (
                finding_id TEXT PRIMARY KEY,
                product_id TEXT NOT NULL,
                feature_id TEXT,
                introduced_version_id TEXT,
                found_version_id TEXT,
                found_stage TEXT,
                fixed_version_id TEXT,
                fix_confirmed INTEGER NOT NULL DEFAULT 0,
                reopened INTEGER NOT NULL DEFAULT 0,
                cause TEXT,
                updated_by TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_trace_product
                ON finding_trace(product_id);

            CREATE TABLE IF NOT EXISTS version_findings (
                version_id TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                state TEXT NOT NULL,
                source TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (version_id, finding_id)
            );
            """
        )


# ============================================================
# Products, versions, features
# ============================================================

def list_products() -> list[dict]:
    ensure_sdlc_schema()
    with get_connection() as connection:
        products = [dict(row) for row in connection.execute(
            "SELECT * FROM products ORDER BY LOWER(name)"
        ).fetchall() if workspaces.allows(row["organisation"])]
        for product in products:
            versions = sorted(
                (dict(row) for row in connection.execute(
                    "SELECT version, build, stage, seq_no FROM product_versions WHERE product_id = ?",
                    (product["product_id"],),
                ).fetchall()),
                key=version_order,
                reverse=True,
            )
            product["version_count"] = len(versions)
            product["latest_version"] = (
                {k: versions[0][k] for k in ("version", "build", "stage")} if versions else None
            )
            product["traced_findings"] = connection.execute(
                "SELECT COUNT(*) AS n FROM finding_trace WHERE product_id = ?",
                (product["product_id"],),
            ).fetchone()["n"]
    return products


def create_product(name: str, organisation: str | None = None, description: str | None = None) -> dict:
    ensure_sdlc_schema()
    name = _clean(name, "name")
    if not name:
        raise SdlcError("A product needs a name.")
    organisation = _clean(organisation, "organisation")
    if not workspaces.allows(organisation):
        raise SdlcError("Your account does not have access to this organisation's workspace.")
    existing = find_product(name, organisation)
    if existing:
        return existing
    product = {
        "product_id": uuid4().hex,
        "name": name,
        "organisation": organisation,
        "description": _clean(description, "description"),
        "created_at": _now(),
    }
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO products (product_id, name, organisation, description, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            tuple(product.values()),
        )
    return product


def find_product(name: str, organisation: str | None = None) -> dict | None:
    ensure_sdlc_schema()
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM products WHERE LOWER(name) = LOWER(?) "
            "AND LOWER(COALESCE(organisation, '')) = LOWER(COALESCE(?, ''))",
            (name, organisation),
        ).fetchone()
    return dict(row) if row else None


def get_product(product_id: str) -> dict:
    ensure_sdlc_schema()
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM products WHERE product_id = ?", (product_id,)).fetchone()
    if row is None or not workspaces.allows(row["organisation"]):
        raise SdlcNotFound("Unknown product.")
    return dict(row)


def add_version(
    product_id: str,
    version: str,
    build: str | None = None,
    stage: str | None = None,
    status: str | None = None,
    released_at: str | None = None,
    notes: str | None = None,
) -> dict:
    """A version (and build) of a product; the same version and build twice is one record."""
    get_product(product_id)
    version = _clean(version, "version")
    if not version:
        raise SdlcError("A version needs a number or name, such as 1.5.")
    build = _clean(build, "build")
    stage = _stage(stage)
    status = _status(status)
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM product_versions WHERE product_id = ? AND LOWER(version) = LOWER(?) "
            "AND LOWER(COALESCE(build, '')) = LOWER(COALESCE(?, ''))",
            (product_id, version, build),
        ).fetchone()
        if row:
            existing = dict(row)
            # A later upload can move the version on (testing -> production).
            updates = {k: v for k, v in (("stage", stage), ("status", status)) if v and v != existing[k]}
            if updates:
                _update(connection, "product_versions", "version_id", existing["version_id"], updates)
                existing.update(updates)
            return existing
        seq_no = connection.execute(
            "SELECT COALESCE(MAX(seq_no), 0) + 1 AS n FROM product_versions WHERE product_id = ?",
            (product_id,),
        ).fetchone()["n"]
        record = {
            "version_id": uuid4().hex,
            "product_id": product_id,
            "version": version,
            "build": build,
            "stage": stage,
            "status": status or ("released" if stage == "production" else None),
            "released_at": _clean(released_at, "version"),
            "notes": _clean(notes, "notes"),
            "seq_no": seq_no,
            "created_at": _now(),
        }
        connection.execute(
            "INSERT INTO product_versions (version_id, product_id, version, build, stage, status, "
            "released_at, notes, seq_no, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(record.values()),
        )
    return record


def update_version(version_id: str, **fields) -> dict:
    version = _version(version_id)
    updates = {}
    if "stage" in fields:
        updates["stage"] = _stage(fields["stage"])
    if "status" in fields:
        updates["status"] = _status(fields["status"])
    for key in ("released_at", "notes", "build"):
        if key in fields:
            updates[key] = _clean(fields[key], "notes" if key == "notes" else "build")
    if updates:
        with get_connection() as connection:
            _update(connection, "product_versions", "version_id", version_id, updates)
        version.update(updates)
    return version


def add_feature(
    product_id: str,
    name: str,
    segment: str | None = None,
    introduced_version_id: str | None = None,
    notes: str | None = None,
) -> dict:
    get_product(product_id)
    name = _clean(name, "name")
    if not name:
        raise SdlcError("A feature needs a name.")
    if introduced_version_id:
        _version(introduced_version_id, product_id)
    record = {
        "feature_id": uuid4().hex,
        "product_id": product_id,
        "name": name,
        "segment": _clean(segment, "segment"),
        "introduced_version_id": introduced_version_id or None,
        "notes": _clean(notes, "notes"),
        "created_at": _now(),
    }
    with get_connection() as connection:
        connection.execute(
            "INSERT INTO product_features (feature_id, product_id, name, segment, "
            "introduced_version_id, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            tuple(record.values()),
        )
    return record


def update_feature(feature_id: str, **fields) -> dict:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM product_features WHERE feature_id = ?", (feature_id,)).fetchone()
    if row is None:
        raise SdlcNotFound("Unknown feature.")
    get_product(row["product_id"])
    feature = dict(row)
    updates = {}
    for key in ("name", "segment", "notes"):
        if key in fields:
            updates[key] = _clean(fields[key], key)
    if "name" in updates and not updates["name"]:
        raise SdlcError("A feature needs a name.")
    if "introduced_version_id" in fields:
        if fields["introduced_version_id"]:
            _version(fields["introduced_version_id"], feature["product_id"])
        updates["introduced_version_id"] = fields["introduced_version_id"] or None
    if updates:
        with get_connection() as connection:
            _update(connection, "product_features", "feature_id", feature_id, updates)
        feature.update(updates)
    return feature


# ============================================================
# Finding traces
# ============================================================

def _finding_visible(finding_id: str) -> bool:
    from app.persistence.repository import FindingRepository

    return FindingRepository().get(finding_id) is not None


def get_trace(finding_id: str) -> dict | None:
    ensure_sdlc_schema()
    if not _finding_visible(finding_id):
        return None
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM finding_trace WHERE finding_id = ?", (finding_id,)).fetchone()
        if row is None:
            return None
        trace = dict(row)
        trace["seen_in"] = [
            dict(item) for item in connection.execute(
                "SELECT v.version_id, v.version, v.build, v.stage, vf.state, vf.source, vf.recorded_at "
                "FROM version_findings vf JOIN product_versions v ON v.version_id = vf.version_id "
                "WHERE vf.finding_id = ? ORDER BY v.seq_no",
                (finding_id,),
            ).fetchall()
        ]
    trace["fix_confirmed"] = bool(trace["fix_confirmed"])
    trace["reopened"] = bool(trace["reopened"])
    return trace


def set_trace(finding_id: str, product_id: str, updated_by: str | None = None, **fields) -> dict:
    """Create or change a finding's trace; only the given fields change."""
    get_product(product_id)
    if not _finding_visible(finding_id):
        raise SdlcNotFound("Unknown finding.")
    current = get_trace(finding_id)
    if current and current["product_id"] != product_id:
        # Moving a finding to another product drops the old product's links.
        current = None
        with get_connection() as connection:
            connection.execute("DELETE FROM finding_trace WHERE finding_id = ?", (finding_id,))

    values: dict = {}
    for key in ("introduced_version_id", "found_version_id", "fixed_version_id"):
        if key in fields:
            if fields[key]:
                _version(fields[key], product_id)
            values[key] = fields[key] or None
    if "feature_id" in fields:
        if fields["feature_id"]:
            _feature(fields["feature_id"], product_id)
        values["feature_id"] = fields["feature_id"] or None
    if "found_stage" in fields:
        values["found_stage"] = _stage(fields["found_stage"])
    if "cause" in fields:
        values["cause"] = _clean(fields["cause"], "cause")
    if "fix_confirmed" in fields:
        values["fix_confirmed"] = 1 if fields["fix_confirmed"] else 0
    if "reopened" in fields:
        values["reopened"] = 1 if fields["reopened"] else 0
    if values.get("fixed_version_id") is None and "fixed_version_id" in values:
        values["fix_confirmed"] = 0

    values["updated_by"] = _clean(updated_by, "name")
    values["updated_at"] = _now()
    with get_connection() as connection:
        if current is None:
            record = {"finding_id": finding_id, "product_id": product_id, "fix_confirmed": 0, "reopened": 0, **values}
            columns = ", ".join(record)
            marks = ", ".join("?" for _ in record)
            connection.execute(
                f"INSERT INTO finding_trace ({columns}) VALUES ({marks})",  # nosec B608 - fixed column names
                tuple(record.values()),
            )
        else:
            _update(connection, "finding_trace", "finding_id", finding_id, values)
        if values.get("found_version_id"):
            _mark(connection, values["found_version_id"], finding_id, "present", "analyst", keep_existing=True)
    return get_trace(finding_id)


def set_presence(version_id: str, finding_id: str, state: str) -> dict:
    """An analyst records whether a finding was present in a version's test."""
    if state not in ("present", "absent", "unknown"):
        raise SdlcError("State must be present, absent or unknown.")
    version = _version(version_id)
    if not _finding_visible(finding_id):
        raise SdlcNotFound("Unknown finding.")
    with get_connection() as connection:
        if state == "unknown":
            connection.execute(
                "DELETE FROM version_findings WHERE version_id = ? AND finding_id = ?", (version_id, finding_id)
            )
        else:
            _mark(connection, version_id, finding_id, state, "analyst")
    return {"version_id": version["version_id"], "finding_id": finding_id, "state": state}


# ============================================================
# Upload: link findings to a version and compare with the previous one
# ============================================================

def link_upload(
    *,
    product: str,
    organisation: str | None,
    version: str,
    build: str | None,
    stage: str | None,
    finding_ids: list[str],
    uploaded_by: str | None = None,
) -> dict:
    """
    Record that these findings were found in this version, fill the traces
    an analyst has not set, and compare with the previous tested version.
    """
    product_record = create_product(product, organisation)
    product_id = product_record["product_id"]
    version_record = add_version(product_id, version, build, stage)
    version_id = version_record["version_id"]
    previous = _previous_tested_version(product_id, version_record)

    present = list(dict.fromkeys(finding_ids))
    with get_connection() as connection:
        for finding_id in present:
            _mark(connection, version_id, finding_id, "present", "upload")

    previous_present: set[str] = set()
    if previous:
        with get_connection() as connection:
            previous_present = {
                row["finding_id"] for row in connection.execute(
                    "SELECT finding_id FROM version_findings WHERE version_id = ? AND state = 'present'",
                    (previous["version_id"],),
                ).fetchall()
            }

    new, still_open, reopened = [], [], []
    for finding_id in present:
        trace = get_trace(finding_id)
        if trace and trace["product_id"] != product_id:
            continue  # traced to another product by an analyst: leave it
        if trace is None:
            set_trace(
                finding_id, product_id, uploaded_by,
                found_version_id=version_id,
                introduced_version_id=version_id,
                found_stage=version_record["stage"],
            )
            (still_open if finding_id in previous_present else new).append(finding_id)
            continue
        changes: dict = {}
        if not trace["found_version_id"]:
            changes["found_version_id"] = version_id
        if not trace["found_stage"] and version_record["stage"]:
            changes["found_stage"] = version_record["stage"]
        if trace["fixed_version_id"] and trace["fixed_version_id"] != version_id:
            # Fixed earlier, found again.
            changes.update(fixed_version_id=None, reopened=True)
            reopened.append(finding_id)
        if changes:
            set_trace(finding_id, product_id, uploaded_by, **changes)
        if finding_id in previous_present:
            still_open.append(finding_id)
        elif finding_id not in reopened:
            new.append(finding_id)

    gone = sorted(previous_present - set(present))
    with get_connection() as connection:
        for finding_id in gone:
            _mark(connection, version_id, finding_id, "absent", "upload")
    for finding_id in gone:
        trace = get_trace(finding_id)
        if trace and trace["product_id"] == product_id and not trace["fixed_version_id"]:
            # A suggestion: shown as "likely fixed" until an analyst confirms.
            set_trace(finding_id, product_id, uploaded_by, fixed_version_id=version_id, fix_confirmed=False)

    titles = _titles([*new, *still_open, *gone, *reopened])
    describe = lambda ids: [{"finding_id": i, "title": titles.get(i)} for i in ids]  # noqa: E731
    return {
        "product": product_record,
        "version": version_record,
        "previous_version": previous,
        "new": describe(new),
        "still_open": describe(still_open),
        "likely_fixed": describe(gone),
        "reopened": describe(reopened),
    }


# ============================================================
# Journey
# ============================================================

def journey(product_id: str) -> dict:
    """Everything the Software Journey page shows for one product."""
    product = get_product(product_id)
    with get_connection() as connection:
        versions = sorted(
            (dict(r) for r in connection.execute(
                "SELECT * FROM product_versions WHERE product_id = ?", (product_id,)
            ).fetchall()),
            key=version_order,
        )
        features = [dict(r) for r in connection.execute(
            "SELECT * FROM product_features WHERE product_id = ? ORDER BY LOWER(COALESCE(segment, '')), LOWER(name)",
            (product_id,),
        ).fetchall()]
        traces = [dict(r) for r in connection.execute(
            "SELECT t.*, f.title, f.astra_score, f.astra_priority, f.analyst_priority, f.status, "
            "f.cve_id, f.cwe_id, f.asset_ip, f.hostname FROM finding_trace t "
            "JOIN findings f ON f.finding_id = t.finding_id WHERE t.product_id = ?",
            (product_id,),
        ).fetchall()]
        presence_rows = connection.execute(
            "SELECT vf.version_id, vf.finding_id, vf.state FROM version_findings vf "
            "JOIN product_versions v ON v.version_id = vf.version_id WHERE v.product_id = ?",
            (product_id,),
        ).fetchall()

    by_id = {t["finding_id"]: t for t in traces}
    presence: dict[str, dict[str, str]] = {}
    for row in presence_rows:
        if row["finding_id"] in by_id:
            presence.setdefault(row["version_id"], {})[row["finding_id"]] = row["state"]

    for t in traces:
        t["priority"] = t["analyst_priority"] or t["astra_priority"] or "LOW"
        t["fix_confirmed"] = bool(t["fix_confirmed"])
        t["reopened"] = bool(t["reopened"])
        t["closed"] = t["status"] in ("resolved", "closed", "fixed", "false_positive", "accepted")
        t["states"] = {v["version_id"]: presence.get(v["version_id"], {}).get(t["finding_id"]) for v in versions}

    previous_open: set[str] | None = None
    for version in versions:
        states = presence.get(version["version_id"], {})
        open_ids = {fid for fid, state in states.items() if state == "present"}
        tested = bool(states)
        version["tested"] = tested
        version["open"] = len(open_ids)
        version["risk"] = sum(by_id[fid]["astra_score"] or 0 for fid in open_ids)
        version["by_priority"] = {
            level: sum(1 for fid in open_ids if by_id[fid]["priority"] == level) for level in ("HIGH", "MEDIUM", "LOW")
        }
        version["introduced"] = sum(1 for t in traces if t["introduced_version_id"] == version["version_id"])
        version["fixed"] = sum(1 for t in traces if t["fixed_version_id"] == version["version_id"])
        if tested and previous_open is not None:
            version["new"] = len(open_ids - previous_open)
            version["gone"] = len(previous_open - open_ids)
        else:
            version["new"] = len(open_ids) if tested else 0
            version["gone"] = 0
        if tested:
            previous_open = open_ids

    tested_versions = [v for v in versions if v["tested"]]
    latest = tested_versions[-1] if tested_versions else None
    open_now = [
        t for t in traces
        if latest and t["states"].get(latest["version_id"]) == "present" and not t["closed"]
    ]
    open_now_ids = {t["finding_id"] for t in open_now}

    # Where in the lifecycle the findings were caught.
    funnel = []
    staged = [t for t in traces if t["found_stage"]]
    for key, label in SDLC_STAGES:
        funnel.append({"stage": key, "label": label, "count": sum(1 for t in staged if t["found_stage"] == key)})
    before_production = sum(1 for t in staged if t["found_stage"] != "production")
    shift_left = round(100 * before_production / len(staged)) if staged else None

    feature_names = {f["feature_id"]: f for f in features}
    for feature in features:
        linked = [t for t in traces if t["feature_id"] == feature["feature_id"]]
        feature["findings"] = len(linked)
        feature["open"] = sum(1 for t in linked if t["finding_id"] in open_now_ids)
        feature["risk"] = sum(t["astra_score"] or 0 for t in linked if t["finding_id"] in open_now_ids)
    segments: dict[str, dict] = {}
    for t in traces:
        feature = feature_names.get(t["feature_id"])
        segment = (feature or {}).get("segment") or "Not assigned"
        entry = segments.setdefault(segment, {"segment": segment, "findings": 0, "open": 0, "risk": 0})
        entry["findings"] += 1
        if t["finding_id"] in open_now_ids:
            entry["open"] += 1
            entry["risk"] += t["astra_score"] or 0

    # Forecast: the next version if the open High findings are fixed.
    high_ids = {t["finding_id"] for t in open_now if t["priority"] == "HIGH"}
    forecast = {
        "based_on": latest["version_id"] if latest else None,
        "open_now": len(open_now),
        "risk_now": sum(t["astra_score"] or 0 for t in open_now),
        "suggested_fix_ids": [t["finding_id"] for t in open_now if t["finding_id"] in high_ids],
        "risk_if_suggested_fixed": sum(t["astra_score"] or 0 for t in open_now if t["finding_id"] not in high_ids),
    }

    for t in traces:
        t["states"] = {vid: state for vid, state in t["states"].items() if state}
    traces.sort(key=lambda t: (-(t["astra_score"] or 0), t["title"] or ""))

    return {
        "product": product,
        "stages": [{"stage": k, "label": label} for k, label in SDLC_STAGES],
        "versions": versions,
        "features": features,
        "segments": sorted(segments.values(), key=lambda s: -s["risk"]),
        "findings": traces,
        "open_finding_ids": [t["finding_id"] for t in open_now],
        "funnel": funnel,
        "shift_left_percent": shift_left,
        "forecast": forecast,
    }


# ============================================================
# Helpers
# ============================================================

def _status(value) -> str | None:
    if value in (None, ""):
        return None
    status = str(value).strip().lower()
    if status not in VERSION_STATUSES:
        raise SdlcError(f"Unknown status '{value}'. Use one of: {', '.join(VERSION_STATUSES)}.")
    return status


def _version(version_id: str, product_id: str | None = None) -> dict:
    ensure_sdlc_schema()
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM product_versions WHERE version_id = ?", (version_id,)).fetchone()
    if row is None or (product_id and row["product_id"] != product_id):
        raise SdlcNotFound("Unknown version for this product.")
    get_product(row["product_id"])
    return dict(row)


def _feature(feature_id: str, product_id: str) -> dict:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM product_features WHERE feature_id = ?", (feature_id,)).fetchone()
    if row is None or row["product_id"] != product_id:
        raise SdlcNotFound("Unknown feature for this product.")
    get_product(product_id)
    return dict(row)


def version_order(version: dict) -> tuple:
    """
    1.0 < 1.2 < 1.5 < 2.0, then by build, then by when it was entered: a
    report for an older version uploaded later still sits before the newer
    version, and is compared with the version before it.
    """
    def numbers(text) -> tuple:
        return tuple(int(part) for part in re.findall(r"\d+", str(text or ""))[:6])

    return (numbers(version.get("version")), numbers(version.get("build")), version.get("seq_no") or 0)


def _previous_tested_version(product_id: str, current: dict) -> dict | None:
    """The tested version just before `current` in version order."""
    with get_connection() as connection:
        rows = [dict(row) for row in connection.execute(
            "SELECT v.* FROM product_versions v WHERE v.product_id = ? AND v.version_id != ? "
            "AND EXISTS (SELECT 1 FROM version_findings vf WHERE vf.version_id = v.version_id)",
            (product_id, current["version_id"]),
        ).fetchall()]
    earlier = [row for row in rows if version_order(row) < version_order(current)]
    return max(earlier, key=version_order) if earlier else None


def _mark(connection, version_id: str, finding_id: str, state: str, source: str, keep_existing: bool = False) -> None:
    if keep_existing and connection.execute(
        "SELECT 1 FROM version_findings WHERE version_id = ? AND finding_id = ?", (version_id, finding_id)
    ).fetchone():
        return
    connection.execute("DELETE FROM version_findings WHERE version_id = ? AND finding_id = ?", (version_id, finding_id))
    connection.execute(
        "INSERT INTO version_findings (version_id, finding_id, state, source, recorded_at) VALUES (?, ?, ?, ?, ?)",
        (version_id, finding_id, state, source, _now()),
    )


_UPDATABLE = {
    "product_versions": {"stage", "status", "released_at", "notes", "build"},
    "product_features": {"name", "segment", "introduced_version_id", "notes"},
    "finding_trace": {"feature_id", "introduced_version_id", "found_version_id", "found_stage",
                      "fixed_version_id", "fix_confirmed", "reopened", "cause", "updated_by", "updated_at"},
}


def _update(connection, table: str, key: str, key_value: str, values: dict) -> None:
    # Table and column names come only from the fixed _UPDATABLE sets.
    columns = [column for column in values if column in _UPDATABLE[table]]
    if not columns:
        return
    assignments = ", ".join(f"{column} = ?" for column in columns)
    connection.execute(
        f"UPDATE {table} SET {assignments} WHERE {key} = ?",  # nosec B608
        (*(values[column] for column in columns), key_value),
    )


def _titles(finding_ids: list[str]) -> dict[str, str]:
    if not finding_ids:
        return {}
    marks = ", ".join("?" for _ in finding_ids)
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT finding_id, title FROM findings WHERE finding_id IN ({marks})",  # nosec B608
            tuple(finding_ids),
        ).fetchall()
    return {row["finding_id"]: row["title"] for row in rows}
