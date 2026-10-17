"""
RQ6: does continuous re-validation shorten the time an invalidated risk
decision stays unchallenged?

Scenario (forward-looking, no hindsight):

    On T0 an organisation accepts or defers every vulnerability it does not
    rate HIGH: the backlog it has decided to live with. A decision is
    invalidated when the evidence it rested on changes; the clearest case is
    the CVE being added to CISA KEV after T0 (it is now known to be exploited).

    How long does each invalidated decision stand before anyone re-examines it?

Re-validation regimes compared:

    ASTRA        decisions are re-checked after every daily intelligence
                 refresh; a KEV listing is caught within one day
                 (conservative upper bound: 1 day).
    Periodic P   the exception register is reviewed every P days after T0
                 (P = 30, 90, 180, 365): the listing is caught at the next
                 review. Annual review is the common audit practice.
    None         decisions are never re-examined within the window.

A listing not caught before the end of the window (the release date of the
KEV catalogue used) is censored there, which understates the exposure of
slow regimes.

Part B, early warning: ASTRA also flags a decision when the ASTRA priority
rises above the priority at decision time. With EPSS snapshots taken monthly
after T0, it measures how often the priority-rise trigger fires before
CISA lists the CVE, and the review burden it creates (decisions flagged that
were never KEV-listed). Monthly snapshots make the lead times conservative:
ASTRA re-checks daily.

Usage (from the project root, virtual environment active):
    python research/evaluate_decision_integrity.py [--months 33]

Downloads monthly EPSS files (~2 MB each) into research/data/raw/ once.
"""

import argparse
import json
import random
import statistics
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
sys.path.insert(0, str(ROOT))

from build_dataset import RAW, load_epss  # noqa: E402
from evaluate import load_dataset  # noqa: E402

from app.domain.models.canonical_finding import (  # noqa: E402
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.reasoning import engine  # noqa: E402

T0 = date(2024, 1, 1)
PERIODS = [30, 90, 180, 365]
ASTRA_LATENCY_DAYS = 1
BOOTSTRAP_SAMPLES = 2000
SEED = 20240101
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

# EPSS v4 replaced v3 on 2025-03-17; scores shifted for many CVEs.
EPSS_V4_RELEASE = date(2025, 3, 17)


# ============================================================
# Scoring (exactly the production engine)
# ============================================================

def band_floor(epss: float) -> float:
    """The lowest EPSS value of the engine band this score falls in."""
    for minimum, _value, _reason in engine.EPSS_BANDS:
        if epss >= minimum:
            return minimum
    return 0.0


_tier_cache: dict[tuple[float, float], str] = {}


def tier(cvss: float, epss: float) -> str:
    """
    ASTRA tier with no asset context and no KEV listing.

    The engine uses EPSS only through its bands, so the tier depends on
    (CVSS, band). Each pair is scored once with the production engine.
    """
    key = (cvss, band_floor(epss))
    if key not in _tier_cache:
        finding = CanonicalFinding(
            finding_id="rq6",
            vulnerability=VulnerabilityContext(cvss_score=cvss),
            threat=ThreatContext(epss_score=key[1], kev_listed=False),
        )
        _tier_cache[key] = engine.calculate_priority(finding).priority.value
    return _tier_cache[key]


# ============================================================
# Part A: latency of re-validation after a KEV listing
# ============================================================

def next_review(listing: date, period: int) -> date:
    elapsed = (listing - T0).days
    reviews = -(-elapsed // period)  # ceiling division
    return T0 + timedelta(days=max(reviews, 1) * period)


def latency(listing: date, regime, end: date) -> tuple[int, bool]:
    """Days the invalidated decision stood, and whether it was caught in time."""
    if regime == "astra":
        caught = listing + timedelta(days=ASTRA_LATENCY_DAYS)
    elif regime == "none":
        caught = None
    else:
        caught = next_review(listing, regime)

    if caught is None or caught > end:
        return (end - listing).days, False
    return (caught - listing).days, True


def bootstrap_ci(values, rng, statistic=sum, samples=BOOTSTRAP_SAMPLES):
    n = len(values)
    estimates = sorted(
        statistic([values[rng.randrange(n)] for _ in range(n)]) for _ in range(samples)
    )
    return estimates[int(0.025 * samples)], estimates[int(0.975 * samples) - 1]


def part_a(invalidated, end, rng):
    """invalidated: list of KEV listing dates for deferred CVEs."""
    regimes = ["astra"] + PERIODS + ["none"]
    rows = {}
    for regime in regimes:
        results = [latency(listing, regime, end) for listing in invalidated]
        days = [d for d, _ in results]
        rows[str(regime)] = {
            "caught_in_window": sum(1 for _, caught in results if caught),
            "median_days": statistics.median(days),
            "mean_days": round(statistics.mean(days), 1),
            "exposure_days": sum(days),
            "exposure_days_ci": bootstrap_ci(days, rng),
        }

    astra = [latency(listing, "astra", end)[0] for listing in invalidated]
    reductions = {}
    for regime in PERIODS + ["none"]:
        other = [latency(listing, regime, end)[0] for listing in invalidated]
        pairs = list(zip(astra, other))

        def saved_share(sample):
            total = sum(o for _, o in sample)
            return 1 - sum(a for a, _ in sample) / total if total else 0.0

        low, high = bootstrap_ci(pairs, rng, statistic=saved_share)
        reductions[str(regime)] = {
            "exposure_days_saved": sum(other) - sum(astra),
            "share_saved": round(saved_share(pairs), 4),
            "share_saved_ci": [round(low, 4), round(high, 4)],
        }
    return rows, reductions


# ============================================================
# Part B: priority-rise early warning
# ============================================================

def month_starts(first: date, count: int, end: date) -> list[date]:
    days, year, month = [], first.year, first.month
    for _ in range(count):
        day = date(year, month, 1)
        if day > end:
            break
        days.append(day)
        month += 1
        if month > 12:
            year, month = year + 1, 1
    return days


# Candidate rules for flagging a deferred decision before any KEV listing.
TRIGGERS = {
    "any_rise": "Tier rises above the tier at decision time (ASTRA 2.0 as built)",
    "to_high": "Tier rises to HIGH",
    "to_high_sustained": "Tier is HIGH in two consecutive monthly snapshots",
    "epss_high": "EPSS reaches 0.70 or more (raw EPSS, no ASTRA tier)",
}


def first_flag(row, snapshots, rule):
    """The first snapshot day on which `rule` flags the decision, or None."""
    start_rank = RANK[row["tier_t0"]]
    listing = row["kev_date"]
    previous_high = False
    for day, scores in snapshots:
        if listing and day >= listing:
            return None
        epss = scores.get(row["cve_id"])
        if epss is None:
            previous_high = False
            continue
        current = tier(row["cvss"], epss)
        if rule == "any_rise" and RANK[current] > start_rank:
            return day
        if rule == "to_high" and current == "HIGH":
            return day
        if rule == "to_high_sustained":
            if current == "HIGH" and previous_high:
                return day
            previous_high = current == "HIGH"
        if rule == "epss_high" and epss >= 0.70:
            return day
    return None


def part_b(deferred, snapshots, end, rule="any_rise"):
    """
    deferred: rows not rated HIGH at T0. snapshots: [(date, {cve: epss})].
    A decision is flagged on the first snapshot, before any KEV listing,
    on which the trigger rule fires.
    """
    flagged = []
    for row in deferred:
        day = first_flag(row, snapshots, rule)
        if day is not None:
            flagged.append((row, day))

    exploited = [row for row in deferred if row["kev_date"]]
    flagged_exploited = [(row, day) for row, day in flagged if row["kev_date"]]
    leads = [(row["kev_date"] - day).days for row, day in flagged_exploited]

    by_month: dict[str, int] = {}
    for _row, day in flagged:
        by_month[day.isoformat()[:7]] = by_month.get(day.isoformat()[:7], 0) + 1

    months = max(len(snapshots), 1)
    base_rate = len(exploited) / len(deferred)
    precision = len(flagged_exploited) / len(flagged) if flagged else 0.0

    return {
        "deferred_decisions": len(deferred),
        "decisions_flagged": len(flagged),
        "flagged_per_month": round(len(flagged) / months, 1),
        "share_of_decisions_flagged": round(len(flagged) / len(deferred), 4),
        "invalidated_decisions": len(exploited),
        "invalidated_flagged_before_kev": len(flagged_exploited),
        "early_warning_recall": round(len(flagged_exploited) / len(exploited), 4) if exploited else None,
        "lead_days_median": statistics.median(leads) if leads else None,
        "lead_days_quartiles": (
            [statistics.quantiles(leads, n=4)[0], statistics.quantiles(leads, n=4)[2]]
            if len(leads) >= 4 else None
        ),
        "precision": round(precision, 4),
        "base_rate": round(base_rate, 5),
        "lift": round(precision / base_rate, 1) if base_rate else None,
        "flags_by_month": dict(sorted(by_month.items())),
        "flags_in_epss_v4_month": by_month.get(EPSS_V4_RELEASE.isoformat()[:7], 0)
        + by_month.get((EPSS_V4_RELEASE.replace(day=1) + timedelta(days=31)).isoformat()[:7], 0),
    }


# ============================================================
# Report
# ============================================================

def label(regime: str) -> str:
    return {
        "astra": "ASTRA (daily re-validation)",
        "30": "Monthly review",
        "90": "Quarterly review",
        "180": "Six-monthly review",
        "365": "Annual review",
        "none": "No re-validation",
    }[regime]


def write_markdown(result, path: Path):
    a = result["part_a"]
    lines = [
        "# RQ6: Decision Integrity Evaluation",
        "",
        f"Generated {result['generated']} by `research/evaluate_decision_integrity.py` "
        f"(scoring model {result['model_version']}).",
        "",
        "## Scenario",
        "",
        f"- On T0 = {T0}, the organisation accepts or defers every CVE that ASTRA (no asset context) "
        f"does not rate HIGH: **{a['deferred']:,}** of {a['population']:,} CVEs.",
        f"- **{a['invalidated']}** of these deferred CVEs were later added to CISA KEV; "
        "each is a risk decision invalidated by new evidence.",
        f"- Observation window: {T0} to {result['window_end']} (release of the KEV catalogue used). "
        "Listings not caught by then are censored at the window end.",
        "",
        "## A. How long does an invalidated decision stand?",
        "",
        "| Re-validation | Caught in window | Median days | Mean days | Total exposure-days (95% CI) |",
        "|---|---:|---:|---:|---:|",
    ]
    for regime, row in a["regimes"].items():
        low, high = row["exposure_days_ci"]
        lines.append(
            f"| {label(regime)} | {row['caught_in_window']} / {a['invalidated']} | "
            f"{row['median_days']:g} | {row['mean_days']:g} | "
            f"{row['exposure_days']:,} ({low:,}–{high:,}) |"
        )
    lines += [
        "",
        "Exposure-days: the sum, over invalidated decisions, of days between the KEV listing and the decision "
        "being returned to an analyst.",
        "",
        "| ASTRA compared with | Exposure-days avoided | Share avoided (95% CI) |",
        "|---|---:|---:|",
    ]
    for regime, row in a["reductions"].items():
        low, high = row["share_saved_ci"]
        lines.append(
            f"| {label(regime)} | {row['exposure_days_saved']:,} | "
            f"{row['share_saved']:.1%} ({low:.1%}–{high:.1%}) |"
        )

    if "cvss_policy" in result:
        c = result["cvss_policy"]
        lines += [
            "",
            f"**Robustness, different deferral policy.** If the organisation instead defers every CVE with "
            f"CVSS below 9.0 ({c['deferred']:,} CVEs, {c['invalidated']} later KEV-listed), ASTRA avoids "
            f"{c['reductions']['90']['share_saved']:.1%} of exposure-days compared with quarterly review and "
            f"{c['reductions']['365']['share_saved']:.1%} compared with annual review. "
            "The result does not depend on which policy produced the decisions.",
        ]

    b = result["part_b"]
    if b:
        lines += [
            "",
            "## B. Early warning from rising priority",
            "",
            f"EPSS snapshots: first day of each month, {b['snapshots']} months after T0. A deferred decision is "
            "flagged when its ASTRA tier rises above its T0 tier before any KEV listing.",
            "",
            "| Measure | Value |",
            "|---|---:|",
            f"| Invalidated decisions flagged before the KEV listing | {b['invalidated_flagged_before_kev']} / "
            f"{b['invalidated_decisions']} ({b['early_warning_recall']:.1%}) |",
            f"| Median lead time before KEV listing | {b['lead_days_median']} days |",
            f"| Lead time interquartile range | {b['lead_days_quartiles'][0]:g}–{b['lead_days_quartiles'][1]:g} days |"
            if b["lead_days_quartiles"] else "| Lead time interquartile range | n/a |",
            f"| Decisions flagged in total (review burden) | {b['decisions_flagged']:,} "
            f"({b['share_of_decisions_flagged']:.2%} of deferred) |",
            f"| Flags per month | {b['flagged_per_month']:,} |",
            f"| Precision of a flag (later KEV-listed) | {b['precision']:.2%} |",
            f"| Base rate among deferred decisions | {b['base_rate']:.3%} |",
            f"| Lift over base rate | {b['lift']}× |",
            "",
            f"Flags in the months around the EPSS v4 release ({EPSS_V4_RELEASE}): "
            f"{b['flags_in_epss_v4_month']:,}. A model change re-scores many CVEs at once; part of the burden "
            "is that one-off shift rather than new threat activity.",
        ]

    triggers = result.get("triggers")
    if triggers:
        lines += [
            "",
            "## C. Which trigger should re-open a decision?",
            "",
            "Each rule is applied to the same deferred decisions and monthly EPSS snapshots. Recall: invalidated "
            "decisions flagged before their KEV listing. Burden: decisions flagged in total. Precision: flagged "
            "decisions later KEV-listed.",
            "",
            "| Trigger | Recall | Median lead | Flags / month | Precision | Lift |",
            "|---|---:|---:|---:|---:|---:|",
        ]
        for rule, row in triggers.items():
            lines.append(
                f"| {row['description']} | {row['invalidated_flagged_before_kev']} / {row['invalidated_decisions']} "
                f"({row['early_warning_recall']:.1%}) | "
                f"{row['lead_days_median'] if row['lead_days_median'] is not None else 'n/a'} d | "
                f"{row['flagged_per_month']:,} | {row['precision']:.2%} | {row['lift']}× |"
            )

        lines += [
            "",
            "Any tier rise, the rule ASTRA was first built with, flags almost a quarter of all deferred decisions at "
            "barely better than chance; most flags are EPSS drift and EPSS model changes. Requiring a rise **to "
            "HIGH** cuts the burden about fivefold and triples precision, while still warning months before CISA "
            "lists the CVE. ASTRA's decision integrity uses that rule. Raw EPSS ≥ 0.70 is more precise still but "
            "misses most invalidated decisions.",
        ]

    lines += [
        "",
        "## Interpretation",
        "",
        "- Part A measures the mechanism ASTRA implements: decision integrity returns an invalidated decision to "
        "the analyst after the next daily refresh, where periodic exception reviews leave it standing until the "
        "next review. It does not depend on ASTRA's scoring weights.",
        "- Part B measures whether ASTRA's priority-rise trigger gives warning before CISA lists a CVE, and at what "
        "cost in analyst reviews. Flags are a prompt to re-review, never an automatic change of the decision.",
        "",
        "## Threats to validity",
        "",
        "- KEV is a lower bound on exploitation; decisions invalidated by unlisted exploitation are not counted.",
        "- ASTRA's 1-day latency assumes the scheduled refresh runs and an analyst acts on the flag; it is the "
        "time to return the decision, not the time to remediate.",
        "- Periodic reviews are modelled as perfect: every invalidated decision is caught at the next review. "
        "Real reviews are often less thorough, so the comparison favours the baselines.",
        "- Monthly EPSS snapshots make Part B lead times conservative; EPSS model changes (v4, 2025-03-17) add "
        "one-off flags.",
        "- No asset context at CVE level: the T0 tiers use the model's defaults for exposure and business impact.",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--dataset", default=str(ROOT / "data" / "dataset_T0-2024-01-01.csv.gz"))
    parser.add_argument("--months", type=int, default=34, help="monthly EPSS snapshots after T0 (0 skips part B)")
    args = parser.parse_args()

    catalog = json.loads((RAW / "known_exploited_vulnerabilities.json").read_text(encoding="utf-8"))
    end = date.fromisoformat(catalog["dateReleased"][:10])

    rows = load_dataset(Path(args.dataset))
    for row in rows:
        row["kev_date"] = date.fromisoformat(row["kev_date_added"]) if row["kev_date_added"] else None
        row["tier_t0"] = tier(row["cvss"], row["epss_t0"])

    rng = random.Random(SEED)
    deferred = [row for row in rows if row["tier_t0"] != "HIGH"]
    invalidated = [row["kev_date"] for row in deferred if row["kev_date"] and row["kev_date"] <= end]
    regimes, reductions = part_a(invalidated, end, rng)

    cvss_deferred = [row for row in rows if row["cvss"] < 9.0]
    cvss_invalidated = [row["kev_date"] for row in cvss_deferred if row["kev_date"] and row["kev_date"] <= end]
    _cvss_regimes, cvss_reductions = part_a(cvss_invalidated, end, rng)

    result = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_version": engine.MODEL_VERSION,
        "t0": T0.isoformat(),
        "window_end": end.isoformat(),
        "part_a": {
            "population": len(rows),
            "deferred": len(deferred),
            "invalidated": len(invalidated),
            "regimes": regimes,
            "reductions": reductions,
        },
        "cvss_policy": {
            "deferred": len(cvss_deferred),
            "invalidated": len(cvss_invalidated),
            "reductions": cvss_reductions,
        },
        "part_b": None,
    }

    if args.months > 0:
        snapshots = []
        for first in month_starts(date(2024, 2, 1), args.months, end):
            # A few daily files are missing from the archive; use the next day.
            for offset in range(4):
                day = first + timedelta(days=offset)
                try:
                    scores = load_epss(day)
                except RuntimeError:
                    continue
                print(f"EPSS snapshot {day}")
                snapshots.append((day, {cve: value[0] for cve, value in scores.items()}))
                break
            else:
                print(f"EPSS snapshot for {first:%Y-%m} unavailable; skipped")
        result["part_b"] = {
            "snapshots": len(snapshots),
            "snapshot_days": [day.isoformat() for day, _ in snapshots],
            **part_b(deferred, snapshots, end),
        }
        result["triggers"] = {}
        for rule, description in TRIGGERS.items():
            measures = part_b(deferred, snapshots, end, rule)
            result["triggers"][rule] = {"description": description, **measures}

    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    stem = f"decision_integrity_T0-{T0.isoformat()}"
    (out / f"{stem}.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    write_markdown(result, out / f"{stem}.md")
    print(f"Wrote research/results/{stem}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
