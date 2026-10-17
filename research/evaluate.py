"""
Evaluate ASTRA prioritisation against CVSS-only and EPSS-only baselines.

Question: given a fixed remediation workload, which ranking catches the most
vulnerabilities that were later confirmed as exploited (added to CISA KEV
after the T0 snapshot)?

Metrics follow the vulnerability-prioritisation literature (Jacobs et al.):

    coverage    share of exploited CVEs that a policy prioritises (recall)
    efficiency  share of prioritised CVEs that were exploited (precision)
    workload    share of all CVEs a policy prioritises

Ties are handled exactly: when a workload cut falls inside a group of equal
scores, each CVE in the group counts as selected with the same probability
(the expected value under random tie-breaking).

Confidence intervals are bootstrap percentiles over the exploited CVEs
(label-sampling uncertainty; the ranking itself is fixed).

Usage:
    python research/evaluate.py [--dataset research/data/dataset_T0-2024-01-01.csv.gz]
"""

import argparse
import csv
import gzip
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from app.domain.models.canonical_finding import (  # noqa: E402
    CanonicalFinding,
    ThreatContext,
    VulnerabilityContext,
)
from app.reasoning import engine  # noqa: E402

WORKLOADS = [0.01, 0.02, 0.05, 0.10, 0.20]
BOOTSTRAP_SAMPLES = 2000
SEED = 20240101


# ============================================================
# Data
# ============================================================

def load_dataset(path: Path) -> list[dict]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    for row in rows:
        row["cvss"] = float(row["cvss"])
        row["epss_t0"] = float(row["epss_t0"])
        row["exploited"] = int(row["exploited"])

    return rows


# ============================================================
# Scoring strategies
# ============================================================

def astra_scores(rows, weights=None, likelihood=None):
    """
    Score every CVE with the production engine.

    No asset context exists at CVE level, so exposure and business impact
    use the model's defaults for every CVE. KEV is False: by construction no
    CVE in the population was KEV-listed at T0.
    """
    original_weights = dict(engine.WEIGHTS)
    original_likelihood = engine._exploitation_likelihood

    try:
        if weights:
            engine.WEIGHTS.update(weights)
        if likelihood:
            engine._exploitation_likelihood = likelihood

        scores, tiers = [], []
        for row in rows:
            finding = CanonicalFinding(
                finding_id=row["cve_id"],
                vulnerability=VulnerabilityContext(
                    cve_id=row["cve_id"], cvss_score=row["cvss"]
                ),
                threat=ThreatContext(epss_score=row["epss_t0"], kev_listed=False),
            )
            result = engine.calculate_priority(finding)
            # Use the unrounded factor sum so ranking keeps full resolution.
            scores.append(sum(f.weight * f.value for f in result.factors))
            tiers.append(result.priority.value)
        return scores, tiers
    finally:
        engine.WEIGHTS.clear()
        engine.WEIGHTS.update(original_weights)
        engine._exploitation_likelihood = original_likelihood


def continuous_epss_likelihood(finding, reasons):
    """Ablation: use the EPSS probability directly instead of bands."""
    epss = finding.threat.epss_score
    return epss, "observed", f"EPSS {epss:.4f}", False


def default_likelihood(finding, reasons):
    """Ablation: ignore EPSS entirely."""
    return engine.DEFAULT_LIKELIHOOD, "default", "ablated", False


# ============================================================
# Metrics
# ============================================================

def selection_weights(scores, workload):
    """
    Probability that each item is selected when the top `workload` share is
    prioritised, with exact handling of tied scores.
    """
    n = len(scores)
    budget = workload * n
    order = sorted(range(n), key=lambda i: scores[i], reverse=True)
    weights = [0.0] * n

    i = 0
    while i < n and budget > 0:
        j = i
        while j < n and scores[order[j]] == scores[order[i]]:
            j += 1
        group = order[i:j]
        take = min(1.0, budget / len(group))
        for index in group:
            weights[index] = take
        budget -= take * len(group)
        i = j

    return weights


def threshold_policy(rows, selected):
    flagged = sum(selected)
    positives = sum(row["exploited"] for row in rows)
    caught = sum(1 for row, s in zip(rows, selected) if s and row["exploited"])
    return {
        "flagged": flagged,
        "workload": flagged / len(rows),
        "coverage": caught / positives if positives else 0.0,
        "efficiency": caught / flagged if flagged else 0.0,
        "exploited_caught": caught,
    }


def bootstrap_ci(values, rng, samples=BOOTSTRAP_SAMPLES):
    n = len(values)
    means = sorted(
        sum(values[rng.randrange(n)] for _ in range(n)) / n
        for _ in range(samples)
    )
    return means[int(0.025 * samples)], means[int(0.975 * samples) - 1]


def coverage_at_workloads(rows, scores, rng):
    positives = [i for i, row in enumerate(rows) if row["exploited"]]
    results = {}

    for workload in WORKLOADS:
        weights = selection_weights(scores, workload)
        values = [weights[i] for i in positives]
        low, high = bootstrap_ci(values, rng)
        results[f"{workload:.0%}"] = {
            "coverage": sum(values) / len(values),
            "ci95": [low, high],
            "_values": values,
        }

    return results


def paired_difference(a_values, b_values, rng):
    differences = [a - b for a, b in zip(a_values, b_values)]
    low, high = bootstrap_ci(differences, rng)
    return {
        "difference": sum(differences) / len(differences),
        "ci95": [low, high],
    }


# ============================================================
# Report
# ============================================================

def pct(value):
    return f"{100 * value:.1f}%"


def write_markdown(results, path: Path):
    meta = results["dataset"]
    lines = [
        "# ASTRA Evaluation Results",
        "",
        f"Generated {results['generated_at']} by `research/evaluate.py` "
        f"(scoring model {results['model_version']}).",
        "",
        "## Dataset",
        "",
        f"- {meta['rows']:,} CVEs published {meta['cve_years'][0]}–{meta['cve_years'][1]}, "
        f"not in CISA KEV at T0 = {meta['t0']}",
        f"- {meta['exploited']} were added to KEV after T0 "
        f"(prevalence {meta['prevalence']:.3%})",
        "- Features: NVD CVSS base score, EPSS as published on T0",
        "- No asset context exists at CVE level, so ASTRA's exposure and "
        "business-impact factors take their default values for every CVE. "
        "This evaluates the vulnerability-intrinsic part of the model only.",
        "",
        "## Policies as deployed",
        "",
        "| Policy | Workload | Coverage | Efficiency | Exploited caught |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, row in results["threshold_policies"].items():
        lines.append(
            f"| {name} | {pct(row['workload'])} | {pct(row['coverage'])} | "
            f"{pct(row['efficiency'])} | {row['exploited_caught']} / {meta['exploited']} |"
        )

    lines += [
        "",
        "## Coverage at equal workload",
        "",
        "Share of later-exploited CVEs caught when only the top X% of CVEs "
        "can be remediated (95% bootstrap CI).",
        "",
        "| Ranking | " + " | ".join(results["workloads"]) + " |",
        "|---|" + "---:|" * len(results["workloads"]),
    ]
    for name, by_workload in results["coverage_at_workload"].items():
        cells = [
            f"{pct(v['coverage'])} ({pct(v['ci95'][0])}–{pct(v['ci95'][1])})"
            for v in by_workload.values()
        ]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Paired comparisons at 5% workload",
        "",
        "| Comparison | Coverage difference | 95% CI |",
        "|---|---:|---:|",
    ]
    for name, row in results["paired_differences_at_5pct"].items():
        lines.append(
            f"| {name} | {100 * row['difference']:+.1f} pts | "
            f"{100 * row['ci95'][0]:+.1f} to {100 * row['ci95'][1]:+.1f} |"
        )

    lines += [
        "",
        "## Sensitivity: severity vs likelihood weight",
        "",
        "Exposure and business-impact weights fixed; the remaining 0.65 is "
        "split between technical severity and exploitation likelihood.",
        "",
        "| Severity weight | Likelihood weight | Coverage @5% |",
        "|---:|---:|---:|",
    ]
    for row in results["weight_sensitivity"]:
        lines.append(
            f"| {row['technical_severity']:.2f} | {row['exploitation_likelihood']:.2f} | "
            f"{pct(row['coverage_at_5pct'])} |"
        )

    tiers = results["astra_tier_distribution"]
    lines += [
        "",
        "## ASTRA tier distribution (no asset context)",
        "",
        "| Tier | Share of CVEs | Exploited in tier |",
        "|---|---:|---:|",
    ]
    for tier in ("HIGH", "MEDIUM", "LOW"):
        lines.append(
            f"| {tier} | {pct(tiers[tier]['share'])} | {tiers[tier]['exploited']} |"
        )

    lines += [
        "",
        "## Limitations",
        "",
        "- KEV is a lower bound on exploitation: unlisted CVEs may also be exploited.",
        "- CVSS comes from current NVD records; scores can change after T0.",
        "- EPSS was model v3 at T0; later EPSS versions may rank differently.",
        "- With few positives, confidence intervals are wide; differences inside "
        "overlapping intervals should not be over-interpreted.",
        "- Asset-context factors are not evaluated here; they require "
        "organisation-specific data.",
        "",
    ]

    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dataset",
        default=str(ROOT / "data" / "dataset_T0-2024-01-01.csv.gz"),
    )
    args = parser.parse_args()

    dataset_path = Path(args.dataset)
    if not dataset_path.exists():
        print(
            f"Dataset not found: {dataset_path}\n"
            "Build it first: python research/build_dataset.py",
            file=sys.stderr,
        )
        return 1

    manifest_path = dataset_path.with_name(
        dataset_path.name.replace(".csv.gz", "").replace(".csv", "")
        + ".manifest.json"
    )
    manifest = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.exists()
        else {}
    )

    rng = random.Random(SEED)
    rows = load_dataset(dataset_path)
    exploited = sum(row["exploited"] for row in rows)
    print(f"{len(rows):,} CVEs, {exploited} exploited after T0")

    print("Scoring with ASTRA model", engine.MODEL_VERSION)
    astra, tiers = astra_scores(rows)
    astra_continuous, _ = astra_scores(rows, likelihood=continuous_epss_likelihood)
    astra_no_epss, _ = astra_scores(rows, likelihood=default_likelihood)

    rankings = {
        "CVSS only": [row["cvss"] for row in rows],
        "EPSS only": [row["epss_t0"] for row in rows],
        "ASTRA (model 2.0)": astra,
        "ASTRA, continuous EPSS (ablation)": astra_continuous,
        "ASTRA without EPSS (ablation)": astra_no_epss,
    }

    print("Computing coverage")
    coverage = {
        name: coverage_at_workloads(rows, scores, rng)
        for name, scores in rankings.items()
    }

    five = "5%"
    astra_values = coverage["ASTRA (model 2.0)"][five]["_values"]
    paired = {
        "ASTRA vs CVSS only": paired_difference(
            astra_values, coverage["CVSS only"][five]["_values"], rng
        ),
        "ASTRA vs EPSS only": paired_difference(
            astra_values, coverage["EPSS only"][five]["_values"], rng
        ),
        "Continuous vs banded EPSS in ASTRA": paired_difference(
            coverage["ASTRA, continuous EPSS (ablation)"][five]["_values"],
            astra_values,
            rng,
        ),
    }

    thresholds = {
        "CVSS >= 7.0": [row["cvss"] >= 7.0 for row in rows],
        "CVSS >= 9.0": [row["cvss"] >= 9.0 for row in rows],
        "EPSS >= 0.10": [row["epss_t0"] >= 0.10 for row in rows],
        "ASTRA HIGH": [tier == "HIGH" for tier in tiers],
        "ASTRA HIGH or MEDIUM": [tier in ("HIGH", "MEDIUM") for tier in tiers],
    }

    print("Weight sensitivity")
    budget = engine.WEIGHTS["technical_severity"] + engine.WEIGHTS["exploitation_likelihood"]
    sensitivity = []
    for share in (0.2, 0.3, 0.4, 0.46, 0.5, 0.6, 0.7, 0.8):
        weights = {
            "technical_severity": round(budget * share, 4),
            "exploitation_likelihood": round(budget * (1 - share), 4),
        }
        scores, _ = astra_scores(rows, weights=weights)
        w5 = selection_weights(scores, 0.05)
        values = [w5[i] for i, row in enumerate(rows) if row["exploited"]]
        sensitivity.append({**weights, "coverage_at_5pct": sum(values) / len(values)})

    tier_distribution = {
        tier: {
            "share": sum(1 for t in tiers if t == tier) / len(rows),
            "exploited": sum(
                1 for t, row in zip(tiers, rows) if t == tier and row["exploited"]
            ),
        }
        for tier in ("HIGH", "MEDIUM", "LOW")
    }

    for by_workload in coverage.values():
        for entry in by_workload.values():
            entry.pop("_values")

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_version": engine.MODEL_VERSION,
        "dataset": {
            "file": dataset_path.name,
            "t0": manifest.get("t0"),
            "cve_years": manifest.get("cve_years", ["?", "?"]),
            "rows": len(rows),
            "exploited": exploited,
            "prevalence": exploited / len(rows),
            "sha256": manifest.get("dataset_sha256"),
        },
        "workloads": [f"{w:.0%}" for w in WORKLOADS],
        "threshold_policies": {
            name: threshold_policy(rows, selected)
            for name, selected in thresholds.items()
        },
        "coverage_at_workload": coverage,
        "paired_differences_at_5pct": paired,
        "weight_sensitivity": sensitivity,
        "astra_tier_distribution": tier_distribution,
        "bootstrap": {"samples": BOOTSTRAP_SAMPLES, "seed": SEED},
    }

    out_dir = ROOT / "results"
    out_dir.mkdir(exist_ok=True)
    stem = f"evaluation_T0-{manifest.get('t0', 'unknown')}"
    (out_dir / f"{stem}.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    write_markdown(results, out_dir / f"{stem}.md")

    print(f"Wrote research/results/{stem}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
