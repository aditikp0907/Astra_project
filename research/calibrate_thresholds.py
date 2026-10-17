"""
Show how ASTRA tier thresholds trade workload against coverage.

For each candidate threshold, report the share of CVEs at or above it
(workload) and the share of later-exploited CVEs it contains (coverage),
in the same no-asset-context condition as evaluate.py.

Thresholds are calibrated on an EARLIER snapshot (T0 = 2023-04-01) than the
evaluation set (T0 = 2024-01-01), so evaluation results are out-of-sample.

Usage:
    python research/calibrate_thresholds.py [--dataset PATH]
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from evaluate import astra_scores, load_dataset  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dataset",
        default=str(ROOT / "data" / "dataset_T0-2023-04-01.csv.gz"),
    )
    args = parser.parse_args()

    rows = load_dataset(Path(args.dataset))
    scores, _ = astra_scores(rows)
    rounded = [round(100 * s) for s in scores]
    positives = sum(r["exploited"] for r in rows)

    print(f"{'threshold':>9} {'workload':>9} {'coverage':>9} {'caught':>7}")
    for threshold in range(40, 76, 2):
        selected = [score >= threshold for score in rounded]
        flagged = sum(selected)
        caught = sum(1 for s, r in zip(selected, rows) if s and r["exploited"])
        print(
            f"{threshold:>9} {flagged / len(rows):>9.1%} "
            f"{caught / positives:>9.1%} {caught:>7}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
