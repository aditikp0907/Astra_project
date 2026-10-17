"""
Build the ASTRA evaluation dataset from official public sources.

Design (forward-looking, to avoid hindsight bias):

    T0 = snapshot date (default 2024-01-01)

    Population  CVEs published in [START_YEAR, END_YEAR] that have a CVSS
                base score and an EPSS score at T0, and were NOT in CISA KEV
                at T0.
    Features    CVSS (NVD), EPSS as published on T0 (FIRST daily file).
    Label       exploited = 1 if the CVE was added to CISA KEV after T0.

Sources (downloaded to research/data/raw/, not committed):
    NVD CVE 2.0 yearly JSON feeds     https://nvd.nist.gov/feeds/json/cve/2.0/
    EPSS daily scores (historical)    https://epss.cyentia.com/
    CISA KEV catalog                  https://www.cisa.gov/known-exploited-vulnerabilities-catalog

Output:
    research/data/dataset_T0-<date>.csv
    research/data/dataset_T0-<date>.manifest.json  (sources, checksums, counts)

Usage:
    python research/build_dataset.py [--t0 2024-01-01] [--start 2021] [--end 2023]
"""

import argparse
import csv
import gzip
import hashlib
import io
import json
import sys
import time
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data"

NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.zip"
EPSS_DAILY = "https://epss.cyentia.com/epss_scores-{day}.csv.gz"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

USER_AGENT = "ASTRA-research/1.0 (vulnerability prioritisation study)"


def download(url: str, destination: Path, retries: int = 3) -> Path:
    """Download once and cache; retry transient failures."""
    if destination.exists() and destination.stat().st_size > 0:
        return destination

    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    last_error = None

    for attempt in range(1, retries + 1):
        try:
            print(f"  downloading {url}")
            with httpx.stream(
                "GET",
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=httpx.Timeout(60.0, read=300.0),
                follow_redirects=True,
            ) as response:
                response.raise_for_status()
                with partial.open("wb") as handle:
                    for chunk in response.iter_bytes():
                        handle.write(chunk)
            partial.replace(destination)
            return destination
        except (httpx.HTTPError, OSError) as error:
            last_error = error
            partial.unlink(missing_ok=True)
            if attempt < retries:
                time.sleep(5 * attempt)

    raise RuntimeError(f"Failed to download {url}: {last_error}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def cvss_base_score(metrics: dict) -> tuple[float | None, str | None, str | None]:
    """Prefer CVSS v3.1, then v3.0, then v4.0; primary (NVD) source first."""
    for key, version in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        data = entries[0].get("cvssData", {})
        score = data.get("baseScore")
        if score is not None:
            return float(score), version, data.get("vectorString")
    return None, None, None


def load_nvd(year: int) -> dict[str, dict]:
    path = download(NVD_FEED.format(year=year), RAW / f"nvdcve-2.0-{year}.json.zip")
    records = {}

    with zipfile.ZipFile(path) as archive:
        name = next(n for n in archive.namelist() if n.endswith(".json"))
        with archive.open(name) as handle:
            feed = json.load(handle)

    for item in feed.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id or cve.get("vulnStatus") == "Rejected":
            continue
        score, version, vector = cvss_base_score(cve.get("metrics", {}))
        records[cve_id] = {
            "published": (cve.get("published") or "")[:10],
            "cvss": score,
            "cvss_version": version,
            "cvss_vector": vector,
        }

    return records


def load_epss(day: date) -> dict[str, tuple[float, float]]:
    path = download(
        EPSS_DAILY.format(day=day.isoformat()),
        RAW / f"epss_scores-{day.isoformat()}.csv.gz",
    )
    scores = {}

    with gzip.open(path, "rt", encoding="utf-8") as handle:
        lines = (line for line in handle if not line.startswith("#"))
        for row in csv.DictReader(lines):
            scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))

    return scores


def load_kev() -> dict[str, str]:
    path = download(KEV_URL, RAW / "known_exploited_vulnerabilities.json")
    catalog = json.loads(path.read_text(encoding="utf-8"))
    return {
        entry["cveID"]: entry["dateAdded"]
        for entry in catalog.get("vulnerabilities", [])
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--t0", default="2024-01-01")
    parser.add_argument("--start", type=int, default=2021)
    parser.add_argument("--end", type=int, default=2023)
    args = parser.parse_args()

    t0 = date.fromisoformat(args.t0)
    print(f"Building dataset: CVEs {args.start}-{args.end}, T0 = {t0}")

    print("CISA KEV catalog")
    kev = load_kev()

    print(f"EPSS scores on {t0}")
    epss = load_epss(t0)

    nvd = {}
    for year in range(args.start, args.end + 1):
        print(f"NVD feed {year}")
        nvd.update(load_nvd(year))

    counts = {
        "nvd_records": len(nvd),
        "missing_cvss": 0,
        "missing_epss_at_t0": 0,
        "published_after_t0": 0,
        "in_kev_before_t0": 0,
    }

    rows = []
    for cve_id, record in sorted(nvd.items()):
        if record["published"] and date.fromisoformat(record["published"]) >= t0:
            counts["published_after_t0"] += 1
            continue
        if record["cvss"] is None:
            counts["missing_cvss"] += 1
            continue
        if cve_id not in epss:
            counts["missing_epss_at_t0"] += 1
            continue

        kev_added = kev.get(cve_id)
        if kev_added and date.fromisoformat(kev_added) <= t0:
            counts["in_kev_before_t0"] += 1
            continue

        epss_score, epss_percentile = epss[cve_id]
        rows.append(
            {
                "cve_id": cve_id,
                "published": record["published"],
                "cvss": record["cvss"],
                "cvss_version": record["cvss_version"],
                "cvss_vector": record["cvss_vector"] or "",
                "epss_t0": epss_score,
                "epss_percentile_t0": epss_percentile,
                "kev_date_added": kev_added or "",
                "exploited": 1 if kev_added else 0,
            }
        )

    if not rows:
        print("No rows produced; check downloads.", file=sys.stderr)
        return 1

    stem = f"dataset_T0-{t0.isoformat()}"
    dataset_path = OUT / f"{stem}.csv"

    with dataset_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    positives = sum(row["exploited"] for row in rows)
    manifest = {
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "t0": t0.isoformat(),
        "cve_years": [args.start, args.end],
        "rows": len(rows),
        "exploited_after_t0": positives,
        "prevalence": round(positives / len(rows), 5),
        "exclusions": counts,
        "sources": {
            path.name: {"sha256": sha256(path)}
            for path in sorted(RAW.iterdir())
            if path.is_file() and not path.name.endswith(".part")
        },
        "dataset_sha256": sha256(dataset_path),
    }

    (OUT / f"{stem}.manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )

    print(
        f"\n{len(rows):,} CVEs, {positives} added to KEV after T0 "
        f"(prevalence {positives / len(rows):.3%})"
    )
    print(f"Wrote {dataset_path.relative_to(ROOT.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
