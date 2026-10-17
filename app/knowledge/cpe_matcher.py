from pathlib import Path
import sqlite3
from functools import lru_cache

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "astra_knowledge.db"


def _version_tuple(version):
    if version is None:
        return None

    parts = str(version).strip().split(".")

    result = []

    for part in parts:
        digits = ""

        for char in part:
            if char.isdigit():
                digits += char
            else:
                break

        if digits:
            result.append(int(digits))
        else:
            result.append(0)

    return tuple(result)


def _compare_versions(a, b):
    va = _version_tuple(a)
    vb = _version_tuple(b)

    if va is None or vb is None:
        return None

    length = max(len(va), len(vb))

    va = va + (0,) * (length - len(va))
    vb = vb + (0,) * (length - len(vb))

    if va < vb:
        return -1

    if va > vb:
        return 1

    return 0


def _version_matches(
    version,
    exact_version,
    start_including,
    start_excluding,
    end_including,
    end_excluding,
):
    if version is None:
        return True

    # Exact CPE version
    if (
        exact_version
        and exact_version not in ("*", "-")
    ):
        comparison = _compare_versions(
            version,
            exact_version
        )

        if comparison != 0:
            return False

    if start_including:
        if _compare_versions(
            version,
            start_including
        ) < 0:
            return False

    if start_excluding:
        if _compare_versions(
            version,
            start_excluding
        ) <= 0:
            return False

    if end_including:
        if _compare_versions(
            version,
            end_including
        ) > 0:
            return False

    if end_excluding:
        if _compare_versions(
            version,
            end_excluding
        ) >= 0:
            return False

    return True


def match_product(
    vendor=None,
    product=None,
    version=None,
):
    # The offline NVD knowledge base is optional; without it there are
    # simply no CPE matches. Checked outside the cache so a later import
    # is picked up without a restart.
    if not DB_PATH.exists():
        return []

    try:
        return _match_product_cached(vendor, product, version)
    except sqlite3.OperationalError:
        return []


@lru_cache(maxsize=512)
def _match_product_cached(
    vendor=None,
    product=None,
    version=None,
):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        if vendor and product:
            rows = conn.execute(
                """
                SELECT
                    ap.cve_id,
                    ap.cpe_uri,
                    ap.vendor,
                    ap.product,
                    ap.version_start,
                    ap.version_end,
                    ap.version_start_including,
                    ap.version_start_excluding,
                    ap.version_end_including,
                    ap.version_end_excluding,
                    v.cvss_score,
                    v.cvss_version,
                    v.severity,
                    v.description
                FROM affected_products ap
                LEFT JOIN vulnerabilities v
                    ON v.cve_id = ap.cve_id
                WHERE LOWER(ap.vendor) = LOWER(?)
                  AND LOWER(ap.product) = LOWER(?)
                """,
                (vendor, product),
            ).fetchall()

        elif product:
            rows = conn.execute(
                """
                SELECT
                    ap.cve_id,
                    ap.cpe_uri,
                    ap.vendor,
                    ap.product,
                    ap.version_start,
                    ap.version_end,
                    ap.version_start_including,
                    ap.version_start_excluding,
                    ap.version_end_including,
                    ap.version_end_excluding,
                    v.cvss_score,
                    v.cvss_version,
                    v.severity,
                    v.description
                FROM affected_products ap
                LEFT JOIN vulnerabilities v
                    ON v.cve_id = ap.cve_id
                WHERE LOWER(ap.product) = LOWER(?)
                """,
                (product,),
            ).fetchall()

        else:
            return []

        matches = []

        for row in rows:
            if not _version_matches(
                version,
                row["version_start"],
                row["version_start_including"],
                row["version_start_excluding"],
                row["version_end_including"],
                row["version_end_excluding"],
            ):
                continue

            result = dict(row)

            result["match_reason"] = (
                "Product/vendor matched and version "
                "satisfies NVD CPE constraints."
            )

            matches.append(result)

        return matches

    finally:
        conn.close()
