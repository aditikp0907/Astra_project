"""
Known CVEs for a product version a finding names.

Reports often say "the server runs Apache 2.4.49" or "jQuery 1.8.3 is in
use" without listing CVEs. That is exactly what vulnerability scanners
match on: ASTRA recognises the product and version and asks NIST NVD which
CVEs affect that version (CPE match). Each CVE then gets the usual EPSS
and CISA KEV evidence, and the finding is scored on the strongest one.

Guards against false positives:
- Only products in a fixed table are recognised, each mapped to its
  official NVD CPE vendor/product, and only with an explicit version
  number next to the product name.
- The match is labelled "matched by version" everywhere it appears, and
  the finding is marked for review: distribution packages sometimes carry
  security fixes without changing the version number.
"""

import asyncio
import logging
import re
import time

import httpx

from app.enrichment import nvd_limiter
from app.enrichment.cve_service import nvd_headers

log = logging.getLogger("astra.enrichment")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_SECONDS = 6 * 3600

# Display name, pattern (before the version), CPE part, vendor, product.
# Specific names first: "Apache Tomcat" must not match "Apache".
PRODUCTS: list[tuple[str, str, str, str, str]] = [
    ("Apache Tomcat", r"apache\s+tomcat|\btomcat", "a", "apache", "tomcat"),
    ("Apache Log4j", r"apache\s+log4j|\blog4j2?", "a", "apache", "log4j"),
    ("Apache Struts", r"apache\s+struts|\bstruts2?", "a", "apache", "struts"),
    ("Apache ActiveMQ", r"apache\s+activemq|\bactivemq", "a", "apache", "activemq"),
    ("Apache HTTP Server", r"apache\s+http(?:d|\s+server)?|\bapache(?:/|\s+)(?=v?\d)|\bhttpd", "a", "apache", "http_server"),
    ("nginx", r"\bnginx", "a", "f5", "nginx"),
    ("OpenSSH", r"\bopenssh(?:[_/\s-])?", "a", "openbsd", "openssh"),
    ("OpenSSL", r"\bopenssl", "a", "openssl", "openssl"),
    ("jQuery", r"\bjquery(?:\s+library)?", "a", "jquery", "jquery"),
    ("jQuery UI", r"\bjquery[\s-]ui", "a", "jqueryui", "jquery_ui"),
    ("Bootstrap", r"\bbootstrap", "a", "getbootstrap", "bootstrap"),
    ("AngularJS", r"\bangularjs|\bangular\.js", "a", "angularjs", "angular.js"),
    ("PHP", r"\bphp(?:/|\s+)(?=v?\d)", "a", "php", "php"),
    ("WordPress", r"\bwordpress", "a", "wordpress", "wordpress"),
    ("Drupal", r"\bdrupal", "a", "drupal", "drupal"),
    ("Microsoft IIS", r"\b(?:microsoft[\s-]+)?iis(?:/|\s+)(?=v?\d)", "a", "microsoft", "internet_information_services"),
    ("vsftpd", r"\bvsftpd", "a", "beasts", "vsftpd"),
    ("ProFTPD", r"\bproftpd", "a", "proftpd", "proftpd"),
    ("Exim", r"\bexim", "a", "exim", "exim"),
    ("Samba", r"\bsamba", "a", "samba", "samba"),
    ("MySQL", r"\bmysql(?:\s+server)?", "a", "oracle", "mysql"),
    ("PostgreSQL", r"\bpostgresql|\bpostgres", "a", "postgresql", "postgresql"),
    ("Redis", r"\bredis", "a", "redis", "redis"),
    ("Elasticsearch", r"\belasticsearch", "a", "elastic", "elasticsearch"),
    ("Jenkins", r"\bjenkins", "a", "jenkins", "jenkins"),
    ("GitLab", r"\bgitlab", "a", "gitlab", "gitlab"),
    ("Atlassian Confluence", r"\b(?:atlassian\s+)?confluence(?:\s+(?:server|data\s+center))?", "a", "atlassian", "confluence_server"),
    ("Grafana", r"\bgrafana", "a", "grafana", "grafana"),
    ("Spring Framework", r"\bspring\s+framework", "a", "vmware", "spring_framework"),
    ("Node.js", r"\bnode\.?js", "a", "nodejs", "node.js"),
    ("Dropbear SSH", r"\bdropbear(?:\s+ssh)?", "a", "dropbear_ssh_project", "dropbear_ssh"),
    ("lighttpd", r"\blighttpd", "a", "lighttpd", "lighttpd"),
    ("Moodle", r"\bmoodle", "a", "moodle", "moodle"),
    ("FortiOS", r"\bfortios", "o", "fortinet", "fortios"),
]

# A version right after the product: "2.4.49", "v7.4", "7.4p1", "/1.18.0".
_VERSION = r"[\s/:_-]*(?:version\s*|ver\.?\s*|v)?(\d+(?:\.\d+){1,3})(?:p\d+|[a-z])?\b"

_COMPILED = [
    (name, re.compile(rf"(?:{pattern}){_VERSION}", re.IGNORECASE), part, vendor, product)
    for name, pattern, part, vendor, product in PRODUCTS
]

_cache: dict[str, tuple[float, list[dict]]] = {}


def detect_products(*texts: str | None) -> list[dict]:
    """Products with an explicit version, in order of appearance."""
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()
    text = "\n".join(t for t in texts if t)
    for name, pattern, part, vendor, product in _COMPILED:
        for match in pattern.finditer(text):
            version = match.group(1)
            key = (product, version)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                {
                    "name": name,
                    "version": version,
                    "cpe": f"cpe:2.3:{part}:{vendor}:{product}:{version}",
                    "position": match.start(),
                }
            )
    found.sort(key=lambda item: item["position"])
    for item in found:
        item.pop("position")
    return found


async def cves_for_version(cpe: str) -> list[dict]:
    """
    CVEs NVD lists as affecting this exact CPE version:
    [{"cve_id", "cvss_score"}]. Raises httpx errors on failure.
    """
    cached = _cache.get(cpe)
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    # The same product version on many hosts: one NVD request for all.
    key = (id(asyncio.get_running_loop()), cpe)
    task = _inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(_fetch_version_cves(cpe))
        _inflight[key] = task
        task.add_done_callback(lambda _t: _inflight.pop(key, None))
    return await asyncio.shield(task)


_inflight: dict[tuple[int, str], asyncio.Future] = {}


async def _fetch_version_cves(cpe: str) -> list[dict]:
    await nvd_limiter.acquire()  # raises NvdBusy past an upload's deadline
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.get(
            NVD_API_URL,
            params={"virtualMatchString": cpe, "resultsPerPage": 2000},
            headers=nvd_headers(),
        )
        response.raise_for_status()
        payload = response.json()

    results = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id or cve.get("vulnStatus") == "Rejected":
            continue
        results.append({"cve_id": cve_id.upper(), "cvss_score": _base_score(cve)})

    _cache[cpe] = (time.monotonic(), results)
    return results


def _base_score(cve: dict) -> float | None:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = [entry for entry in entries if entry.get("type") == "Primary"] or entries
        for entry in primary:
            score = (entry.get("cvssData") or {}).get("baseScore")
            if score is not None:
                return float(score)
    return None
