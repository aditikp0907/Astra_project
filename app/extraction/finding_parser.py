import re
from typing import Any


CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_PATTERN = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CVSS_PATTERN = re.compile(
    r"\bCVSS(?:\s*(?:v\d+(?:\.\d+)?|Score))?\s*[:=]?\s*(\d{1,2}(?:\.\d+)?)\b",
    re.IGNORECASE,
)


SEVERITIES = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "info": "INFO",
}


VULNERABILITY_TERMS = [
    "sql injection",
    "cross-site scripting",
    "xss",
    "command injection",
    "code injection",
    "path traversal",
    "directory traversal",
    "authentication bypass",
    "broken authentication",
    "authorization bypass",
    "insecure direct object reference",
    "idor",
    "security misconfiguration",
    "sensitive data exposure",
    "outdated software",
    "weak password",
    "default credentials",
    "open port",
    "remote code execution",
    "rce",
]


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _extract_severity(text: str) -> str | None:
    matches = []

    for keyword, normalized in SEVERITIES.items():
        for match in re.finditer(
            rf"\b{re.escape(keyword)}\b",
            text,
            re.IGNORECASE,
        ):
            matches.append((match.start(), normalized))

    if not matches:
        return None

    # Use the first severity only when it occurs in a finding-like
    # sentence containing vulnerability-related terminology.
    for position, severity in matches:
        window = text[max(0, position - 150):position + 150].lower()

        if any(term in window for term in VULNERABILITY_TERMS):
            return severity

    return None


def _extract_vulnerability(text: str) -> str | None:
    lower_text = text.lower()

    for term in VULNERABILITY_TERMS:
        if term in lower_text:
            return term.upper()

    return None


def extract_findings(text: str) -> dict[str, Any]:
    if not text or not text.strip():
        return {
            "findings_found": 0,
            "findings": [],
        }

    cves = _unique(
        match.upper()
        for match in CVE_PATTERN.findall(text)
    )

    cwes = _unique(
        match.upper()
        for match in CWE_PATTERN.findall(text)
    )

    ips = _unique(IP_PATTERN.findall(text))

    cvss_scores = []

    for match in CVSS_PATTERN.finditer(text):
        try:
            score = float(match.group(1))

            if 0.0 <= score <= 10.0:
                cvss_scores.append(score)

        except ValueError:
            continue

    vulnerability = _extract_vulnerability(text)
    severity = _extract_severity(text)

    exposure = None
    lower_text = text.lower()

    if any(term in lower_text for term in [
        "externally exposed",
        "internet exposed",
        "internet-facing",
        "internet facing",
        "publicly accessible",
    ]):
        exposure = "EXTERNAL"
    elif any(term in lower_text for term in [
        "internally exposed",
        "internal network",
        "internal only",
    ]):
        exposure = "INTERNAL"

    cia_impact = {}

    for dimension in ["confidentiality", "integrity", "availability"]:
        match = re.search(
            rf"{dimension}\s+impact\s*[:=]\s*(critical|high|medium|moderate|low|none)",
            text,
            re.IGNORECASE,
        )

        if match:
            value = match.group(1).upper()
            if value == "MODERATE":
                value = "MEDIUM"
            cia_impact[dimension] = value

    # A document containing no identifiable vulnerability evidence
    # is not automatically treated as a finding.
    has_finding_evidence = bool(
        cves
        or cwes
        or cvss_scores
        or vulnerability
        or ips
    )

    if not has_finding_evidence:
        return {
            "findings_found": 0,
            "findings": [],
            "document_classification": "no_identifiable_vulnerability_finding",
        }

    ports = sorted(set(
        int(match)
        for match in re.findall(r"\b(?:port|tcp|udp)\s*[:=]?\s*(\d{1,5})\b", text, re.IGNORECASE)
        if 1 <= int(match) <= 65535
    ))

    urls = sorted(set(
        re.findall(r"https?://[^\s)\]>]+", text, re.IGNORECASE)
    ))

    authentication_required = None

    if re.search(
        r"\b(no authentication|unauthenticated|without authentication|authentication not required)\b",
        text,
        re.IGNORECASE,
    ):
        authentication_required = False
    elif re.search(
        r"\b(authentication required|authenticated|requires authentication)\b",
        text,
        re.IGNORECASE,
    ):
        authentication_required = True

    product = None
    version = None

    product_match = re.search(
        r"(?:product|application|software|service)\s*[:=]\s*([^\n,;]+)",
        text,
        re.IGNORECASE,
    )

    if product_match:
        product = product_match.group(1).strip()

    version_match = re.search(
        r"(?:version|ver\.)\s*[:=]?\s*([0-9]+(?:\.[0-9]+){1,3})",
        text,
        re.IGNORECASE,
    )

    if version_match:
        version = version_match.group(1)

    remediation = None

    remediation_match = re.search(
        r"(?:remediation|recommendation|mitigation|solution)\s*[:=]\s*([^\n]+)",
        text,
        re.IGNORECASE,
    )

    if remediation_match:
        remediation = remediation_match.group(1).strip()

    references = sorted(set(
        re.findall(r"https?://[^\s)\]>]+", text, re.IGNORECASE)
    ))

    finding = {
        "title": vulnerability,
        "vulnerability": vulnerability,
        "cves": cves,
        "cwes": cwes,
        "cvss_scores": _unique([str(score) for score in cvss_scores]),
        "severity": severity,
        "asset_ips": ips,
        "exposure": exposure,
        "cia_impact": cia_impact or None,
        "ports": ports,
        "urls": urls,
        "product": product,
        "version": version,
        "authentication_required": authentication_required,
        "remediation": remediation,
        "references": references,
        "evidence": text[:2000].strip(),
        "requires_review": not bool(cves),
    }

    return {
        "findings_found": 1,
        "findings": [finding],
        "document_classification": "potential_vulnerability_finding",
    }
