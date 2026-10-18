"""
Import the native export files of VAPT tools.

PDF reports lose structure; the tools' own exports keep it. ASTRA reads:

    Nessus / Tenable      .nessus (XML v2), CSV export
    OpenVAS / Greenbone   XML report
    Burp Suite            XML issue export
    OWASP ZAP             XML or JSON report
    Nuclei                JSON or JSON Lines (-json / -jsonl / -je)
    Nmap                  XML (-oX); services with a version become findings
    Qualys / others       CSV with recognisable column names

The format is recognised from the content, not the file name. Every
importer returns findings in the same shape as the PDF reader
(app/extraction/finding_parser.py), so enrichment, scoring,
de-duplication and reports work unchanged. Values the tool did not
give stay empty; nothing is invented.

XML is parsed with defusedxml (no entity expansion, no external
entities): an uploaded file is untrusted.
"""

import csv
import io
import json
import re
from html import unescape
from typing import Any, Callable

from defusedxml import ElementTree

from app.enrichment.version_cves import detect_products
from app.extraction.finding_parser import _exploited

CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
CWE = re.compile(r"\bCWE[-_ ]?(\d{1,5})\b", re.IGNORECASE)
URL = re.compile(r"https?://[^\s<>\"')]+")
TAGS = re.compile(r"<[^>]+>")
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Findings beyond this are dropped with a warning: each one is enriched
# and scored, and a whole-network scan can list thousands.
MAX_FINDINGS = 500

TOOL_NAMES = {
    "nessus": "Nessus",
    "openvas": "OpenVAS / Greenbone",
    "burp": "Burp Suite",
    "zap": "OWASP ZAP",
    "nuclei": "Nuclei",
    "nmap": "Nmap",
    "csv": "CSV export",
}

SUPPORTED_EXTENSIONS = (".nessus", ".xml", ".json", ".jsonl", ".csv")


class ImportFormatError(ValueError):
    """The file is not an export ASTRA can read."""


# ============================================================
# Entry point
# ============================================================

def detect_format(content: bytes) -> str | None:
    """'nessus', 'openvas', 'burp', 'zap', 'nuclei', 'nmap', 'csv' or None."""
    text = _decode(content).lstrip("﻿ \t\r\n")
    if not text:
        return None
    if text.startswith("<"):
        root = _xml_root(text)
        if root is None:
            return None
        tag = _local(root.tag)
        if tag == "NessusClientData_v2":
            return "nessus"
        if tag == "OWASPZAPReport":
            return "zap"
        if tag == "issues":
            return "burp"
        if tag == "nmaprun":
            return "nmap"
        if tag in {"report", "get_reports_response"} and root.find(".//result") is not None:
            return "openvas"
        return None
    if text.startswith("{") or text.startswith("["):
        records = _json_records(text)
        if records is None:
            return None
        if isinstance(records, dict) and "site" in records:
            return "zap"
        items = records if isinstance(records, list) else [records]
        if items and all(isinstance(i, dict) and ("template-id" in i or "templateID" in i) for i in items[:20]):
            return "nuclei"
        return None
    first = text.splitlines()[0] if text else ""
    if first.startswith("{"):
        return "nuclei" if '"template-id"' in text[:5000] or '"templateID"' in text[:5000] else None
    if "," in text[:5000] or "\t" in text[:5000]:
        return "csv"
    return None


def import_scan(content: bytes, *, include_informational: bool = False) -> dict[str, Any]:
    """Read a tool export into the parser's output shape."""
    tool = detect_format(content)
    if tool is None:
        raise ImportFormatError(
            "This file is not a recognised VAPT tool export. ASTRA reads PDF reports and the native "
            "exports of Nessus (.nessus or CSV), OpenVAS/Greenbone (XML), Burp Suite (XML), "
            "OWASP ZAP (XML or JSON), Nuclei (JSON/JSONL), Nmap (XML) and Qualys-style CSV."
        )
    reader: Callable[[str], list[dict]] = _READERS[tool]
    text = _decode(content).lstrip("﻿")
    try:
        findings = reader(text)
    except ImportFormatError:
        raise
    except Exception as error:  # malformed export
        raise ImportFormatError(f"The {TOOL_NAMES[tool]} file could not be read: {error}") from error

    warnings: list[str] = []
    informational = [f for f in findings if f["severity"] == "INFO"]
    if informational and not include_informational:
        findings = [f for f in findings if f["severity"] != "INFO"]
        warnings.append(
            f"{len(informational)} informational item{'s were' if len(informational) != 1 else ' was'} "
            "left out (no security risk rated by the tool)."
        )
    if tool == "nmap" and not findings:
        warnings.append(
            "No open service with a recognisable product and version was found. Run Nmap with -sV so it "
            "records versions."
        )

    findings = _merge(findings)
    if len(findings) > MAX_FINDINGS:
        warnings.append(
            f"The export lists {len(findings)} findings; the {MAX_FINDINGS} most severe were imported."
        )
        findings.sort(key=lambda f: _SEVERITY_RANK.get(f["severity"] or "", 5))
        findings = findings[:MAX_FINDINGS]

    for index, finding in enumerate(findings, start=1):
        finding["report_index"] = index
        finding["source_tool"] = TOOL_NAMES[tool]

    return {
        "findings_found": len(findings),
        "findings": findings,
        "document_classification": (
            "potential_vulnerability_finding" if findings else "no_identifiable_vulnerability_finding"
        ),
        "extraction_method": "import",
        "segmentation": f"import:{tool}",
        "tool": tool,
        "tool_name": TOOL_NAMES[tool],
        "warnings": warnings,
    }


# ============================================================
# Common finding shape
# ============================================================

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _finding(
    *,
    title: str,
    severity: str | None,
    description: str | None = None,
    remediation: str | None = None,
    impact: str | None = None,
    proof: str | None = None,
    cves: list[str] | None = None,
    cwes: list[str] | None = None,
    cvss: float | None = None,
    cvss_vector: str | None = None,
    host: str | None = None,
    hostname: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    urls: list[str] | None = None,
    references: list[str] | None = None,
    product: str | None = None,
    version: str | None = None,
    exploited: bool = False,
    tool_id: str | None = None,
    tool_confidence: str | None = None,
) -> dict[str, Any]:
    ip = host if host and IPV4.match(host) else None
    name = hostname or (host if host and not ip else None)
    urls = _unique(urls or [])
    references = _unique([*(references or []), *URL.findall(" ".join(filter(None, [description, remediation])))])
    cves = _unique(c.upper() for c in (cves or []))
    cwes = _unique(cwes or [])
    has_location = bool(ip or name or urls)
    evidence = "\n".join(filter(None, [title, description, proof]))[:2000]
    return {
        "title": _clip(title, 200) or "Unnamed finding",
        "vulnerability": _clip(title, 200),
        "description": description,
        "cves": cves,
        "cwes": cwes,
        "cvss_scores": [f"{cvss:g}"] if cvss is not None else [],
        "cvss_vector": cvss_vector,
        "cvss_source": "report" if cvss is not None else None,
        "severity": severity,
        "asset_ips": [ip] if ip else [],
        "hostnames": [name] if name else [],
        # Scanners do not say whether a host is internet-facing; the asset
        # inventory supplies that.
        "exposure": None,
        "exposure_source": None,
        "cia_impact": None,
        "ports": [port] if port else [],
        "protocol": protocol,
        "urls": urls,
        "product": product,
        "version": version,
        "authentication_required": None,
        # The tool's own evidence (not its generic background text) can show
        # the issue was exploited, read as for PDF reports.
        "exploitation_demonstrated": exploited or bool(proof and _exploited(proof)),
        "impact": impact,
        "remediation": remediation,
        "proof_of_concept": proof,
        "references": references[:20],
        "evidence": evidence,
        "extraction_method": "import",
        # A tool export is structured data, not text read by a heuristic.
        "extraction_confidence": 0.95 if has_location else 0.85,
        "requires_review": True,
        "tool_id": tool_id,
        "tool_confidence": tool_confidence,
    }


def _merge(findings: list[dict]) -> list[dict]:
    """One finding per issue, asset and port (tools repeat rows per CVE)."""
    merged: dict[tuple, dict] = {}
    for f in findings:
        key = (
            f["title"].lower(),
            tuple(f["asset_ips"]) or tuple(f["hostnames"]),
            tuple(f["ports"]),
            tuple(f["urls"][:1]),
        )
        if key not in merged:
            merged[key] = f
            continue
        kept = merged[key]
        kept["cves"] = _unique([*kept["cves"], *f["cves"]])
        kept["cwes"] = _unique([*kept["cwes"], *f["cwes"]])
        kept["references"] = _unique([*kept["references"], *f["references"]])[:20]
        for field in ("description", "remediation", "proof_of_concept", "cvss_vector", "product", "version"):
            kept[field] = kept[field] or f[field]
        if not kept["cvss_scores"] and f["cvss_scores"]:
            kept["cvss_scores"], kept["cvss_source"] = f["cvss_scores"], f["cvss_source"]
        kept["exploitation_demonstrated"] = kept["exploitation_demonstrated"] or f["exploitation_demonstrated"]
    return list(merged.values())


# ============================================================
# Nessus (.nessus v2)
# ============================================================

_NESSUS_SEVERITY = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}


def _read_nessus(text: str) -> list[dict]:
    root = _xml(text)
    findings = []
    for host in root.iter("ReportHost"):
        props = {tag.get("name"): (tag.text or "").strip() for tag in host.iter("tag")}
        ip = props.get("host-ip") or host.get("name")
        fqdn = props.get("host-fqdn") or props.get("hostname")
        for item in host.iter("ReportItem"):
            child = lambda name: _text(item.find(name))  # noqa: E731
            cvss3 = _float(child("cvss3_base_score"))
            cvss2 = _float(child("cvss_base_score"))
            risk = child("risk_factor")
            severity = _NESSUS_SEVERITY.get(item.get("severity", ""), None) or _word_severity(risk)
            output = child("plugin_output")
            findings.append(
                _finding(
                    title=item.get("pluginName") or child("plugin_name") or "Nessus finding",
                    severity=severity,
                    description="\n\n".join(filter(None, [child("synopsis"), child("description")])) or None,
                    remediation=child("solution"),
                    proof=_clip(output, 1500),
                    cves=[_text(c) for c in item.findall("cve")],
                    cwes=[f"CWE-{m}" for c in item.findall("cwe") for m in CWE.findall(f"CWE-{_text(c)}")],
                    cvss=cvss3 if cvss3 is not None else cvss2,
                    cvss_vector=child("cvss3_vector") or child("cvss_vector"),
                    host=ip,
                    hostname=fqdn,
                    port=_port(item.get("port")),
                    protocol=item.get("svc_name") or item.get("protocol"),
                    references=_lines(child("see_also")),
                    exploited=child("exploited_by_malware").lower() == "true"
                    or child("in_the_news").lower() == "true",
                    tool_id=f"Nessus plugin {item.get('pluginID')}" if item.get("pluginID") else None,
                )
            )
    return findings


# ============================================================
# OpenVAS / Greenbone
# ============================================================

def _read_openvas(text: str) -> list[dict]:
    root = _xml(text)
    findings = []
    for result in root.iter("result"):
        if result.find("nvt") is None and result.find("name") is None:
            continue  # a reference to a result, not the result itself
        nvt = result.find("nvt")
        tags = _openvas_tags(_text(nvt.find("tags")) if nvt is not None else "")
        host_el = result.find("host")
        host = (host_el.text or "").strip() if host_el is not None else None
        hostname = _text(host_el.find("hostname")) if host_el is not None else None
        port_text = _text(result.find("port"))
        score = _float(_text(result.find("severity"))) or _float(_text(nvt.find("cvss_base")) if nvt is not None else None)
        threat = _text(result.find("threat"))
        severity = _word_severity(threat) or _score_severity(score)
        refs = nvt.find("refs") if nvt is not None else None
        cves = [r.get("id", "") for r in refs.iter("ref") if r.get("type", "").lower() == "cve"] if refs is not None else []
        urls = [r.get("id", "") for r in refs.iter("ref") if r.get("type", "").lower() == "url"] if refs is not None else []
        if nvt is not None and not cves:
            cves = CVE.findall(_text(nvt.find("cve")))
        solution = _text(nvt.find("solution")) if nvt is not None else ""
        findings.append(
            _finding(
                title=_text(result.find("name")) or (_text(nvt.find("name")) if nvt is not None else "") or "OpenVAS finding",
                severity=severity,
                description=tags.get("summary") or tags.get("insight") or None,
                impact=tags.get("impact"),
                remediation=solution or tags.get("solution") or None,
                proof=_clip(_text(result.find("description")), 1500),
                cves=cves,
                cvss=score,
                cvss_vector=tags.get("cvss_base_vector"),
                host=host,
                hostname=hostname,
                port=_port(port_text),
                protocol=port_text.split("/")[-1] if "/" in port_text else None,
                references=urls,
                tool_id=f"OpenVAS NVT {nvt.get('oid')}" if nvt is not None and nvt.get("oid") else None,
            )
        )
    return findings


def _openvas_tags(tags: str) -> dict[str, str]:
    out = {}
    for part in tags.split("|"):
        if "=" in part:
            key, value = part.split("=", 1)
            out[key.strip()] = value.strip()
    return out


# ============================================================
# Burp Suite
# ============================================================

def _read_burp(text: str) -> list[dict]:
    root = _xml(text)
    findings = []
    for issue in root.iter("issue"):
        host_el = issue.find("host")
        base = _text(host_el).rstrip("/")
        ip = host_el.get("ip") if host_el is not None else None
        path = _text(issue.find("path"))
        url = f"{base}{path}" if base else None
        classification = _plain(_text(issue.find("vulnerabilityClassifications")))
        detail = _plain(_text(issue.find("issueDetail")))
        findings.append(
            _finding(
                title=_text(issue.find("name")) or "Burp finding",
                severity=_word_severity(_text(issue.find("severity"))),
                description="\n\n".join(filter(None, [_plain(_text(issue.find("issueBackground"))), detail])) or None,
                remediation="\n\n".join(
                    filter(None, [_plain(_text(issue.find("remediationDetail"))), _plain(_text(issue.find("remediationBackground")))])
                ) or None,
                proof=_clip(detail, 1500),
                cwes=[f"CWE-{m}" for m in CWE.findall(classification or "")],
                cves=CVE.findall(detail or ""),
                host=ip or _url_host(base),
                hostname=_url_host(base),
                port=_url_port(base),
                protocol=base.split(":")[0] if base else None,
                urls=[url] if url else [],
                references=URL.findall(_text(issue.find("references"))),
                tool_id=f"Burp issue type {_text(issue.find('type'))}" if issue.find("type") is not None else None,
                tool_confidence=_text(issue.find("confidence")) or None,
            )
        )
    return findings


# ============================================================
# OWASP ZAP
# ============================================================

_ZAP_RISK = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}


def _read_zap(text: str) -> list[dict]:
    if text.lstrip().startswith("<"):
        root = _xml(text)
        sites = []
        for site in root.iter("site"):
            alerts = []
            for item in site.iter("alertitem"):
                alert = {child.tag: (child.text or "") for child in item}
                alert["instances"] = [
                    {child.tag: (child.text or "") for child in inst} for inst in item.iter("instance")
                ]
                alerts.append(alert)
            sites.append({"@name": site.get("name"), "@host": site.get("host"), "@port": site.get("port"), "alerts": alerts})
    else:
        data = json.loads(text)
        sites = data.get("site") or []
        if isinstance(sites, dict):
            sites = [sites]

    findings = []
    for site in sites:
        host = site.get("@host") or _url_host(site.get("@name"))
        port = _port(site.get("@port"))
        for alert in site.get("alerts") or []:
            instances = alert.get("instances") or []
            urls = [i.get("uri") for i in instances if i.get("uri")][:10]
            evidence = next((i.get("evidence") for i in instances if i.get("evidence")), None)
            cwe = str(alert.get("cweid") or "").strip()
            findings.append(
                _finding(
                    title=alert.get("alert") or alert.get("name") or "ZAP alert",
                    severity=_ZAP_RISK.get(str(alert.get("riskcode", "")).strip()) or _word_severity(alert.get("riskdesc")),
                    description=_plain(alert.get("desc")),
                    remediation=_plain(alert.get("solution")),
                    proof=_clip("\n".join(filter(None, [evidence, _plain(alert.get("otherinfo"))])), 1500),
                    cwes=[f"CWE-{cwe}"] if cwe.isdigit() and cwe not in {"0", "-1"} else [],
                    host=host,
                    hostname=_url_host(site.get("@name")),
                    port=port,
                    protocol="https" if str(site.get("@ssl", "")).lower() == "true" else None,
                    urls=urls,
                    references=URL.findall(_plain(alert.get("reference")) or ""),
                    tool_id=f"ZAP rule {alert.get('pluginid')}" if alert.get("pluginid") else None,
                    tool_confidence=alert.get("confidence") or None,
                )
            )
    return findings


# ============================================================
# Nuclei
# ============================================================

def _read_nuclei(text: str) -> list[dict]:
    records = _json_records(text)
    if records is None:
        raise ImportFormatError("The Nuclei output is not valid JSON or JSON Lines.")
    items = records if isinstance(records, list) else [records]
    findings = []
    for item in items:
        if not isinstance(item, dict):
            continue
        info = item.get("info") or {}
        classification = info.get("classification") or {}
        matched = item.get("matched-at") or item.get("matched") or item.get("host")
        host = item.get("ip") or _url_host(item.get("host")) or item.get("host")
        refs = info.get("reference") or []
        extracted = item.get("extracted-results") or []
        findings.append(
            _finding(
                title=info.get("name") or item.get("template-id") or "Nuclei finding",
                severity=_word_severity(info.get("severity")),
                description=info.get("description"),
                remediation=info.get("remediation"),
                proof=_clip("\n".join(str(x) for x in extracted) or item.get("curl-command"), 1500),
                cves=_as_list(classification.get("cve-id")),
                cwes=[f"CWE-{m}" for c in _as_list(classification.get("cwe-id")) for m in CWE.findall(str(c))],
                cvss=_float(classification.get("cvss-score")),
                cvss_vector=classification.get("cvss-metrics"),
                host=host,
                hostname=_url_host(item.get("host")),
                port=_port(item.get("port")) or _url_port(matched),
                protocol=item.get("type"),
                urls=[matched] if matched and "://" in str(matched) else [],
                references=_as_list(refs),
                tool_id=f"Nuclei template {item.get('template-id') or item.get('templateID')}",
            )
        )
    return findings


# ============================================================
# Nmap
# ============================================================

def _read_nmap(text: str) -> list[dict]:
    """
    An open service whose product and version ASTRA knows becomes a
    finding; NVD then supplies the CVEs of that exact version. NSE script
    output that names CVEs (vulners, vuln) is kept as evidence.
    """
    root = _xml(text)
    findings = []
    for host in root.iter("host"):
        ip = next(
            (a.get("addr") for a in host.iter("address") if a.get("addrtype") in {"ipv4", "ipv6"}), None
        )
        name_el = host.find("hostnames/hostname")
        hostname = name_el.get("name") if name_el is not None else None
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            product = service.get("product") if service is not None else None
            version = service.get("version") if service is not None else None
            scripts = [(s.get("id"), s.get("output") or "") for s in port.iter("script")]
            script_text = "\n".join(f"{sid}: {out}" for sid, out in scripts)
            vulnerable = bool(re.search(r"\bVULNERABLE\b", script_text))
            script_cves = CVE.findall(script_text) if vulnerable else []
            labelled = " ".join(filter(None, [product, version]))
            known = []
            if product and version:
                # "Redis key-value store" 4.0.9: also try the first word.
                known = detect_products(labelled) or detect_products(f"{product.split()[0]} {version}")
            if not known and not script_cves:
                continue
            portid = _port(port.get("portid"))
            service_name = service.get("name") if service is not None else None
            label = f"{product} {version}".strip() if product else (service_name or "Service")
            findings.append(
                _finding(
                    title=(
                        f"Vulnerable service: {label} on port {portid}" if script_cves
                        else f"Outdated or vulnerable software version: {label} on port {portid}"
                    ),
                    # Nmap rates nothing; the CVEs found for the version decide.
                    severity=None,
                    description=(
                        f"Nmap identified {label} listening on {port.get('protocol', 'tcp')}/{portid}"
                        f"{' (' + service.get('extrainfo') + ')' if service is not None and service.get('extrainfo') else ''}. "
                        "ASTRA looks up the CVEs NVD lists for this exact version."
                    ),
                    remediation=f"Upgrade {product or 'the service'} to a supported, patched version, or restrict access to the port.",
                    proof=_clip(script_text, 1500) or None,
                    cves=script_cves[:50],
                    host=ip,
                    hostname=hostname,
                    port=portid,
                    protocol=service_name,
                    product=product,
                    version=version,
                    tool_id="Nmap service detection",
                )
            )
    return findings


# ============================================================
# CSV (Nessus CSV, Qualys, generic)
# ============================================================

_COLUMNS = {
    "title": ("name", "title", "vulnerability", "vulnerability name", "issue", "issue name", "plugin name", "finding", "alert", "vuln name"),
    "severity": ("severity", "risk", "risk factor", "threat level", "risk rating", "rating", "priority", "risk level"),
    "cves": ("cve", "cve id", "cves", "cve ids", "cve-id"),
    "cwes": ("cwe", "cwe id", "cwe-id", "cwes"),
    "cvss": ("cvss3.1 base", "cvss v3.0 base score", "cvss3 base", "cvss3 base score", "cvss v3 base score", "cvss base score", "cvss", "cvss score", "cvss v2.0 base score", "cvss base"),
    "cvss_vector": ("cvss vector", "cvss3 vector", "cvss v3 vector", "vector"),
    "host": ("ip", "ip address", "host", "host ip", "asset", "asset ip", "target", "address"),
    "hostname": ("dns", "hostname", "fqdn", "dns name", "netbios", "host name"),
    "port": ("port",),
    "protocol": ("protocol", "service"),
    "description": ("description", "synopsis", "threat", "details", "summary"),
    "impact": ("impact",),
    "remediation": ("solution", "remediation", "recommendation", "fix", "mitigation"),
    "proof": ("results", "plugin output", "evidence", "proof", "output"),
    "url": ("url", "uri", "endpoint", "location"),
    "references": ("see also", "references", "reference"),
    "tool_id": ("plugin id", "qid", "id", "template id"),
}


def _read_csv(text: str) -> list[dict]:
    sample = text[:20000]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    header_index, mapping = _csv_header(rows)
    if mapping is None:
        raise ImportFormatError(
            "The CSV has no recognisable header. It needs at least a finding name column "
            "(Name, Title, Vulnerability) and one of Severity/Risk, CVE or Host."
        )
    severity_scale = _csv_severity_scale(rows[header_index + 1:], mapping.get("severity"))

    findings = []
    for row in rows[header_index + 1:]:
        if not any(cell.strip() for cell in row):
            continue
        get = lambda field: (row[mapping[field]].strip() if field in mapping and mapping[field] < len(row) else "")  # noqa: E731
        title = get("title")
        if not title:
            continue
        description = get("description") or None
        url = get("url")
        findings.append(
            _finding(
                title=title,
                severity=_csv_severity(get("severity"), severity_scale),
                description=description,
                impact=get("impact") or None,
                remediation=get("remediation") or None,
                proof=_clip(get("proof"), 1500),
                cves=CVE.findall(get("cves")) or CVE.findall(title),
                cwes=[f"CWE-{m}" for m in CWE.findall(get("cwes") if "CWE" in get("cwes").upper() else f"CWE-{get('cwes')}")] if get("cwes") else [],
                cvss=_float(get("cvss").split()[0] if get("cvss") else None),
                cvss_vector=get("cvss_vector") or None,
                host=get("host") or None,
                hostname=get("hostname") or None,
                port=_port(get("port")),
                protocol=get("protocol") or None,
                urls=[url] if url.startswith("http") else [],
                references=URL.findall(get("references")),
                tool_id=get("tool_id") or None,
            )
        )
    return findings


def _csv_header(rows: list[list[str]]) -> tuple[int, dict[str, int] | None]:
    """The first of the first 30 rows that names a title column and one more."""
    for index, row in enumerate(rows[:30]):
        names = [cell.strip().lower().strip('"') for cell in row]
        mapping: dict[str, int] = {}
        for field, synonyms in _COLUMNS.items():
            for synonym in synonyms:
                if synonym in names:
                    mapping[field] = names.index(synonym)
                    break
        if "title" in mapping and ({"severity", "cves", "host", "cvss"} & mapping.keys()):
            return index, mapping
    return 0, None


def _csv_severity_scale(rows: list[list[str]], column: int | None) -> str:
    """Qualys rates 1-5, Nessus 0-4; decide from the values present."""
    if column is None:
        return "words"
    values = {row[column].strip() for row in rows if column < len(row)}
    numbers = {v for v in values if v.isdigit()}
    if not numbers:
        return "words"
    return "qualys" if "5" in numbers or "0" not in numbers else "nessus"


def _csv_severity(value: str, scale: str) -> str | None:
    if value.isdigit():
        if scale == "qualys":
            return {"1": "INFO", "2": "LOW", "3": "MEDIUM", "4": "HIGH", "5": "CRITICAL"}.get(value)
        return _NESSUS_SEVERITY.get(value)
    try:
        return _score_severity(float(value))
    except ValueError:
        return _word_severity(value)


_READERS: dict[str, Callable[[str], list[dict]]] = {
    "nessus": _read_nessus,
    "openvas": _read_openvas,
    "burp": _read_burp,
    "zap": _read_zap,
    "nuclei": _read_nuclei,
    "nmap": _read_nmap,
    "csv": _read_csv,
}


# ============================================================
# Helpers
# ============================================================

def _decode(content: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            return content.decode(encoding)
        except UnicodeDecodeError:
            continue
    return content.decode("latin-1")


def _xml(text: str):
    try:
        return ElementTree.fromstring(text.encode("utf-8"))
    except Exception as error:
        raise ImportFormatError(f"The XML could not be read safely: {error}") from error


def _xml_root(text: str):
    try:
        return _xml(text)
    except ImportFormatError:
        return None


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _json_records(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            return None
    return records or None


def _text(element) -> str:
    if element is None:
        return ""
    return "".join(element.itertext()).strip()


def _plain(value: str | None) -> str | None:
    """HTML from Burp/ZAP to readable text."""
    if not value:
        return None
    text = re.sub(r"<\s*(?:br|/p|/li|/div)\s*/?>", "\n", value, flags=re.IGNORECASE)
    text = unescape(TAGS.sub("", text))
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text or None


def _word_severity(value: str | None) -> str | None:
    if not value:
        return None
    word = str(value).strip().lower()
    for key, severity in (
        ("critical", "CRITICAL"),
        ("high", "HIGH"),
        ("medium", "MEDIUM"),
        ("moderate", "MEDIUM"),
        ("low", "LOW"),
        ("info", "INFO"),
        ("none", "INFO"),
        ("log", "INFO"),
        ("debug", "INFO"),
        ("false positive", None),
    ):
        if word.startswith(key):
            return severity
    return None


def _score_severity(score: float | None) -> str | None:
    """CVSS v3 qualitative bands."""
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def _float(value) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 10 else None


def _port(value) -> int | None:
    match = re.match(r"\s*(\d{1,5})", str(value or ""))
    if not match:
        return None
    number = int(match.group(1))
    return number if 0 < number < 65536 else None


def _url_host(url: str | None) -> str | None:
    match = re.match(r"\s*\w+://([^/:\s]+)", str(url or ""))
    return match.group(1) if match else None


def _url_port(url: str | None) -> int | None:
    match = re.match(r"\s*(\w+)://[^/:\s]+(?::(\d+))?", str(url or ""))
    if not match:
        return None
    if match.group(2):
        return _port(match.group(2))
    return {"https": 443, "http": 80}.get(match.group(1).lower())


def _lines(value: str | None) -> list[str]:
    return [line.strip() for line in (value or "").splitlines() if line.strip()]


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if v]
    return [value]


def _clip(value: str | None, limit: int) -> str | None:
    if not value:
        return None
    value = str(value).strip()
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _unique(values) -> list:
    seen = []
    for value in values:
        if value and value not in seen:
            seen.append(value)
    return seen
