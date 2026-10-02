import re
from typing import Any

from app.intelligence.models.vapt_finding import VAPTFinding


FIELD_ALIASES = {
    "cve_id": {
        "cve",
        "cve_id",
        "cveid",
        "cve_number",
        "vulnerability_id",
    },
    "asset_ip": {
        "ip",
        "ip_address",
        "ipaddress",
        "host_ip",
        "target_ip",
        "target",
    },
    "asset_name": {
        "asset",
        "asset_name",
        "server",
        "target_name",
    },
    "hostname": {
        "hostname",
        "host",
        "host_name",
    },
    "cvss_score": {
        "cvss",
        "cvss_score",
        "cvss_v2",
        "cvss_v3",
        "cvss_v31",
        "cvss_score_v3",
    },
    "vendor_severity": {
        "severity",
        "risk",
        "risk_rating",
        "risk_level",
        "vendor_severity",
    },
    "port": {
        "port",
        "port_number",
    },
    "protocol": {
        "protocol",
        "service_protocol",
    },
    "title": {
        "title",
        "finding",
        "finding_name",
        "vulnerability",
        "vulnerability_name",
    },
    "description": {
        "description",
        "details",
        "finding_description",
    },
    "evidence": {
        "evidence",
        "proof",
        "technical_details",
        "observation",
    },
    "remediation": {
        "remediation",
        "recommendation",
        "solution",
        "fix",
    },
}


def normalize_key(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9]+", "_", value)
    return value.strip("_")


def normalize_fields(raw_fields: dict[str, Any]) -> VAPTFinding:
    normalized: dict[str, Any] = {}
    preserved: dict[str, Any] = {}

    aliases = {
        alias: field
        for field, names in FIELD_ALIASES.items()
        for alias in names
    }

    for raw_key, raw_value in raw_fields.items():
        key = normalize_key(str(raw_key))
        field_name = aliases.get(key)

        if field_name:
            if field_name not in normalized or normalized[field_name] in (None, ""):
                normalized[field_name] = raw_value
        else:
            preserved[raw_key] = raw_value

    cve_id = normalized.get("cve_id")

    if cve_id:
        match = re.search(r"CVE-\d{4}-\d{4,}", str(cve_id).upper())
        if match:
            normalized["cve_id"] = match.group(0)
        else:
            preserved["unverified_cve_value"] = cve_id
            normalized["cve_id"] = None

    if normalized.get("cvss_score") is not None:
        try:
            normalized["cvss_score"] = float(normalized["cvss_score"])
        except (TypeError, ValueError):
            preserved["unparsed_cvss_score"] = normalized["cvss_score"]
            normalized["cvss_score"] = None

    if normalized.get("port") is not None:
        try:
            normalized["port"] = int(normalized["port"])
        except (TypeError, ValueError):
            preserved["unparsed_port"] = normalized["port"]
            normalized["port"] = None

    normalized["raw_fields"] = preserved

    return VAPTFinding(**normalized)
