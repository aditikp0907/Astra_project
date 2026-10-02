from pathlib import Path
from app.intelligence.ingestion.normalizer import normalize_fields

path = Path("app/intelligence/ingestion/normalizer.py")
text = path.read_text(encoding="utf-8")

old = '''    "asset_name": {
        "asset",
        "asset_name",
        "hostname",
        "host",
        "server",
        "target_name",
    },'''

new = '''    "asset_name": {
        "asset",
        "asset_name",
        "server",
        "target_name",
    },
    "hostname": {
        "hostname",
        "host",
        "host_name",
    },'''

if old in text:
    path.write_text(text.replace(old, new), encoding="utf-8")
    print("✓ Hostname mapping fixed")
else:
    print("✓ Hostname mapping already updated")

raw = {
    "CVE": "CVE-2024-3094",
    "Hostname": "server-01",
    "IP Address": "10.10.10.20",
    "Severity": "Critical",
    "CVSS": "10.0",
    "Port": "22",
    "Protocol": "TCP",
}

result = normalize_fields(raw)

print("\n===== VERIFICATION =====")
print(result.model_dump_json(indent=2))

assert result.cve_id == "CVE-2024-3094"
assert result.hostname == "server-01"
assert result.asset_ip == "10.10.10.20"
assert result.cvss_score == 10.0
assert result.port == 22

print("\n✓ ALL NORMALIZATION CHECKS PASSED")
