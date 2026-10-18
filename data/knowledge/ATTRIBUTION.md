# Third-party data in data/knowledge

| File | Source | Licence |
|---|---|---|
| `mitre.db`, `mitre/enterprise-attack.json` | MITRE ATT&CK®, Enterprise matrix (https://attack.mitre.org/) | ATT&CK Terms of Use (royalty-free, attribution required) |
| `attack_mappings.json` | MITRE Center for Threat-Informed Defense, Mappings Explorer: CISA KEV to ATT&CK (https://center-for-threat-informed-defense.github.io/mappings-explorer/), ATT&CK 16.1, KEV 07/28/2025 | Apache License 2.0 |

`attack_mappings.json` is derived from the CTID file by `python -m app.knowledge.build_attack_mappings`; it keeps each CVE's mapping as published and adds per-class technique counts. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
