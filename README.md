# ASTRA — Adaptive Security Threat Reasoning and Assessment

**Contextual prioritisation • Continuous reassessment • Decision integrity • Human-in-the-loop**

ASTRA is an explainable, rule-based platform for vulnerability risk management. It helps security analysts decide what to fix first, keeps those priorities current as threat intelligence changes, and makes sure the risk decisions analysts record stay valid over time.

## Problem Statement

Vulnerability management is usually treated as a one-time ranking problem: score each finding once, mostly by CVSS, and work down the list. That approach has three gaps, and ASTRA addresses all three.

1. **Prioritisation without context.** CVSS measures technical severity, not risk. It ignores whether a vulnerability is being exploited (EPSS, CISA KEV), whether the asset is internet-facing, and how important the asset is. Ranking by CVSS alone wastes remediation effort. In ASTRA's forward-looking evaluation (132,118 CVEs), CVSS-only ranking found 13.6% of the vulnerabilities later added to CISA KEV at a 5% remediation workload; ASTRA found 39.7%.

2. **Static assessments in a changing threat landscape.** EPSS changes daily and CISA adds vulnerabilities to KEV continuously, but findings are typically enriched once, when they are imported. A finding that was reasonably ranked LOW last month can be actively exploited today.

3. **Risk decisions that silently expire.** When an analyst accepts or defers a risk, the decision rests on the evidence available at that moment. Nothing re-checks it when that evidence changes. In the evaluation, 84 of the 116 CVEs later added to KEV (72%) were below ASTRA's HIGH tier at the snapshot date, and 37 were LOW — exactly the findings an organisation is likely to have accepted or deferred.

**ASTRA's definition of the problem:** *given a set of vulnerability findings, their assets and public threat intelligence, continuously produce an explainable, evidence-backed priority for each finding, and keep every analyst risk decision consistent with the current evidence — without modifying authoritative scores, fabricating missing data, or removing the analyst from the decision.*

## Key Objectives

- **Prioritise in context:** combine CVSS with exploitation evidence (EPSS, CISA KEV), exposure and business impact in a transparent, reproducible scoring model ([docs/SCORING_MODEL.md](docs/SCORING_MODEL.md)).
- **Reassess continuously:** refresh threat intelligence automatically and re-score findings, recording every change and the evidence behind it.
- **Protect decision integrity:** detect accepted or deferred risks whose evidence has changed or whose acceptance has expired, and return them to the analyst.
- Preserve published CVSS scores as authoritative technical severity.
- Keep unknown information explicitly unknown, and report confidence separately from priority.
- Preserve provenance for every piece of evidence.
- Keep the analyst responsible for every decision.

## Core Features

### Vulnerability Assessment

ASTRA can represent security findings using structured information such as:

- Finding ID
- Vulnerability information
- CVE
- CWE
- CVSS
- Asset information
- Threat information
- Impact information
- Source information
- Extraction confidence
- Analyst review requirements

### Contextual Prioritisation

ASTRA evaluates multiple security signals rather than relying only on CVSS.

Example signals include:

- Technical severity
- Exploitation likelihood
- Internet exposure
- Asset criticality
- Business/security importance
- Sensitive data exposure
- CIA impact

The resulting ASTRA priority is a contextual assessment and does not modify the original CVSS score.

### Explainable Reasoning

Each assessment can provide reasoning such as:

- Critical technical severity
- High exploitation likelihood
- Internet-facing asset
- High asset criticality
- Sensitive information associated with the asset

This allows an analyst to understand why a finding received its priority.

### Human-in-the-Loop

ASTRA is designed to support analysts rather than replace them.

Findings can be reviewed and the analyst can make the final decision based on the available evidence and organisational context.

### Continuous Reassessment

ASTRA re-checks NVD, EPSS and CISA KEV for every finding with a CVE, re-runs the scoring model and records each priority change in the prioritisation history, including which evidence changed. It runs every 24 hours (`ASTRA_REFRESH_HOURS`, `0` disables it) and on demand from **Threat Intelligence → Refresh now** or `.\astra.ps1 refresh`. Requests are rate-limited for NVD, and a source outage keeps the existing evidence and provenance instead of discarding it.

### Decision Integrity

Every accepted or deferred risk decision stores a snapshot of the evidence it was made on (priority, ASTRA score, KEV status, EPSS). A decision becomes **stale** when:

- the CVE is newly listed in CISA KEV,
- the ASTRA priority has risen since the decision, or
- the risk acceptance has passed its expiry date.

Stale decisions appear in **Decision Center → Decision integrity**. They are flagged for analyst review and recorded once in the history, but never overturned automatically: the analyst confirms or replaces the decision. Unknown evidence at decision time is not treated as "not exploited", so a decision is never flagged on missing data. The check runs after every intelligence refresh and on demand.

### Risk Register Audit

Organisations keep lists of vulnerabilities they decided not to fix yet: accepted risks, deferrals, exceptions. **Risk Audit** takes such a list as a CSV (a `CVE` column is required; decision date, asset, status, expiry and justification are used when present) and checks every entry against the live CISA KEV catalogue and FIRST EPSS. It reports:

- risks that became known-exploited **after** they were accepted,
- risks accepted while **already** listed by CISA,
- risks used in ransomware campaigns (CISA `knownRansomwareCampaignUse`),
- how many days each has been exploitable while the decision stood,
- risks past the remediation deadline CISA set for US federal agencies, and expired acceptances.

Every value comes from the official feed, with the catalogue version and retrieval time shown. Ambiguous dates such as `03/04/2024` are treated as unknown, not guessed. The file is not stored; only CVE identifiers are compared with the public feeds. **Track in ASTRA** turns the exploited entries into scored findings with their original decisions, so decision integrity keeps re-checking them daily. A sample register (fictional organisation, real CVEs) is included for demonstrations.

### Alerts and In-App Guide

The **bell** in the top bar lists what the automatic refresh found while you were away: CVEs newly listed in CISA KEV, raised priorities, and risk decisions that need re-review. Clicking an alert opens the finding or Decision Center. The backend decides what counts as an alert (`GET /api/alerts`), and pages reload their data when new alerts arrive.

A **guided tour** opens on the first visit and walks through every page, switching the app to each page as it explains what happens there, what you do and what is automatic. Reopen it any time with **Guide** in the top bar.

## Architecture

```text
Security Findings
       |
       v
+---------------------+
| Finding Normalizer  |
+---------------------+
       |
       v
+---------------------+
| Vulnerability Data  |
| CVE / CWE / CVSS    |
+---------------------+
       |
       v
+---------------------+
| Threat Signals      |
| EPSS / KEV / etc.   |
+---------------------+
       |
       v
+---------------------+
| Asset & Environment |
| Context             |
+---------------------+
       |
       v
+---------------------+
| Rule-Based          |
| Reasoning Engine    |
+---------------------+
       |
       v
+---------------------+
| ASTRA Prioritisation|
+---------------------+
       |
       v
+---------------------+
| Analyst Review      |
+---------------------+
       |
       v
Security Decision
````

## Technology Stack

### Backend

* Python
* FastAPI
* Pydantic
* SQLite
* Uvicorn

### Frontend

* React
* TypeScript
* Vite
* Tailwind CSS
* Lucide React

### Security Data

ASTRA is designed to work with structured vulnerability and threat intelligence information including:

* CVE
* CVSS
* CWE
* EPSS
* CISA Known Exploited Vulnerabilities (KEV)
* Asset and environmental context

Findings are enriched from the official sources (NVD, FIRST EPSS, CISA KEV) and every value keeps its source and retrieval time as provenance.

## Project Structure

```text
ASTRA/
├── app/
│   ├── main.py            API endpoints
│   ├── security.py        OWASP hardening (headers, CSRF origin check, rate limits)
│   ├── reasoning/         Scoring model (ASTRA score, priority, confidence)
│   ├── intelligence/      Ingestion, enrichment pipeline, scheduled refresh
│   ├── enrichment/        NVD, EPSS and CISA KEV clients
│   ├── governance/        Decision integrity
│   ├── extraction/        AI-assisted VAPT extraction
│   ├── persistence/       SQLite schema, repository, history
│   └── domain/            Canonical finding model and errors
├── frontend/src/          React + TypeScript UI
├── research/              Reproducible evaluation (datasets, scripts, results)
├── docs/                  Scoring model and security documentation
├── tests/                 pytest suites
├── data/astra.db          Local database (git-ignored)
├── astra.ps1              Command tool (setup, start, check, ...)
└── requirements.txt
```

## Running ASTRA

Everything routine is one command, from the project root in PowerShell:

| Command | What it does |
|---|---|
| `.\astra.ps1 setup` | Create the Python environment and install backend and frontend dependencies |
| `.\astra.ps1 start` | Start the backend (8000) and frontend (5173), wait until healthy, open the browser |
| `.\astra.ps1 stop` | Stop both |
| `.\astra.ps1 status` | Show what is running |
| `.\astra.ps1 test` | Run the backend test suites |
| `.\astra.ps1 check` | Full quality gate: tests, bandit, pip-audit, npm audit, eslint, type-check and build |
| `.\astra.ps1 refresh` | Refresh threat intelligence now and print the result |
| `.\astra.ps1 research` | Re-run the research evaluation (`-Rebuild` downloads and rebuilds the datasets first) |

If script execution is blocked, run `powershell -ExecutionPolicy Bypass -File .\astra.ps1 start`.

The same checks as `astra.ps1 check` run in GitHub Actions on every push ([.github/workflows/ci.yml](.github/workflows/ci.yml)).

### Manual start

```powershell
cd D:\Astra_project
& .\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload
```

```powershell
cd D:\Astra_project\frontend
npm run dev
```

Backend: `http://localhost:8000` · Frontend: `http://localhost:5173`

## Health Check

ASTRA provides:

`GET /api/health`

Example response:

```json
{
  "status": "healthy",
  "service": "ASTRA",
  "pipeline": "canonical"
}
```

The frontend also provides an **Engine Health** page for checking the ASTRA service and assessment pipeline.

## AI-Assisted Report Extraction

When a VAPT PDF is uploaded, ASTRA can use Claude to extract each finding in the report as structured data. Without AI, the rule-based parser is used, which combines a report into a single finding.

AI is used for **extraction only**:

* Every CVE, CWE, CVSS score/vector, IP address, port, hostname, product and version returned by the model is checked against the report text and **discarded if it does not appear there**. The discarded values are listed in the upload result.
* The evidence quote must appear verbatim in the report, or the finding's extraction confidence is capped at 30%.
* AI-extracted findings are always marked for analyst review and carry `AI_EXTRACTION` provenance with status `unverified`.
* Priority is still calculated by the rule-based engine. Official NVD / EPSS / KEV enrichment runs as before.
* If AI is not configured or fails, ASTRA falls back to the rule-based parser.

### Setup

Create a `.env` file in the project root (it is git-ignored):

```text
ANTHROPIC_API_KEY=sk-ant-...
```

Restart the backend. The upload page shows **AI extraction on** when a key is found.

Optional settings:

```text
ASTRA_AI_EXTRACTION=off           # disable AI extraction
ASTRA_AI_MODEL=claude-opus-5-5    # model used for extraction
```

`POST /api/documents/upload?extraction=auto|ai|rules` selects the method per upload (default `auto`).

> **Data handling:** with AI enabled, the extracted report text is sent to the Anthropic API. Set `ASTRA_AI_EXTRACTION=off` for reports that must stay on this machine.

## Current Reasoning Model

ASTRA currently follows a transparent rule-based reasoning approach.

The system does not alter the published CVSS score.

```text
CVSS
  +
Threat Signals
  +
Asset Context
  +
Environmental Context
  +
CIA Impact
  +
Other Available Evidence
  =
ASTRA Contextual Prioritisation
```

If required information is unavailable, ASTRA represents that information as unknown rather than assuming a value.

## Design Principles

### CVSS Preservation

CVSS is treated as a standardised technical severity measure. ASTRA does not modify the published CVSS score.

### Context Matters

A vulnerability with the same technical severity may require different operational attention depending on the affected asset, exposure, threat activity, and impact.

### Explainability

The reasoning behind an assessment should be understandable to a security analyst.

### Human Oversight

Automated reasoning provides decision support. Final security decisions remain with the analyst.

### No Fabricated Context

Missing information is represented as unknown. ASTRA should not invent asset, threat, or impact values.

### Evidence and Provenance

Security information should retain its source so that assessments can be traced back to supporting evidence.

## Planned Development

* Asset inventory import (CMDB / cloud) to fill exposure and business-impact context automatically
* Evaluation of decision integrity on historical KEV additions (time from listing to re-review)
* Multi-analyst accounts and authentication for shared deployments
* PDF export of the prioritised remediation plan and decision log

## Planned VAPT Workflow

```text
VAPT PDF
   |
   v
PDF Extraction
   |
   v
Finding Normalisation
   |
   v
Existing ASTRA Data
   |
   v
Gap Detection
   |
   +-------------------+
   |                   |
Known Information   Missing Information
                       |
                       v
                Official Enrichment
                       |
                       v
                 Evidence Store
                       |
                       v
                Rule-Based Engine
                       |
                       v
              ASTRA Prioritisation
                       |
                       v
                  Analyst Review
                       |
                       v
                   VAPT Report
```

## Project Status

ASTRA currently includes:

* FastAPI backend with SQLite persistence and schema migrations
* Scoring Model 2.0 with a persisted factor breakdown and a forward-looking research evaluation
* Official enrichment from NVD, FIRST EPSS and CISA KEV with provenance
* VAPT PDF import with optional AI-assisted extraction (grounded and analyst-reviewed)
* Continuous reassessment (scheduled and on-demand intelligence refresh)
* Decision integrity for accepted and deferred risks
* Decision Lab (what-if analysis, risk acceptance), Risk Operations (remediation actions, SLAs) and attack paths
* React frontend with light and dark themes
* OWASP Top 10 hardening (see [docs/SECURITY.md](docs/SECURITY.md))
* Automated tests, security scans and CI

The project is under active development.

## Research Context

ASTRA is a cybersecurity research and engineering project. Its research direction has three parts, matching the problem statement:

1. **Contextual prioritisation:** does combining CVSS with exploitation evidence and asset context find more of the vulnerabilities that are actually exploited, at the same remediation workload? (Evaluated in [research/README.md](research/README.md).)
2. **Continuous reassessment:** how far does a priority computed once drift from the priority the current evidence supports?
3. **Decision integrity:** how many recorded risk decisions are invalidated by later evidence, and can they be returned to the analyst automatically without overriding them?

## Disclaimer

ASTRA is a research and decision-support platform. Its assessments should be reviewed by qualified security personnel and should not be treated as an automatic replacement for professional security analysis.

---

**ASTRA — Adaptive Security Threat Reasoning and Assessment**

Contextual prioritisation • Continuous reassessment • Decision integrity • Human-in-the-loop
