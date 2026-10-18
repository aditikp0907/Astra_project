# ASTRA — Technical Overview

The full technical description of ASTRA: problem statement and research questions, every feature, architecture, configuration and API notes. For a plain-language introduction see the [README](../README.md); for step-by-step use see the [User Guide](USER_GUIDE.md).

**Contextual prioritisation • Continuous reassessment • Decision integrity • Human-in-the-loop**

ASTRA is an explainable, rule-based platform for vulnerability risk management. It helps security analysts decide what to fix first, keeps those priorities current as threat intelligence changes, and makes sure the risk decisions analysts record stay valid over time.

## Problem Statement

Organisations cannot fix every vulnerability, so they decide not to fix many of them yet: they accept a risk, defer it, or grant an exception. Each of these decisions rests on the evidence available on the day it was made. That evidence does not stay still. EPSS changes daily, and CISA keeps adding vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalogue as attackers start using them. Yet accepted risks are typically re-examined only on a fixed cycle, often an annual exception review, and their priority is rarely recomputed at all.

**The result is unmanaged exposure: risks the organisation believes are under control, which new evidence has already invalidated.** In ASTRA's forward-looking evaluation (T0 = 2024-01-01, 132,118 CVEs), an organisation that deferred everything not rated HIGH would have deferred 84 vulnerabilities that CISA later listed as exploited. Under annual review, each of those decisions stood a median of 188 days after the listing (15,789 exposure-days in total); with no re-validation, 617 days.

The problem has three parts, and ASTRA addresses each:

1. **Decisions silently expire (the core problem).** Nothing re-checks an accepted or deferred risk when its evidence changes.
2. **Assessments are static.** Findings are enriched once, when imported, so the priority a decision was based on drifts from the priority current evidence supports.
3. **Prioritisation lacks context.** CVSS measures technical severity, not risk. It ignores exploitation evidence (EPSS, CISA KEV), exposure and business impact, so the initial decisions are made on a weak basis. At a 5% remediation workload, CVSS-only ranking finds 13.6% of later-exploited CVEs; ASTRA finds 39.7%.

**Problem definition:** *given vulnerability findings, their assets and public threat intelligence, keep every analyst risk decision consistent with the current evidence: continuously re-assess each finding with an explainable, evidence-backed priority, and return a decision to the analyst as soon as the evidence it rested on is invalidated, without overriding the analyst, modifying authoritative scores or fabricating missing data.*

### Research questions

| | Question | Where answered |
|---|---|---|
| RQ1 | At a fixed workload, does ASTRA prioritise later-exploited CVEs better than CVSS-only? | [evaluation](../research/results/evaluation_T0-2024-01-01.md) |
| RQ2 | How does ASTRA compare with EPSS alone when no asset context exists? | same |
| RQ3 | How sensitive are the results to weights and EPSS banding? | same |
| RQ4 | What workload and coverage do ASTRA's tiers produce compared with CVSS thresholds? | same |
| RQ5 | How often does later evidence invalidate a priority set once? | same |
| RQ6 | Does continuous re-validation shorten how long invalidated risk decisions stand, and which trigger should re-open a decision? | [decision integrity](../research/results/decision_integrity_T0-2024-01-01.md) |

**Headline results.** Compared with quarterly exception review, ASTRA's daily re-validation avoids 97.6% of the exposure-days of invalidated decisions (99.5% compared with annual review); the result holds when decisions come from a CVSS-based policy instead. A re-review trigger on *any* priority rise proved to be mostly noise (≈965 flags a month at 1.2× the base rate), so ASTRA re-opens a decision only when its priority rises **to HIGH**: about five times fewer flags, three times the precision, and a median 251-day warning before CISA listed the CVE for the decisions it caught. Without asset context, ASTRA's ranking is on par with EPSS alone; its added value is designed to come from organisational context and from keeping decisions valid.

## Key Objectives

- **Protect decision integrity:** detect accepted or deferred risks whose evidence has changed or whose acceptance has expired, and return them to the analyst.
- **Reassess continuously:** refresh threat intelligence automatically and re-score findings, recording every change and the evidence behind it.
- **Prioritise in context:** combine CVSS with exploitation evidence (EPSS, CISA KEV), exposure and business impact in a transparent, reproducible scoring model ([docs/SCORING_MODEL.md](SCORING_MODEL.md)).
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

### VAPT Report Intake

Upload a PDF report (typed or scanned) in **Add Findings**. ASTRA reads each page's text and OCRs pages that have none (RapidOCR with an English model, no system binaries; Tesseract is used if installed). It then splits the report into its individual findings: numbered finding sections, "Finding 3:" or "VAPT-004" headings, and one finding per row in scanner tables. Fields are read from labels ("Severity: High", "CVSS v3.1 Base Score", "Affected Host"), never from stray words, and a CVSS v3 vector without a score is converted with the FIRST formula. Guards against false positives: methodology and summary sections are not findings, a summary-table row merges with its detail section, CVEs the report rules out ("not vulnerable to ...") are not attached, and uploading the same report again updates its findings instead of duplicating them. When a finding lists several CVEs, it is scored on the one with the strongest exploitation evidence (KEV, then EPSS). Each upload asks for the organisation and the uploader's name (plus engagement, testing firm and test date if known). They are stored with every finding and listed in the **upload register** under the upload form, which also flags a file that was uploaded before and by whom. Findings and reports can be filtered by organisation, and the same private IP at two organisations stays two separate findings. Locally the uploader's name is as entered; with sign-in on (deployments) it comes from the signed-in account. The audit log records each request's origin. With `ANTHROPIC_API_KEY` set, Claude extracts findings instead, and every identifier it returns is checked against the report text.

### Reports and Relationship Map

**Reports** builds a client-ready assessment report: cover, executive summary, where ASTRA differs from the report's own severity and why, a relationship mind map (assets, findings and the CWEs/CVEs they share), a findings overview, detailed findings with evidence and recommendations, and the method. Print it to PDF or download HTML or CSV. The same map, with a flow view from assets to weaknesses and threat evidence, is on the **Analysis** page.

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
- the ASTRA priority has risen to HIGH since the decision (a smaller rise is mostly EPSS noise; see RQ6), or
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

### Asset Inventory

Exposure and business impact are 35% of every ASTRA score, and no scanner or CVE feed knows them. **Asset Inventory** records them once per asset (internet-facing or internal, business criticality, data sensitivity, owner). The context applies to every finding on the asset, now and in future reports; saving it re-scores those findings, records each change, and re-checks accepted risks whose priority rose. Unknown stays unknown: an inventory value left empty never overwrites a value a finding already has.

### Analyst Review and Finding Lifecycle

For each finding the analyst either agrees with ASTRA's priority, sets their own priority with a reason (stored beside ASTRA's, which is never overwritten), or rejects it as not a real vulnerability. Every review is recorded in the history: the pairs of ASTRA and analyst priority are the ground truth for evaluating the model against expert judgement.

Findings move through **open → in remediation → remediated**, or are closed as **false positive**. Closed findings no longer count as open risk and are not refreshed, alerted on or checked for decision integrity. Saving a finding never deletes its remediation actions, SLA or attack paths.

### Demo Environment

**Load the demo environment** on an empty Command Center (or `POST /api/demo/load`) creates a fictional organisation, Northwind Health, with real CVEs, an asset inventory and past risk decisions. No threat-intelligence value is typed in: CVSS, EPSS and KEV are fetched live by the refresh, so the demo shows scores filling in, accepted risks going stale, and alerts arriving. KEV status at each decision date is derived from the CVE's real KEV listing date. `DELETE /api/demo` removes it. Run demos on a separate database with `ASTRA_DB_PATH`.

### Interface

Navigation follows the workflow: **Bring in** (Add Findings, Risk Register Audit), **Understand** (Findings, Asset Inventory, Threat Intelligence, Analysis), **Decide** (Decision Center, Decision Lab) and **Act** (Risk Operations, Reports). Press **Ctrl K** anywhere to jump to a page, a finding by CVE or asset, or an action. Pages have their own URLs, so back, reload and shared links work. The Command Center shows the workflow from finding to closure, the attention queue with each score's factor breakdown, accepted risks to re-review, and where ASTRA disagrees with a "fix every CVSS ≥ 7" policy. Light and dark themes, phone-width layout, and reduced-motion support are built in.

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
```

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
│   ├── governance/        Decision integrity, alerts, risk register audit
│   ├── assets/            Asset inventory (context per asset, re-scoring)
│   ├── demo/              Demo environment (fictional organisation, real CVEs)
│   ├── documents/         PDF text, OCR and the upload register
│   ├── extraction/        VAPT finding extraction (rule-based and AI), CVSS vectors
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

The same checks as `astra.ps1 check` run in GitHub Actions on every push ([.github/workflows/ci.yml](../.github/workflows/ci.yml)).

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
  "version": "0.2.0",
  "components": {
    "database": { "status": "healthy", "findings": 20, "open_findings": 20 },
    "intelligence_refresh": { "status": "idle", "schedule_hours": 24, "last_finished": "..." },
    "scoring_model": { "status": "healthy", "version": "2.1" },
    "document_ocr": { "status": "healthy", "engine": "RapidOCR (English)" },
    "ai_extraction": { "status": "disabled", "model": null }
  }
}
```

Each component is actually checked; `status` is `degraded` when the database is unavailable. The sidebar shows this status (polled every minute) and the **Engine Health** page shows the detail.

Environment settings: `ASTRA_DB_PATH` (database file, e.g. a separate one for demos), `ASTRA_REFRESH_HOURS` (0 disables the scheduled refresh), `ASTRA_ALLOWED_ORIGINS` (frontend origins), and `VITE_API_URL` for the frontend (default `http://127.0.0.1:8000`).

## AI-Assisted Report Extraction

When a VAPT PDF is uploaded, ASTRA can use Claude to extract each finding in the report as structured data. Without AI, the rule-based parser separates the report into its findings (see VAPT Report Intake above).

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
* Agreement study: compare ASTRA's priorities with analyst priorities recorded in reviews
* Multi-analyst accounts and authentication for shared deployments

## VAPT Workflow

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
* Scoring Model 2.1 with a persisted factor breakdown and a forward-looking research evaluation
* Official enrichment from NVD, FIRST EPSS and CISA KEV with provenance
* VAPT PDF import (typed or scanned, OCR) with rule-based finding separation and optional AI-assisted extraction (grounded and analyst-reviewed)
* Upload register: organisation, engagement and uploader recorded for every report and manual finding
* Client-ready assessment reports with a relationship mind map
* Continuous reassessment (scheduled and on-demand intelligence refresh)
* Decision integrity for accepted and deferred risks, with a re-review trigger chosen by evaluation (RQ6)
* Asset inventory, finding lifecycle and analyst priority review
* Decision Lab (what-if analysis, risk acceptance), Risk Operations (remediation actions, SLAs) and attack paths
* Live demo environment and a workflow-first interface (command palette, URL routing)
* React frontend with light and dark themes
* OWASP Top 10 hardening (see [docs/SECURITY.md](SECURITY.md))
* Automated tests, security scans and CI

The project is under active development.

## Research Context

ASTRA is a cybersecurity research and engineering project. Its central question is decision integrity: whether continuously re-validating risk decisions against changing evidence reduces the time organisations unknowingly carry invalidated risk (RQ6), supported by contextual prioritisation (RQ1-RQ4) and continuous reassessment (RQ5). Everything is reproducible from public data with `.\astra.ps1 research`; see [research/README.md](../research/README.md).

## Disclaimer

ASTRA is a research and decision-support platform. Its assessments should be reviewed by qualified security personnel and should not be treated as an automatic replacement for professional security analysis.

---

**ASTRA — Adaptive Security Threat Reasoning and Assessment**

Contextual prioritisation • Continuous reassessment • Decision integrity • Human-in-the-loop
