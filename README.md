# ASTRA — Adaptive Security Threat Reasoning and Assessment

## Overview

ASTRA (Adaptive Security Threat Reasoning and Assessment) is a context-aware vulnerability prioritisation platform designed to help security analysts determine which vulnerabilities require attention first.

ASTRA combines technical vulnerability information with threat intelligence and environmental context to produce an explainable contextual priority.

The system considers:

- CVE and CWE
- CVSS technical severity
- EPSS exploitation probability
- CISA Known Exploited Vulnerabilities (KEV)
- Cyber Threat Intelligence (CTI)
- Asset criticality
- Internet exposure
- Data sensitivity
- CIA impact
- Analyst review

## Core Principle

ASTRA does **not** modify or replace the CVSS score.

CVSS represents technical vulnerability severity. ASTRA combines CVSS with threat and environmental context to calculate a separate contextual priority.

This allows analysts to distinguish between:

**Technical Severity** → How severe is the vulnerability?

**Threat Context** → How likely is it to be exploited or actively relevant?

**Environmental Context** → How important is the affected asset?

**ASTRA Priority** → How urgently should the finding be addressed?

## Architecture

```text
                    ┌─────────────────────┐
                    │   Finding Intake    │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Canonical Finding   │
                    │      Model          │
                    └──────────┬──────────┘
                               │
             ┌─────────────────┼─────────────────┐
             │                 │                 │
             ▼                 ▼                 ▼
       Vulnerability       Threat Signals    Asset Context
       CVE / CWE / CVSS    EPSS / KEV / CTI   Criticality
                                             Exposure
                                             Sensitivity
             │                 │                 │
             └─────────────────┼─────────────────┘
                               ▼
                    ┌─────────────────────┐
                    │ ASTRA Reasoning     │
                    │      Engine         │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Prioritisation +    │
                    │ Explainable Reasons │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Analyst Review      │
                    │ Accept / Modify /   │
                    │ Reject              │
                    └─────────────────────┘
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

### Security Data Sources

* NVD
* FIRST EPSS
* CISA KEV
* CTI signals

## API

| Method | Endpoint                            | Purpose                |
| ------ | ----------------------------------- | ---------------------- |
| GET    | `/api/health`                       | Service health         |
| GET    | `/api/findings`                     | List findings          |
| POST   | `/api/assess`                       | Assess a vulnerability |
| GET    | `/api/findings/{finding_id}`        | Retrieve a finding     |
| POST   | `/api/findings/{finding_id}/review` | Submit analyst review  |

### Analyst Review Decisions

ASTRA supports:

* `accept`
* `modify`
* `reject`

The analyst decision remains separate from the automated ASTRA assessment.

## ASTRA Reasoning

The current rule-based scoring model considers signals such as:

| Signal                 |      Contribution |
| ---------------------- | ----------------: |
| CVSS ≥ 9.0             |               +30 |
| EPSS ≥ 0.70            |               +25 |
| CISA KEV listed        |               +25 |
| CTI available          |               +10 |
| Internet-facing        |               +15 |
| High asset criticality |               +20 |
| High data sensitivity  |               +15 |
| High CIA impact        | +10 per dimension |

### Priority Thresholds

| Score | Priority |
| ----: | -------- |
|   80+ | HIGH     |
| 50–79 | MEDIUM   |
|   <50 | LOW      |

The scoring rules are transparent and reproducible.

## Confidence

ASTRA calculates confidence based on the availability of relevant assessment signals.

Unknown information is not fabricated.

If environmental or contextual information is unavailable, ASTRA keeps the information unknown rather than making assumptions.

## Human-in-the-Loop

ASTRA follows a human-in-the-loop approach.

The system generates an automated assessment, while the analyst can:

* Accept the assessment
* Modify/override the assessment
* Reject the assessment
* Add review notes

Analyst review information includes the decision, notes, and review timestamp.

## Project Structure

```text
ASTRA/
├── app/
│   ├── api/
│   ├── core/
│   ├── enrichment/
│   ├── models/
│   ├── reasoning/
│   └── utils/
├── config/
├── data/
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── components/
│   │   └── pages/
│   └── package.json
├── logs/
├── reports/
├── tests/
├── requirements.txt
└── README.md
```

## Running the Backend

```powershell
cd F:\ASTRA
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload
```

Backend health endpoint:

```text
http://127.0.0.1:8000/api/health
```

## Running the Frontend

Open another terminal:

```powershell
cd F:\ASTRA\frontend
npm run dev -- --host 127.0.0.1
```

## Production Build

```powershell
cd F:\ASTRA\frontend
npm run build
```

## Development Status

* [x] Canonical finding model
* [x] CVE / CWE / CVSS handling
* [x] NVD enrichment
* [x] EPSS enrichment
* [x] CISA KEV enrichment
* [x] CTI signal handling
* [x] Asset/environmental context
* [x] CIA impact reasoning
* [x] Rule-based ASTRA scoring
* [x] Explainable assessment reasons
* [x] Confidence calculation
* [x] SQLite persistence
* [x] Finding API
* [x] Analyst review backend
* [x] Analyst review frontend data model
* [x] Frontend production build
* [ ] Accept/Override GUI actions
* [ ] End-to-end analyst review testing
* [ ] Real VAPT/report import
* [ ] Dashboard refinement
* [ ] Security hardening
* [ ] Dissertation evaluation and evidence collection

## Design Goals

ASTRA is designed around:

* Explainability
* Transparency
* Human oversight
* Context-aware prioritisation
* Separation of technical severity and contextual priority
* Preservation of evidence
* Explicit uncertainty
* Reproducible reasoning

## Disclaimer

ASTRA is a research and development project intended to support security analysts. It does not replace human security judgement or organisational risk-management processes.
