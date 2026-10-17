# ASTRA — Adaptive Security Threat Reasoning and Assessment

**Rule-based reasoning • Contextual prioritisation • Human-in-the-loop**

ASTRA is a rule-based cybersecurity assessment and vulnerability prioritisation platform designed to help security analysts move beyond technical vulnerability severity by considering threat, asset, environmental, and impact context.

## Overview

Traditional vulnerability management often relies heavily on technical severity scores such as CVSS. While CVSS provides an important standardised measure of vulnerability severity, it does not by itself represent the complete operational context of a vulnerability.

ASTRA combines technical vulnerability information with contextual security signals to support explainable and prioritised security decisions.

ASTRA follows a human-in-the-loop approach: the system provides evidence, reasoning, prioritisation, and confidence, while the security analyst remains responsible for the final decision.

## Key Objectives

- Preserve published CVSS scores as technical severity information.
- Incorporate threat intelligence and exploitation signals.
- Consider asset importance and environmental context.
- Consider CIA impact: Confidentiality, Integrity, and Availability.
- Provide explainable rule-based prioritisation.
- Keep unknown information explicitly unknown instead of fabricating values.
- Provide human analyst review and decision support.
- Maintain source and evidence information for provenance tracking.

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

Official-source enrichment is part of the next development phase.

## Project Structure

```text
ASTRA/
├── app/
│   ├── api/
│   ├── core/
│   ├── enrichment/
│   ├── reasoning/
│   ├── models/
│   └── utils/
├── data/
│   └── astra.db
├── frontend/
│   └── src/
├── tests/
├── reports/
├── logs/
├── config/
├── requirements.txt
└── README.md
```

## Running ASTRA

### Backend

```powershell
cd D:\Astra_project
& .\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload
```

Backend:

`http://localhost:8000`

### Frontend

```powershell
cd D:\Astra_project\frontend
npm run dev
```

Frontend:

`http://localhost:5173`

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

* Official-source vulnerability enrichment
* NVD/CVE data integration
* EPSS enrichment
* CISA KEV enrichment
* Source and evidence provenance
* VAPT report PDF import
* PDF finding extraction
* Finding normalisation
* Detection of missing contextual information
* Comparison with existing ASTRA data
* VAPT assessment/report generation
* Expanded automated testing
* Security testing of the ASTRA platform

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

* Core FastAPI backend
* SQLite data layer
* Structured vulnerability findings
* Rule-based reasoning engine
* Contextual prioritisation
* Human-in-the-loop review
* React-based frontend
* Command Center dashboard
* Findings interface
* Analysis interface
* Decision Center
* Reports interface
* Engine Health monitoring
* Backend health API
* Git version control

The project is under active development.

## Research Context

ASTRA is being developed as a cybersecurity research and engineering project focused on vulnerability prioritisation and contextual security assessment.

The primary research direction is to investigate how technical vulnerability severity can be combined with contextual security information to support more meaningful and explainable prioritisation decisions.

## Disclaimer

ASTRA is a research and decision-support platform. Its assessments should be reviewed by qualified security personnel and should not be treated as an automatic replacement for professional security analysis.

---

**ASTRA — Adaptive Security Threat Reasoning and Assessment**

Rule-based reasoning • Contextual prioritisation • Human-in-the-loop
