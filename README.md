Yep bro 😭 — you want \*\*only the README content\*\*, clean, so you can copy-paste it into `README.md`.



````markdown

\# ASTRA — Adaptive Security Threat Reasoning and Assessment



\*\*Rule-based reasoning • Contextual prioritisation • Human-in-the-loop\*\*



ASTRA is a rule-based cybersecurity assessment and vulnerability prioritisation platform designed to help security analysts move beyond technical vulnerability severity by considering threat, asset, environmental, and impact context.



\## Overview



Traditional vulnerability management often relies heavily on technical severity scores such as CVSS. While CVSS provides an important standardised measure of vulnerability severity, it does not by itself represent the complete operational context of a vulnerability.



ASTRA combines technical vulnerability information with contextual security signals to support explainable and prioritised security decisions.



ASTRA follows a human-in-the-loop approach: the system provides evidence, reasoning, prioritisation, and confidence, while the security analyst remains responsible for the final decision.



\## Key Objectives



\- Preserve published CVSS scores as technical severity information.

\- Incorporate threat intelligence and exploitation signals.

\- Consider asset importance and environmental context.

\- Consider CIA impact: Confidentiality, Integrity, and Availability.

\- Provide explainable rule-based prioritisation.

\- Keep unknown information explicitly unknown instead of fabricating values.

\- Provide human analyst review and decision support.

\- Maintain source and evidence information for provenance tracking.



\## Core Features



\### Vulnerability Assessment



ASTRA can represent security findings using structured information such as:



\- Finding ID

\- Vulnerability information

\- CVE

\- CWE

\- CVSS

\- Asset information

\- Threat information

\- Impact information

\- Source information

\- Extraction confidence

\- Analyst review requirements



\### Contextual Prioritisation



ASTRA evaluates multiple security signals rather than relying only on CVSS.



Example signals include:



\- Technical severity

\- Exploitation likelihood

\- Internet exposure

\- Asset criticality

\- Business/security importance

\- Sensitive data exposure

\- CIA impact



The resulting ASTRA priority is a contextual assessment and does not modify the original CVSS score.



\### Explainable Reasoning



Each assessment can provide reasoning such as:



\- Critical technical severity

\- High exploitation likelihood

\- Internet-facing asset

\- High asset criticality

\- Sensitive information associated with the asset



This allows an analyst to understand why a finding received its priority.



\### Human-in-the-Loop



ASTRA is designed to support analysts rather than replace them.



Findings can be reviewed and the analyst can make the final decision based on the available evidence and organisational context.



\## Architecture



```text

Security Findings

&#x20;      |

&#x20;      v

+---------------------+

| Finding Normalizer  |

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| Vulnerability Data  |

| CVE / CWE / CVSS    |

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| Threat Signals      |

| EPSS / KEV / etc.   |

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| Asset \& Environment |

| Context             |

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| Rule-Based          |

| Reasoning Engine    |

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| ASTRA Prioritisation|

+---------------------+

&#x20;      |

&#x20;      v

+---------------------+

| Analyst Review      |

+---------------------+

&#x20;      |

&#x20;      v

Security Decision

````



\## Technology Stack



\### Backend



\* Python

\* FastAPI

\* Pydantic

\* SQLite

\* Uvicorn



\### Frontend



\* React

\* TypeScript

\* Vite

\* Tailwind CSS

\* Lucide React



\### Security Data



ASTRA is designed to work with structured vulnerability and threat intelligence information including:



\* CVE

\* CVSS

\* CWE

\* EPSS

\* CISA Known Exploited Vulnerabilities (KEV)

\* Asset and environmental context



Official-source enrichment is part of the next development phase.



\## Project Structure



```text

ASTRA/

│

├── app/

│   ├── api/

│   ├── core/

│   ├── enrichment/

│   ├── reasoning/

│   ├── models/

│   └── utils/

│

├── data/

│   └── astra.db

│

├── frontend/

│   └── src/

│       ├── components/

│       ├── pages/

│       └── ...

│

├── tests/

├── reports/

├── logs/

├── config/

│

├── requirements.txt

└── README.md

```



\## Running ASTRA



\### Backend



Open PowerShell:



```powershell

cd F:\\ASTRA

\& .\\.venv\\Scripts\\Activate.ps1

python -m uvicorn app.main:app --reload

```



The backend runs at:



```text

http://localhost:8000

```



\### Frontend



Open another PowerShell window:



```powershell

cd F:\\ASTRA\\frontend

npm run dev

```



The frontend normally runs at:



```text

http://localhost:5173

```



\## Health Check



ASTRA provides a backend health endpoint:



```text

GET /api/health

```



Example response:



```json

{

&#x20; "status": "healthy",

&#x20; "service": "ASTRA",

&#x20; "pipeline": "canonical"

}

```



The frontend also provides an \*\*Engine Health\*\* page for checking the status of the ASTRA service and assessment pipeline.



\## Current Reasoning Model



ASTRA currently follows a transparent rule-based reasoning approach.



The system does not alter the published CVSS score.



Instead:



```text

CVSS

&#x20; +

Threat Signals

&#x20; +

Asset Context

&#x20; +

Environmental Context

&#x20; +

CIA Impact

&#x20; +

Other Available Evidence

&#x20; =

ASTRA Contextual Prioritisation

```



If required information is unavailable, ASTRA represents that information as unknown rather than assuming a value.



\## Design Principles



\### 1. CVSS Preservation



CVSS is treated as a standardised technical severity measure. ASTRA does not modify the published CVSS score.



\### 2. Context Matters



A vulnerability with the same technical severity may require different operational attention depending on the affected asset, exposure, threat activity, and impact.



\### 3. Explainability



The reasoning behind an assessment should be understandable to a security analyst.



\### 4. Human Oversight



Automated reasoning provides decision support. Final security decisions remain with the analyst.



\### 5. No Fabricated Context



Missing information is represented as unknown. ASTRA should not invent asset, threat, or impact values.



\### 6. Evidence and Provenance



Security information should retain its source so that assessments can be traced back to supporting evidence.



\## Planned Development



The next development phase includes:



\* Official-source vulnerability enrichment

\* NVD/CVE data integration

\* EPSS enrichment

\* CISA KEV enrichment

\* Source and evidence provenance

\* VAPT report PDF import

\* PDF finding extraction

\* Finding normalisation

\* Detection of missing contextual information

\* Comparison with existing ASTRA data

\* VAPT assessment/report generation

\* Expanded automated testing

\* Security testing of the ASTRA platform



\### Planned VAPT Workflow



```text

VAPT PDF

&#x20;  |

&#x20;  v

PDF Extraction

&#x20;  |

&#x20;  v

Finding Normalisation

&#x20;  |

&#x20;  v

Existing ASTRA Data

&#x20;  |

&#x20;  v

Gap Detection

&#x20;  |

&#x20;  +-------------------+

&#x20;  |                   |

Known Information   Missing Information

&#x20;                      |

&#x20;                      v

&#x20;               Official Enrichment

&#x20;                      |

&#x20;                      v

&#x20;                Evidence Store

&#x20;                      |

&#x20;                      v

&#x20;               Rule-Based Engine

&#x20;                      |

&#x20;                      v

&#x20;             ASTRA Prioritisation

&#x20;                      |

&#x20;                      v

&#x20;                 Analyst Review

&#x20;                      |

&#x20;                      v

&#x20;                  VAPT Report

```



\## Project Status



ASTRA currently includes:



\* Core FastAPI backend

\* SQLite data layer

\* Structured vulnerability findings

\* Rule-based reasoning engine

\* Contextual prioritisation

\* Human-in-the-loop review

\* React-based frontend

\* Command Center dashboard

\* Findings interface

\* Analysis interface

\* Decision Center

\* Reports interface

\* Engine Health monitoring

\* Backend health API

\* Git version control



The project is under active development.



\## Research Context



ASTRA is being developed as a cybersecurity research and engineering project focused on vulnerability prioritisation and contextual security assessment.



The primary research direction is to investigate how technical vulnerability severity can be combined with contextual security information to support more meaningful and explainable prioritisation decisions.



\## Disclaimer



ASTRA is a research and decision-support platform. Its assessments should be reviewed by qualified security personnel and should not be treated as an automatic replacement for professional security analysis.



\---



\*\*ASTRA — Adaptive Security Threat Reasoning and Assessment\*\*



Rule-based reasoning • Contextual prioritisation • Human-in-the-loop



```

```



