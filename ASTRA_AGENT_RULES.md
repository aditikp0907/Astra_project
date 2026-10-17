# ASTRA Development Agent

## Project

ASTRA = Adaptive Security Threat Reasoning and Assessment.

ASTRA is a vulnerability prioritisation and security assessment platform.

It combines:
- VAPT findings
- CVE/CWE information
- CVSS technical severity
- EPSS exploitation likelihood
- CISA KEV information
- CTI context
- Asset context
- CIA impact
- Human analyst review

ASTRA does NOT replace CVSS and must never modify the official CVSS score.

## Core Principles

1. Never invent security intelligence.
2. Never fabricate CVE, CWE, CVSS, EPSS, KEV or CTI data.
3. Preserve unknown information as unknown.
4. Preserve source provenance.
5. External-source failures must not crash ASTRA.
6. Confidence and priority are separate concepts.
7. ASTRA's score is separate from CVSS.
8. Keep reasoning transparent and explainable.
9. Keep the analyst in the human-in-the-loop.
10. Every new feature should have tests.
11. Prefer small, maintainable changes.
12. Do not duplicate business logic between frontend and backend.

## Architecture

Backend:
Python + FastAPI + Pydantic

Frontend:
React + TypeScript + Vite + Tailwind

Backend flow:

VAPT Report
    ↓
Ingestion
    ↓
Normalization
    ↓
Validation
    ↓
Enrichment
    ↓
Reasoning
    ↓
Assessment
    ↓
Human Review

## Development Rules

Before changing code:
- inspect the existing implementation
- understand the current data flow
- avoid unnecessary rewrites

After changing code:
- run relevant tests
- verify imports
- report what changed
- report what was tested
- identify remaining limitations

Never silently change architecture.

## Current Progress

Built: canonical finding model, scoring model 2.0, NVD/EPSS/KEV enrichment
with provenance, VAPT PDF ingestion (rule-based and AI-assisted), SQLite
persistence with migrations, scheduled intelligence refresh, decision
integrity, risk register audit, alerts, asset inventory, finding lifecycle
and analyst priority review, demo environment, research evaluation RQ1-RQ6,
workflow-first React interface.

Next areas: asset inventory import (CMDB/cloud), analyst agreement study,
multi-analyst authentication, PDF export of the remediation plan.
