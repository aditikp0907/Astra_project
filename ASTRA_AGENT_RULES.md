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

Completed:
- vulnerability models
- ASTRA reasoning engine
- NVD enrichment
- EPSS enrichment
- KEV enrichment
- intelligence record model
- standardized error model
- VAPT finding model
- VAPT field normalization
- VAPT validation
- frontend findings/dashboard/investigation views

Current next area:
VAPT report ingestion.

Planned ingestion order:
1. JSON
2. CSV
3. PDF text extraction
4. OCR fallback for scanned PDFs

Future:
- intelligence cache
- provenance/history
- conflict handling
- persistence
- dynamic reassessment
- browser extension
