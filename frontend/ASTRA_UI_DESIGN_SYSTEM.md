# ASTRA UI DESIGN SYSTEM

## Product
ASTRA
Adaptive Security Threat Reasoning and Assessment

## Product positioning
Enterprise vulnerability prioritisation and security decision platform.

## Design language
Professional security operations platform.
Clean, restrained, analytical, enterprise-grade.
Avoid "hacker", gaming, excessive neon, excessive glow, sci-fi terminology.

## Color system

Background:
#060A0F

Surface:
#0B1118

Elevated surface:
#111923

Border:
#1E2936

Primary:
#38BDF8

Secondary:
#818CF8

Success:
#34D399

Warning:
#FBBF24

Critical:
#FB7185

Primary text:
#E5E7EB

Secondary text:
#94A3B8

Muted text:
#64748B

## Color meaning

Cyan = ASTRA / primary intelligence
Purple = analysis / reasoning
Green = healthy / resolved
Amber = attention / uncertainty
Red = high priority / active threat
Gray = neutral information

Never use red simply for decoration.
Never make the entire interface cyan.
Never use gradients as the primary visual language.

## Navigation

Command Center
Findings
Assets
Threat Intelligence
Analysis
Decision Center
Reports
Engine Health

## Command Center language

Security Overview

What needs attention?

High Priority Findings
Findings requiring immediate review

Active Threat Signals
Findings with known exploitation or threat intelligence indicators

Exposed Assets
Internet-facing assets with security findings

Analyst Decisions
Findings awaiting human validation

Priority Queue
Findings currently requiring attention

ASTRA Recommendation
Priority recommended by ASTRA using technical, threat and environmental evidence

Evidence
Signals used to reach the recommendation

Why this priority?
Explanation of the factors influencing ASTRA's recommendation

Review Finding
Open Investigation

## Findings language

Vulnerability Findings
Review and investigate vulnerabilities identified through authorised security assessments.

Search vulnerabilities, assets or identifiers

Priority
All priorities
High
Medium
Low

Vulnerability
Asset
CVSS
EPSS
Threat Signals
ASTRA Priority
Confidence
Action

Investigate

## Investigation language

Vulnerability Investigation

Overview
Vulnerability
Threat Intelligence
Asset Context
Evidence
ASTRA Assessment
Analyst Decision

Technical Severity
Exploitation Likelihood
Known Exploitation
Threat Intelligence
Asset Criticality
Data Sensitivity
Internet Exposure
Confidentiality Impact
Integrity Impact
Availability Impact

ASTRA Recommendation

Why ASTRA recommends this priority

Evidence supporting this assessment

Confidence
Confidence reflects the completeness and quality of available assessment evidence.

Analyst Decision

Accept Recommendation
Change Priority
Reject Finding

Decision Reason

## Asset language

Asset Intelligence
Understand which systems are affected and why their business context matters.

Asset Criticality
Exposure
Data Sensitivity
Open Findings
High Priority Findings
Internet Exposure
Affected Services

## Threat Intelligence language

Threat Intelligence
Understand whether vulnerabilities have evidence of exploitation or active threat relevance.

Known Exploited Vulnerabilities
Exploitation Likelihood
Threat Intelligence
MITRE ATT&CK
Threat Activity
Last Updated

## Analysis language

Security Analysis
Compare technical severity, threat evidence and environmental context.

Technical Severity
Threat Evidence
Environmental Context
ASTRA Score
Confidence
Reasoning Factors
Data Quality
Missing Evidence
Stale Evidence
Conflicting Evidence

## Decision Center language

Decision Center
Review ASTRA recommendations and record analyst decisions.

Pending Review
Accepted
Modified
Rejected

Analyst Decision
Decision Reason
Decision History
Assessment Evidence

## Reports language

Security Reports
Generate clear reports for technical teams, management and audit purposes.

Assessment Summary
Priority Distribution
Threat Exposure
Affected Assets
Analyst Decisions
Remediation Status

## Engine Health language

Engine Health
Monitor ASTRA's reasoning and enrichment pipeline.

Reasoning Engine
Data Sources
Enrichment Status
Last Synchronisation
Source Availability
Data Quality

## Professional terminology rules

Use:
Finding
Asset
Exposure
Threat Signal
Evidence
Assessment
Recommendation
Priority
Confidence
Investigation
Remediation
Decision
Security Posture
Data Quality
Threat Intelligence
Environmental Context
Technical Severity

Avoid:
Threat Pressure
Decision Field
Cyber Radar
Security Pulse
Attack Score
Danger Meter
Hacker Mode
AI Magic
Threat Level unless referring to a defined threat level

## Writing style

Short.
Professional.
Clear.
Evidence-based.
No unnecessary jargon.

Prefer:
"Known exploitation detected"

Instead of:
"Threat pressure is elevated"

Prefer:
"Internet-facing production asset"

Instead of:
"High exposure surface"

Prefer:
"ASTRA recommends HIGH priority because the vulnerability is technically severe, known to be exploited, and affects a critical internet-facing asset."

Instead of:
"The decision engine detects significant threat pressure."

## Product principle

Every important metric should answer:

"What does this mean?"

Example:

CVSS 8.8
High technical severity

EPSS 0.15
15% estimated exploitation likelihood

KEV
Known exploitation evidence

Internet-facing
Direct external exposure

Asset criticality
High business/security importance

Confidence 100%
Assessment evidence is complete across available signals.

## Visual principles

Use:
- Dark enterprise interface
- Thin borders
- Dense but readable information
- Clear hierarchy
- Compact metadata
- Subtle hover states
- Small status indicators
- Strong whitespace
- Data visualisation where useful
- Consistent severity colors

Avoid:
- Excessive cards
- Excessive rounded containers
- Neon cyberpunk styling
- Huge glowing text
- Decorative animations
- Unnecessary gradients
- Emoji
- Random terminology
- Dashboard clutter

## Future browser extension

The same terminology and colors must work in:
1. Full web application
2. Browser extension popup
3. Vulnerability-page overlay
4. Investigation panel
5. API responses

ASTRA should feel like one product everywhere.
