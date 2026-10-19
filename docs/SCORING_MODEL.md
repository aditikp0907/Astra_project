# ASTRA Scoring Model 2.2

This document specifies how ASTRA calculates a priority for a vulnerability
finding, why each design choice was made, and how the model was evaluated.
The implementation is `app/reasoning/engine.py`; its behaviour is tested in
`tests/test_scoring_model.py`.

## 1. Purpose and scope

ASTRA ranks vulnerability findings for remediation. It combines technical
severity with exploitation evidence and organisational context, and explains
every result. It is decision support: an analyst reviews and owns the final
decision.

ASTRA's score is separate from CVSS. CVSS is an input and is never modified.

## 2. Model

Each finding is described by four factors, each normalised to the range 0–1.

| Factor | Weight | Evidence used | Default when unknown |
|---|---:|---|---:|
| Technical severity *S* | 0.30 | CVSS base score / 10; otherwise the report's severity rating | 0.50 |
| Exploitation likelihood *L* | 0.35 | CISA KEV, exploitation in the wild, EPSS, exploitation demonstrated in the test | 0.30 |
| Exposure *E* | 0.15 | Internet-facing (1.0) or internal (0.5) | 0.75 |
| Business impact *B* | 0.20 | Highest of criticality, data sensitivity, CIA impact | 0.60 |

```
ASTRA score = round(100 × (0.30·S + 0.35·L + 0.15·E + 0.20·B))
```

### 2.1 Exploitation likelihood

Exploitation evidence forms a hierarchy. The strongest available evidence
decides; pieces of evidence about the same thing are never added together.

1. Listed in CISA KEV, or exploitation observed in the wild → *L* = 1.0
2. Otherwise EPSS, in bands:

| EPSS probability | *L* |
|---|---:|
| ≥ 0.70 | 0.90 |
| 0.30–0.69 | 0.75 |
| 0.10–0.29 | 0.60 |
| 0.01–0.09 | 0.40 |
| < 0.01 | 0.20 |

   If the assessor exploited the finding during the test (a working proof
   of concept stated in the report), *L* is at least 0.75, the "high" EPSS
   band. This is evidence that the issue is exploitable on this asset, not
   that attackers are exploiting it, so it stays below KEV and does not
   trigger the KEV guardrail (section 2.4).
3. No EPSS, KEV or demonstration evidence → default 0.30.

Bands keep the explanation readable ("high exploitation likelihood"). The
evaluation found no measurable loss compared with using EPSS directly
(section 5).

### 2.1a Severity without a CVSS score

Most web-application findings (SQL injection, XSS, IDOR, misconfigurations)
have no CVE and often no CVSS score, only the report's rating. Model 2.0
gave all of them the neutral 0.5 default, so a *Critical* SQL injection and
a *Low* missing header scored the same. Model 2.1 uses the rating, at a
value inside the CVSS v3 range the rating stands for:

| Report severity | *S* | CVSS v3 range |
|---|---:|---|
| Critical | 0.95 | 9.0–10.0 |
| High | 0.80 | 7.0–8.9 |
| Medium | 0.55 | 4.0–6.9 |
| Low | 0.25 | 0.1–3.9 |
| Informational | 0.00 | 0.0 |

A CVSS score, when present, always takes precedence, and a CVSS v3 vector
without a score is converted with the FIRST formula
(`app/extraction/cvss.py`). A report rating counts as half-observed for
confidence, because it is coarser than a score and set by one assessor.

### 2.2 Business impact

Asset criticality, data sensitivity and the CIA impact ratings describe
overlapping consequences of compromise. Summing them would count the same
consequence several times, so *B* is the highest of the provided levels:

| Level | Value |
|---|---:|
| none | 0.1 |
| low | 0.3 |
| medium / moderate | 0.6 |
| high | 0.9 |
| critical | 1.0 |

### 2.3 Priority tiers

| Tier | Score |
|---|---|
| HIGH | ≥ 70 |
| MEDIUM | 57–69 |
| LOW | < 57 |

The MEDIUM threshold is anchored on an operational rule: without asset
context, a critical vulnerability (CVSS ≈ 9) with no exploitation evidence
should be MEDIUM, while a high-severity vulnerability with EPSS below 0.01
may be LOW. The resulting workload and coverage were checked on a
calibration snapshot (T0 = 2023-04-01) and then evaluated on a later,
held-out snapshot (T0 = 2024-01-01).

### 2.4 Policy guardrail

A vulnerability listed in CISA KEV, reported by CERT-In (India) as actively
exploited, or otherwise observed exploited in the wild, is at least HIGH. This follows CISA Binding Operational Directive 22-01, which
requires remediation of KEV-listed vulnerabilities. The guardrail is stated
in the reasons whenever it changes a result.

**Missing evidence never lowers a tester's rating (model 2.2).** When a
finding has no CVSS score and the report's severity is its only evidence,
the three context factors (exploitation, exposure, business impact) are
neutral defaults. Those defaults could otherwise turn a tester's *Critical*
into ASTRA *Medium*: absence of evidence treated as evidence of lower risk.
So while all three are unknown, a finding the report rated Critical or High
is at least HIGH (score 70), and one rated Medium at least MEDIUM (57).
ASTRA still raises findings on evidence, and lowers them below the
tester's rating as soon as real context exists, for example an internal,
low-criticality asset or a low EPSS. The rule is stated in the reasons.

### 2.5 Confidence

Confidence is the share of the model's weight that rests on observed
evidence rather than defaults:

```
confidence = 100 × Σ weight of factors with observed evidence
```

A report severity rating used in place of CVSS also counts as
half-observed. An EPSS score without a KEV check counts as half-observed for the likelihood
factor, because known exploitation was not ruled out. Findings below 50%
confidence are automatically marked for analyst review.

Confidence and priority are deliberately separate: a finding can be HIGH
priority with low confidence ("probably urgent, verify the context").

## 3. Design principles

| Principle | How the model applies it |
|---|---|
| CVSS is preserved | CVSS is read, never written. A test asserts this. |
| Unknown is not safe | Missing values use neutral defaults, not zero, are named in the reasons, and lower confidence. |
| No double counting | Exploitation evidence is a hierarchy; business impact takes the maximum. |
| Metadata is not risk | ATT&CK mappings, CTI flags and actor or campaign names do not change the score. |
| Invalid input is rejected | CVSS outside 0–10, EPSS outside 0–1 and unrecognised levels are ignored with a stated reason. |
| Reproducibility | Every assessment stores its factor breakdown and model version. |

## 4. Changes from model 1.x

Model 1.x summed points for each signal and scaled the totals. Measured
problems that motivated the redesign:

| Problem in 1.x | Example | 1.x result | 2.0 result |
|---|---|---|---|
| Unknown treated as zero risk | KEV-listed, CVSS 9.8, asset context unknown | LOW (40) | HIGH (88) |
| HIGH nearly unreachable | KEV, CVSS 9.8, internet-facing, high criticality, CIA unknown | MEDIUM (65) | HIGH (97) |
| Rare signals inflated the maximum | Only the theoretical maximum case reached HIGH | HIGH (80) | HIGH (98) |
| "critical" not recognised | Criticality "critical" | Below "high" | Above "high" |
| Metadata raised risk | Mapping an ATT&CK technique | +5 points | No change |
| Same evidence counted twice | KEV and EPSS each added up to 25 points | Double counted | Hierarchy |
| No input validation | CVSS 15, EPSS 3.0 | Scored as given | Ignored with reason |

**Model 2.2** adds the reported-severity floor in section 2.4. It only
applies to findings scored on the report's own rating, so the CVE-level
evaluation in section 5 is unchanged.

**Model 2.1** (report-derived evidence) adds the two report inputs in
sections 2.1 and 2.1a. Neither exists in public CVE data, so the CVE-level
evaluation in section 5 is unchanged; they affect only findings without a
CVSS score or with exploitation demonstrated in the test.

**CVEs matched from a product version.** When a report names a product
and version but no CVE ("Apache 2.4.49"), ASTRA asks NVD which CVEs affect
that exact version (CPE match) and scores the finding on the one with the
strongest exploitation evidence: CISA KEV first, then EPSS, then CVSS. This
applies only when the finding is about the software itself; a finding
about another weakness on the same server (default credentials, SQL
injection) keeps its subject, and the version's CVEs are reported as an
extra observation. Because installed packages sometimes carry security
fixes without a new version number, a version-matched CVE's severity and
exploitation evidence count as half-observed for confidence, and the
reasons ask the analyst to confirm the patch level.

**Weakness type and ATT&CK.** A CWE read from the finding's own words
("SQL injection" → CWE-89) and MITRE ATT&CK techniques are recorded for the
analyst but do not change the score (section 3: metadata is not risk).

Stored findings can be re-scored with the current model through
`POST /api/findings/reassess`; each change is recorded in the
prioritisation history.

## 5. Evaluation

Full method and results: `research/README.md` and
`research/results/evaluation_T0-2024-01-01.md`.

**Design.** Forward-looking prediction. On T0 = 2024-01-01, take every CVE
published 2017–2023 that was not yet in CISA KEV (132,118 CVEs), using CVSS
from NVD and the EPSS score published on T0. A CVE counts as exploited if
CISA added it to KEV after T0 (116 CVEs, 0.088%).

**Headline results** (coverage of later-exploited CVEs when the top 5% of
CVEs are remediated; 95% bootstrap CI):

| Ranking | Coverage @ 5% workload |
|---|---|
| CVSS only | 13.6% (10.0–17.5%) |
| EPSS only | 38.8% (30.2–47.4%) |
| ASTRA 2.0 | 39.7% (31.0–49.1%) |

- ASTRA catches about three times as many later-exploited CVEs as CVSS-only
  ranking at the same workload (+26.1 points, CI +17.8 to +34.5).
- Without asset context, ASTRA performs on par with EPSS alone (+0.9 points,
  CI −3.4 to +5.2). ASTRA's additional value is designed to come from
  organisational context, which public CVE data does not contain.
- Coverage is stable for severity weights between 0.13 and 0.33; the chosen
  0.30 lies inside this plateau. It drops when severity outweighs likelihood.
- As deployed tiers: HIGH + MEDIUM flags 28.1% of CVEs and catches 68.1% of
  later-exploited ones. A "CVSS ≥ 9" policy flags 14.9% and catches 36.2%;
  "CVSS ≥ 7" flags 56.7% and catches 90.5%.

## 6. Limitations

- KEV is a lower bound on exploitation; unlisted CVEs may also be exploited.
- The public-data evaluation cannot test the exposure and business-impact
  factors. Their weights and defaults are expert-set and should be validated
  with organisational data (for example, analyst decisions recorded in ASTRA).
- Defaults encode a judgement about unknowns. They are explicit and
  configurable in `engine.py`, but different organisations may choose
  different values.
- Thresholds were calibrated without asset context; with context, scores
  shift up or down by up to about 15 points.

## 7. References

- FIRST. *Common Vulnerability Scoring System v3.1: Specification Document.*
- Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., Roytman, M.
  *Exploit Prediction Scoring System (EPSS).* Digital Threats: Research and
  Practice, 2021.
- Jacobs, J., Romanosky, S., Adjerid, I., Baker, W. *Improving vulnerability
  remediation through better exploit prediction.* Journal of Cybersecurity,
  2020. (Coverage and efficiency metrics.)
- CISA. *Binding Operational Directive 22-01: Reducing the Significant Risk of
  Known Exploited Vulnerabilities*, 2021.
- Spring, J., Hatleback, E., Householder, A., Manion, A., Shick, D.
  *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability
  Categorization.* CMU/SEI, 2019.
- NIST. *SP 800-30 Rev. 1: Guide for Conducting Risk Assessments*, 2012.
