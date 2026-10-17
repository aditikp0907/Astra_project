# ASTRA Evaluation Results

Generated 2026-10-17T10:37:06+00:00 by `research/evaluate.py` (scoring model 2.0).

## Dataset

- 132,118 CVEs published 2017–2023, not in CISA KEV at T0 = 2024-01-01
- 116 were added to KEV after T0 (prevalence 0.088%)
- Features: NVD CVSS base score, EPSS as published on T0
- No asset context exists at CVE level, so ASTRA's exposure and business-impact factors take their default values for every CVE. This evaluates the vulnerability-intrinsic part of the model only.

## Policies as deployed

| Policy | Workload | Coverage | Efficiency | Exploited caught |
|---|---:|---:|---:|---:|
| CVSS >= 7.0 | 56.7% | 90.5% | 0.1% | 105 / 116 |
| CVSS >= 9.0 | 14.9% | 36.2% | 0.2% | 42 / 116 |
| EPSS >= 0.10 | 2.0% | 30.2% | 1.3% | 35 / 116 |
| ASTRA HIGH | 1.6% | 27.6% | 1.5% | 32 / 116 |
| ASTRA HIGH or MEDIUM | 28.1% | 68.1% | 0.2% | 79 / 116 |

## Coverage at equal workload

Share of later-exploited CVEs caught when only the top X% of CVEs can be remediated (95% bootstrap CI).

| Ranking | 1% | 2% | 5% | 10% | 20% |
|---|---:|---:|---:|---:|---:|
| CVSS only | 3.2% (1.3%–5.8%) | 5.8% (3.8%–8.6%) | 13.6% (10.0%–17.5%) | 26.6% (20.4%–33.4%) | 42.9% (34.8%–51.1%) |
| EPSS only | 21.6% (14.7%–29.3%) | 30.2% (21.6%–38.8%) | 38.8% (30.2%–47.4%) | 51.7% (42.2%–61.2%) | 62.9% (53.4%–71.6%) |
| ASTRA (model 2.0) | 20.0% (13.1%–27.7%) | 29.0% (21.2%–37.5%) | 39.7% (31.0%–49.1%) | 47.6% (38.9%–56.2%) | 59.5% (50.7%–68.1%) |
| ASTRA, continuous EPSS (ablation) | 20.7% (13.8%–28.4%) | 31.9% (24.1%–40.5%) | 39.8% (31.2%–48.8%) | 46.1% (37.1%–55.0%) | 57.3% (47.8%–66.1%) |
| ASTRA without EPSS (ablation) | 3.2% (1.3%–5.9%) | 5.8% (3.6%–8.7%) | 13.6% (10.3%–17.4%) | 26.6% (20.2%–33.5%) | 42.9% (34.3%–51.1%) |

## Paired comparisons at 5% workload

| Comparison | Coverage difference | 95% CI |
|---|---:|---:|
| ASTRA vs CVSS only | +26.1 pts | +17.8 to +34.5 |
| ASTRA vs EPSS only | +0.9 pts | -3.4 to +5.2 |
| Continuous vs banded EPSS in ASTRA | +0.2 pts | -4.3 to +5.0 |

## Sensitivity: severity vs likelihood weight

Exposure and business-impact weights fixed; the remaining 0.65 is split between technical severity and exploitation likelihood.

| Severity weight | Likelihood weight | Coverage @5% |
|---:|---:|---:|
| 0.13 | 0.52 | 39.5% |
| 0.20 | 0.46 | 39.5% |
| 0.26 | 0.39 | 39.6% |
| 0.30 | 0.35 | 39.6% |
| 0.33 | 0.33 | 39.7% |
| 0.39 | 0.26 | 37.9% |
| 0.46 | 0.20 | 35.1% |
| 0.52 | 0.13 | 27.2% |

## ASTRA tier distribution (no asset context)

| Tier | Share of CVEs | Exploited in tier |
|---|---:|---:|
| HIGH | 1.6% | 32 |
| MEDIUM | 26.5% | 47 |
| LOW | 71.9% | 37 |

## Limitations

- KEV is a lower bound on exploitation: unlisted CVEs may also be exploited.
- CVSS comes from current NVD records; scores can change after T0.
- EPSS was model v3 at T0; later EPSS versions may rank differently.
- With few positives, confidence intervals are wide; differences inside overlapping intervals should not be over-interpreted.
- Asset-context factors are not evaluated here; they require organisation-specific data.
