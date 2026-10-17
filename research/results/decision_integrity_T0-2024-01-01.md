# RQ6: Decision Integrity Evaluation

Generated 2026-10-17T13:52:17+00:00 by `research/evaluate_decision_integrity.py` (scoring model 2.0).

## Scenario

- On T0 = 2024-01-01, the organisation accepts or defers every CVE that ASTRA (no asset context) does not rate HIGH: **130,050** of 132,118 CVEs.
- **84** of these deferred CVEs were later added to CISA KEV; each is a risk decision invalidated by new evidence.
- Observation window: 2024-01-01 to 2026-10-16 (release of the KEV catalogue used). Listings not caught by then are censored at the window end.

## A. How long does an invalidated decision stand?

| Re-validation | Caught in window | Median days | Mean days | Total exposure-days (95% CI) |
|---|---:|---:|---:|---:|
| ASTRA (daily re-validation) | 84 / 84 | 1 | 1 | 84 (84–84) |
| Monthly review | 82 / 84 | 16 | 14.7 | 1,238 (1,094–1,390) |
| Quarterly review | 82 / 84 | 38.5 | 41.2 | 3,458 (2,968–3,940) |
| Six-monthly review | 79 / 84 | 99 | 91.5 | 7,685 (6,714–8,636) |
| Annual review | 68 / 84 | 188.5 | 188 | 15,789 (13,754–17,838) |
| No re-validation | 0 / 84 | 617 | 582.7 | 48,946 (43,534–53,981) |

Exposure-days: the sum, over invalidated decisions, of days between the KEV listing and the decision being returned to an analyst.

| ASTRA compared with | Exposure-days avoided | Share avoided (95% CI) |
|---|---:|---:|
| Monthly review | 1,154 | 93.2% (92.2%–94.0%) |
| Quarterly review | 3,374 | 97.6% (97.2%–97.9%) |
| Six-monthly review | 7,601 | 98.9% (98.8%–99.0%) |
| Annual review | 15,705 | 99.5% (99.4%–99.5%) |
| No re-validation | 48,862 | 99.8% (99.8%–99.8%) |

**Robustness, different deferral policy.** If the organisation instead defers every CVE with CVSS below 9.0 (112,452 CVEs, 74 later KEV-listed), ASTRA avoids 97.6% of exposure-days compared with quarterly review and 99.5% compared with annual review. The result does not depend on which policy produced the decisions.

## B. Early warning from rising priority

EPSS snapshots: first day of each month, 33 months after T0. A deferred decision is flagged when its ASTRA tier rises above its T0 tier before any KEV listing.

| Measure | Value |
|---|---:|
| Invalidated decisions flagged before the KEV listing | 25 / 84 (29.8%) |
| Median lead time before KEV listing | 251 days |
| Lead time interquartile range | 105.5–402.5 days |
| Decisions flagged in total (review burden) | 31,847 (24.49% of deferred) |
| Flags per month | 965.1 |
| Precision of a flag (later KEV-listed) | 0.08% |
| Base rate among deferred decisions | 0.065% |
| Lift over base rate | 1.2× |

Flags in the months around the EPSS v4 release (2025-03-17): 9,839. A model change re-scores many CVEs at once; part of the burden is that one-off shift rather than new threat activity.

## C. Which trigger should re-open a decision?

Each rule is applied to the same deferred decisions and monthly EPSS snapshots. Recall: invalidated decisions flagged before their KEV listing. Burden: decisions flagged in total. Precision: flagged decisions later KEV-listed.

| Trigger | Recall | Median lead | Flags / month | Precision | Lift |
|---|---:|---:|---:|---:|---:|
| Tier rises above the tier at decision time (ASTRA 2.0 as built) | 25 / 84 (29.8%) | 251 d | 965.1 | 0.08% | 1.2× |
| Tier rises to HIGH | 15 / 84 (17.9%) | 251 d | 186.3 | 0.24% | 3.8× |
| Tier is HIGH in two consecutive monthly snapshots | 14 / 84 (16.7%) | 223.0 d | 175.3 | 0.24% | 3.7× |
| EPSS reaches 0.70 or more (raw EPSS, no ASTRA tier) | 6 / 84 (7.1%) | 222.0 d | 43.0 | 0.42% | 6.5× |

Any tier rise, the rule ASTRA was first built with, flags almost a quarter of all deferred decisions at barely better than chance; most flags are EPSS drift and EPSS model changes. Requiring a rise **to HIGH** cuts the burden about fivefold and triples precision, while still warning months before CISA lists the CVE. ASTRA's decision integrity uses that rule. Raw EPSS ≥ 0.70 is more precise still but misses most invalidated decisions.

## Interpretation

- Part A measures the mechanism ASTRA implements: decision integrity returns an invalidated decision to the analyst after the next daily refresh, where periodic exception reviews leave it standing until the next review. It does not depend on ASTRA's scoring weights.
- Part B measures whether ASTRA's priority-rise trigger gives warning before CISA lists a CVE, and at what cost in analyst reviews. Flags are a prompt to re-review, never an automatic change of the decision.

## Threats to validity

- KEV is a lower bound on exploitation; decisions invalidated by unlisted exploitation are not counted.
- ASTRA's 1-day latency assumes the scheduled refresh runs and an analyst acts on the flag; it is the time to return the decision, not the time to remediate.
- Periodic reviews are modelled as perfect: every invalidated decision is caught at the next review. Real reviews are often less thorough, so the comparison favours the baselines.
- Monthly EPSS snapshots make Part B lead times conservative; EPSS model changes (v4, 2025-03-17) add one-off flags.
- No asset context at CVE level: the T0 tiers use the model's defaults for exposure and business impact.
