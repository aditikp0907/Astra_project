# ASTRA Research

This folder contains everything needed to reproduce ASTRA's evaluation from
public data. The scoring model itself is specified in
[docs/SCORING_MODEL.md](../docs/SCORING_MODEL.md).

## Research questions

1. **RQ1.** At a fixed remediation workload, does ASTRA prioritise
   vulnerabilities that are later exploited better than CVSS-only ranking?
2. **RQ2.** How does ASTRA compare with EPSS alone when no asset context is
   available?
3. **RQ3.** How sensitive are the results to the model's weights and to the
   banding of EPSS?
4. **RQ4.** What workload and coverage do ASTRA's priority tiers produce
   compared with common CVSS threshold policies?
5. **RQ5.** How often does later evidence invalidate a priority set at a
   single point in time? This motivates continuous reassessment and decision
   integrity (see the main README).
6. **RQ6.** Does continuous re-validation shorten how long an invalidated
   risk decision stands, compared with periodic exception reviews? Which
   trigger should re-open a decision, given the analyst review burden?

## Method

**Forward-looking design.** Evaluating with current EPSS scores would leak
hindsight, because EPSS rises once exploitation is observed. Instead, all
features are frozen at a snapshot date T0 and the outcome is observed later.

| | Calibration set | Evaluation set |
|---|---|---|
| Snapshot T0 | 2023-04-01 | 2024-01-01 |
| CVEs published | 2017–2022 | 2017–2023 |
| Excluded | Already in KEV at T0 | Already in KEV at T0 |
| CVEs | 106,737 | 132,118 |
| Later added to KEV | 109 (0.102%) | 116 (0.088%) |

- **Features:** NVD CVSS base score (v3.1, else v3.0, else v4.0) and the EPSS
  probability published on T0.
- **Outcome:** the CVE was added to the CISA KEV catalogue after T0.
- **ASTRA input:** CVSS, EPSS and `kev_listed = False` (true at T0 by
  construction). Asset context does not exist at CVE level, so exposure and
  business impact take their defaults for every CVE.
- **Metrics:** coverage (recall), efficiency (precision) and workload, as in
  Jacobs et al. Equal-workload comparisons rank all CVEs and remediate the
  top X%; tied scores are handled as the expected value under random
  tie-breaking.
- **Uncertainty:** 2,000-sample percentile bootstrap over the exploited CVEs,
  with paired bootstrap for differences. Seed fixed for reproducibility.
- **Calibration:** tier thresholds were chosen on the calibration set and
  reported on the evaluation set only.

## Reproduce

From the project root, with the virtual environment active:

```powershell
# 1. Download sources (~95 MB, cached in research/data/raw/) and build datasets
python research/build_dataset.py --t0 2023-04-01 --start 2017 --end 2022
python research/build_dataset.py --t0 2024-01-01 --start 2017 --end 2023

# 2. Inspect threshold trade-offs on the calibration set
python research/calibrate_thresholds.py

# 3. Run the evaluation (writes research/results/)
python research/evaluate.py

# 4. Decision integrity (RQ6); downloads monthly EPSS files once (~60 MB)
python research/evaluate_decision_integrity.py
```

Or run all steps with `.stra.ps1 research`.

The processed datasets (`research/data/*.csv.gz`) and their manifests, with
SHA-256 checksums of every source file, are committed, so step 3 can be run
without downloading. Rebuilding from sources later downloads the *current*
KEV catalogue, so the number of positives may grow over time; the committed
datasets are the reference.

## Results

See [results/evaluation_T0-2024-01-01.md](results/evaluation_T0-2024-01-01.md).
Summary:

- **RQ1:** at 5% workload ASTRA covers 39.7% of later-exploited CVEs versus
  13.6% for CVSS-only (+26.1 points, 95% CI +17.8 to +34.5).
- **RQ2:** without asset context ASTRA is on par with EPSS alone (+0.9 points,
  CI −3.4 to +5.2).
- **RQ3:** coverage is flat for severity weights 0.13–0.33 (model uses 0.30);
  banded and continuous EPSS perform the same (+0.2 points, CI −4.3 to +5.0).
- **RQ4:** HIGH + MEDIUM flags 28.1% of CVEs and catches 68.1% of
  later-exploited ones; "CVSS ≥ 9" flags 14.9% and catches 36.2%.
- **RQ5:** 84 of the 116 later-exploited CVEs (72%) were below HIGH at T0
  (47 MEDIUM, 37 LOW; tier table in the results file). A one-time
  assessment would have left them below HIGH, and any risk acceptance or
  deferral made on them would have stood unchallenged once they were added
  to KEV. ASTRA's KEV floor lifts each of them to HIGH when the refresh sees
  the listing, and decision integrity returns their open risk decisions to
  the analyst.

### RQ6: decision integrity

Full results: [results/decision_integrity_T0-2024-01-01.md](results/decision_integrity_T0-2024-01-01.md).

**Design.** On T0 the organisation accepts or defers every CVE ASTRA does not
rate HIGH (130,050 CVEs). 84 of them were later added to CISA KEV: decisions
invalidated by new evidence. For each, the time until the decision is
returned to an analyst is compared under ASTRA's daily re-validation,
periodic reviews (monthly to annual) and no re-validation, up to the release
of the KEV catalogue used (2026-10-16). Part B adds monthly EPSS snapshots to
test whether a rising ASTRA priority warns before CISA lists the CVE, and at
what review burden.

- **Exposure:** under annual review an invalidated decision stood a median
  of 188 days after the KEV listing (15,789 exposure-days in total); ASTRA
  avoids 99.5% of that (97.6% compared with quarterly review). The result is
  the same when decisions come from a "defer CVSS < 9" policy.
- **Trigger design:** re-opening a decision on *any* priority rise flagged
  ~965 decisions a month at 1.2× the base rate, mostly EPSS drift and EPSS
  model releases. A rise **to HIGH** cut flags about fivefold (186/month),
  tripled precision (3.8× lift), and caught 15 of 84 invalidated decisions a
  median 251 days before the KEV listing. ASTRA uses that rule.
- Part A follows from the mechanism (daily versus periodic checking); its
  contribution is quantifying the exposure that common review cycles leave.
  Part B is the empirical test, and it changed the product.

## Threats to validity

- **Construct:** KEV under-counts exploitation, so coverage is measured
  against a conservative subset of exploited CVEs.
- **Internal:** CVSS values come from current NVD records and may differ from
  values at T0.
- **External:** results cover public CVE data only. ASTRA's exposure and
  business-impact factors, and VAPT findings without CVEs, are not tested
  here.
- **Statistical:** about 110 positives per set; confidence intervals are wide
  and overlapping intervals should not be read as differences.

## Next steps

- Evaluate the context factors with organisational data: the analyst
  decisions (accept, modify, reject) that ASTRA records are a natural ground
  truth for whether ASTRA's priorities match expert judgement.
- Repeat the evaluation at several snapshot dates to test stability over time.
- Compare against an SSVC decision-tree baseline.
- Agreement study: compare ASTRA's priorities with the analyst priorities
  recorded in reviews (stored as `analyst_review` history events).
- Re-run RQ6 at several T0 dates, and with daily EPSS for exact lead times.
