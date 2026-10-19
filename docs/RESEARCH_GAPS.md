# Research behind ASTRA: the gaps and how ASTRA closes them

Five published works on deciding which vulnerabilities to fix first were
reviewed. Each one leaves a gap for teams working from a VAPT report. The
table shows the gap and what ASTRA does about it.

| # | Paper | What it found | The gap for VAPT reports | How ASTRA closes it |
|---|---|---|---|---|
| 1 | Allodi, L. & Massacci, F. (2014). *Comparing vulnerability severity and exploits using case-control studies.* ACM Transactions on Information and System Security 17(1). [doi:10.1145/2630069](https://doi.org/10.1145/2630069) | Fixing a vulnerability because its CVSS score is high is about as good as picking at random. Evidence of an exploit predicts real attacks far better. | VAPT reports still rank findings by severity. | ASTRA weights **exploitation evidence** most (CISA's known-exploited list, FIRST EPSS, exploitation shown in the test). Severity is one input, not the answer. |
| 2 | Jacobs, J., Romanosky, S., Edwards, B., Roytman, M. & Adjerid, I. (2021). *Exploit Prediction Scoring System (EPSS).* Digital Threats: Research and Practice 2(3). [arXiv:1908.04856](https://arxiv.org/abs/1908.04856) | A daily probability that a CVE will be exploited. | (a) Most VAPT findings (web and configuration issues) have **no CVE**, so no EPSS. (b) No business context. (c) The probability changes, so yesterday's decision can become wrong. | (a) ASTRA finds CVEs from software versions, and classifies the rest by weakness type (CWE). (b) Exposure and business impact are part of the score. (c) Daily re-checks flag decisions that are no longer safe. |
| 3 | Spring, J., Hatleback, E., Householder, A., Manion, A. & Shick, D. (2019, v2 2021). *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization (SSVC).* Carnegie Mellon SEI. [DTIC AD1088910](https://apps.dtic.mil/sti/html/tr/AD1088910/index.html); CISA (2022). *SSVC Guide.* [cisa.gov/ssvc](https://www.cisa.gov/ssvc) | Decide with clear outcomes (Track, Track*, Attend, Act) through four questions, not a number. CISA's guide says never answer "unknown": assume the most reasonable value. | SSVC is filled in **by hand** for each vulnerability, and once a value is assumed, **the assumption disappears** from the decision. | ASTRA answers the four SSVC questions **automatically** from each finding's evidence, uses CISA's exact decision table, marks every **assumed** answer, and shows **which answer would change the decision**. When SSVC and ASTRA's priority disagree, the finding is flagged for review. |
| 4 | Sheyner, O., Haines, J., Jha, S., Lippmann, R. & Wing, J. (2002). *Automated generation and analysis of attack graphs.* IEEE Symposium on Security and Privacy. [doi:10.1109/SECPRI.2002.1004377](https://doi.org/10.1109/SECPRI.2002.1004377) | Attack graphs show how weaknesses combine into an attack. | Building them needs a complete model of the network, which a VAPT report does not provide, so findings stay **isolated**. | ASTRA builds **attack chains** from the report's own findings on the same system (for example: find accounts, then get a password, then reuse the session), and names the cheapest step to break each chain. |
| 5 | Dissanayake, N., Jayatilaka, A., Zahedi, M. & Babar, M. A. (2022). *Software Security Patch Management: A Systematic Literature Review of Challenges, Approaches, Tools and Practices.* [arXiv:2012.00544](https://arxiv.org/abs/2012.00544) | 14 challenges in patch management. Most solutions cover one stage, and only 20.8% were rigorously evaluated in real settings. | Tools stop at ranking: no link from **priority to the actual work and its verification**, and **little evaluation**. | ASTRA turns findings into **actions** (one fix closes every finding with the same root cause), orders them, gives each a check that proves the fix, and a re-test order. It also **evaluates its own order** against "fix by severity" and "fix by CVSS", measuring risk with SSVC, not with ASTRA's own score. |

## An Indian source of exploitation evidence

All five papers rely on US or global sources (NVD, CISA KEV, FIRST EPSS).
ASTRA also reads the vulnerability notes of **CERT-In**, India's Computer
Emergency Response Team. Each note gives a severity rating, the CVEs it
covers and, when it applies, a statement that a CVE is being actively
exploited in the wild. ASTRA counts that statement as real-attack evidence,
exactly like a CISA KEV listing.

In the notes CERT-In published in 2026 (507 notes, 3,804 CVEs), 45 CVEs
were reported as actively exploited, and **8 of them (18%) were not on the
CISA KEV list**. The Indian source therefore adds evidence the US list does
not have. CERT-In publishes no data feed, so ASTRA reads the public note
pages slowly and keeps a local copy; only new notes are fetched afterwards.

## What the evaluation measures

For a set of findings, ASTRA compares three fix orders: its own, the
report's severity, and CVSS. All three fix the same actions; only the order
differs. Risk is counted with the SSVC decisions (Act 4, Attend 3, Track* 2,
Track 1), so the comparison does not favour ASTRA's scoring. Effort comes
from the type of each action (configuration change 1, upgrade 3, code
change 5).

Two numbers are reported:

- **Average risk still open while fixing** (the area under the burn-down
  curve, over effort). Lower is better.
- **Risk removed in the first quarter of the work.** Higher is better.

On a synthetic 120-finding report, ASTRA's order left 33% of the risk open
on average, against 41% when fixing by severity and 42% by CVSS. It removed
57% of the risk in the first quarter of the work, against 43%. On small
reports with few actions, the orders often tie. Real reports should be
measured the same way; the report's "How this plan was checked" section
does this automatically for every report.

## Limits

- Effort is estimated from the type of fix, not measured.
- SSVC's inputs are inferred from evidence. Where the evidence is missing,
  the assumption is shown, but it is still an assumption.
- Attack chains use fixed patterns of common weaknesses, not a full network
  model.
