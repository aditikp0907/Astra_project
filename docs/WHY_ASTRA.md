# Why ASTRA is not another VAPT report

A VAPT report answers one question: **what is wrong?** It lists findings one by
one, each with a severity, the affected host and a recommendation. That is the
input to ASTRA, not its output.

ASTRA answers the questions a team has *after* reading the report, which no VAPT
report answers:

| Question | What a VAPT report gives | What ASTRA gives |
|---|---|---|
| **What do we do first?** | Findings sorted by severity | A few **actions** in order. Findings with one root cause are fixed by one piece of work. The order is set by urgency, then by risk removed per unit of effort. A **burn-down** shows the risk left after each action. |
| **How do the findings combine?** | Each finding on its own page | **Attack chains**: how findings on the same system are used together (user enumeration → weak password → reusable session = account takeover), and the cheapest place to break each chain. |
| **What should we check before acting?** | Nothing | **Verify first**: ASTRA re-scores every finding with each unknown fact set to its best and worst case. The facts that change priorities become questions. For example: "If this server is internal only, 11 findings become Low." |
| **In which order do we re-test?** | A list of test cases with PASS/FAIL | A **re-test order** that follows the fix order, with the exact command that proves each fix. |
| **Is it still true next month?** | A snapshot | **Continuous reassessment** against NIST NVD, FIRST EPSS and CISA KEV, with stale risk decisions flagged (decision integrity). |
| **Did version 1.5 fix what 1.0 had?** | A new, separate report | **Software journey**: new, still open, likely fixed and returned findings across versions, builds and SDLC stages. |

## What ASTRA does not do

It does not replace the testers. Every value the report states is kept as given.
A tester's rating is never lowered for lack of evidence; ASTRA lowers a
finding only on evidence (an internal asset, low criticality, a low EPSS).
Every value ASTRA adds names its source.
