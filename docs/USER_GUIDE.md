# ASTRA User Guide

A step-by-step walkthrough of ASTRA, from installing it to handing a finished report to a client. No security background beyond the basics is assumed; unfamiliar terms are explained in the [README](../README.md#words-you-will-see).

**The idea in one line:** bring findings in → understand them → decide what to do → act and report. The sidebar follows the same order: **Bring in**, **Understand**, **Decide**, **Act**.

---

## Part 1 — Install and start

### Step 1. Install (only the first time)

1. Open **PowerShell**.
2. Go to the project folder: `cd D:\Astra_project`
3. Run `.\astra.ps1 setup`. This installs everything ASTRA needs and takes a few minutes.

### Step 2. Start ASTRA

1. Run `.\astra.ps1 start`.
2. Wait for both lines to show **[ok]**. Your browser opens at **http://localhost:5173**.
3. To stop ASTRA later, run `.\astra.ps1 stop`.

> If PowerShell says scripts are blocked, run
> `powershell -ExecutionPolicy Bypass -File .\astra.ps1 start`

### Step 3. Take the tour

The first time you open ASTRA, a **guided tour** appears. Click **Next** to walk through every page, or **Skip**. You can reopen it any time with **Guide** in the top bar.

### Step 4. Get to know the screen

- **Left sidebar:** every page, grouped by stage. Numbers next to a page show how many items need you.
- **Top bar:**
  - **Search (Ctrl + K):** jump to any page, finding, CVE or asset by typing.
  - **Ask ASTRA:** ask questions such as "what should I fix first?".
  - **Guide:** reopens the tour.
  - **Bell:** alerts, e.g. a vulnerability that has just started being exploited.
  - **Dark / Light:** switches the theme.
- **Bottom-left box:** shows whether the engine is online and which scoring model is in use.

> **Just exploring?** On the empty **Command Center**, click **Load the demo environment**. It loads a fictional hospital with real vulnerabilities, assets and past decisions, and fetches live threat data, so every page has something to show. To remove it later, run this in PowerShell while ASTRA is running: `Invoke-RestMethod -Method Delete http://127.0.0.1:8000/api/demo`

### Using an online ASTRA instead

If someone has put ASTRA online for you (see the [Deployment Guide](DEPLOYMENT.md)), skip Steps 1 and 2:

1. Open the link you were given, e.g. `https://astra-yourname.vercel.app`. If it says **Connecting to ASTRA…**, wait up to a minute while the free server wakes up.
2. **Sign in** with the username and password your admin gave you.
3. Click your name (top right) → **Change password** to choose your own password.
4. Your **role** decides what you can do:
   - **Analyst:** everything in this guide.
   - **Viewer:** read only.
   - **Admin:** also manages users, under your name → **Manage users**.
5. "Uploaded by" and "Entered by" are filled from your account.
6. Online, ASTRA reads **typed PDFs only**; scanned PDFs need ASTRA on your own computer.
7. Click your name → **Sign out** when you are done on a shared computer.

---

## Part 2 — Bring findings in

### Step 5. Upload a VAPT report

Sidebar → **Add Findings** → **VAPT report** tab.

1. **Fill in the report details:**
   - **Organisation** *(required)*: whose systems were tested, e.g. "Contoso Retail". Names you used before are suggested as you type.
   - **Engagement**: the name of this test, e.g. "External VAPT Q4 2026".
   - **Uploaded by** *(required)*: your name.
   - **Testing firm**: who carried out the test.
   - **Test date**: when the test took place.

   Your name, organisation and testing firm are remembered for next time.
2. **Add the file:** drag it into the dashed box, or click the box to choose it. Typed and scanned PDFs both work, and so do the files scanners save: Nessus `.nessus`, OpenVAS/Greenbone XML, Burp Suite XML, OWASP ZAP XML/JSON, Nuclei JSON, Nmap XML and Qualys-style CSV. A scanner file is the most accurate choice, because every value comes straight from the tool. Samples to try are in `data/samples/tool_exports/`.
3. Click **Assess report**. ASTRA shows each stage as it goes: reading the text (and OCR for scanned pages), separating the findings, fetching threat data, scoring. Scanned reports take about 4 seconds per page.

### Step 6. Read the result

- **Top of the card:** the file, the organisation, the engagement, who uploaded it, and how it was read (pages, OCR, how findings were separated).
- **Counters:** how many findings, how many are High / Medium / Low, how many are on the CISA KEV list, and how many the testers actually exploited.
- **Extraction notes** (if any): for example "This exact file was uploaded before, first on … by …", or pages that could not be read.
- **The findings table:**
  - **ASTRA:** the priority ASTRA gives the finding.
  - **Finding:** title, CVE / CWE, and badges such as **KEV** or **EXPLOITED IN TEST**.
  - **Report → ASTRA:** the report's own rating next to ASTRA's, e.g. "Medium → High". A change means ASTRA found evidence the report did not weigh, such as attackers already exploiting it.
  - **Score:** 0 to 100.
- **Click any row** to open its details: CVSS, EPSS, KEV, exposure, location, confidence, the score broken into its four factors, the reasons, and the report's recommendation.

Then choose:

- **Work the findings**: go to the Findings list.
- **Build the report**: go to Reports.
- **Upload another report**.

**If you upload the same report again**, nothing is duplicated: the existing findings are updated and your earlier reviews are kept.

### Step 7. Check the upload register

Below the upload form, the **Upload register** lists every report ever uploaded: when, for which organisation and engagement, the file, who uploaded it, how many findings it produced, and whether it succeeded. Use the **organisation filter** at its top right to see one client.

> On your own computer, names are as typed. On an online ASTRA with sign-in, "Uploaded by" is filled from your account and cannot be changed. The audit log also records where each upload came from.

### Step 8. Add a finding by hand (when there is no report)

**Add Findings** → **Manual finding** tab.

1. Fill in **Organisation** and **Entered by** (required), and the **Engagement** if there is one.
2. Enter the **CVE ID** (e.g. `CVE-2017-0144`) and the **Asset name**. Add the IP or hostname if you know it.
3. For **Internet-facing**, **Asset criticality**, **Data sensitivity**, **Confidentiality**, **Integrity** and **Availability**, choose a value **only if you actually know it**. Otherwise leave **Unknown**. ASTRA then uses a neutral value and lowers its confidence instead of trusting a guess.
4. Click **Enrich & Assess**. ASTRA fetches the threat data, scores the finding and opens it.

### Step 9. Check a list of accepted risks (optional)

Sidebar → **Risk Register Audit**. Use this if the organisation already keeps a spreadsheet of vulnerabilities it decided not to fix yet.

1. Upload a CSV file with a **CVE** column. A decision date, asset, status, expiry and reason are used if present. To see how it works, click **Try the sample register**.
2. ASTRA checks every entry against the live CISA and EPSS data and shows:
   - risks that were **exploited after** they were accepted;
   - risks **accepted while already exploited**;
   - risks linked to **ransomware**;
   - how long each has been exposed;
   - risks **past CISA's deadline**, and **expired** acceptances.
3. Click **Track in ASTRA** to turn the dangerous entries into findings that ASTRA re-checks every day.

---

## Part 3 — Understand

### Step 10. Tell ASTRA about your assets (important)

Sidebar → **Asset Inventory**.

A report rarely says whether a server faces the internet or how important it is, yet that is 35% of every score. You know it; ASTRA doesn't until you tell it.

1. Find an asset (use **Find an asset…** to search). Assets with missing information are marked.
2. Open it and set:
   - **Exposure:** reachable from the internet, or internal only.
   - **Business criticality:** how much the organisation depends on it.
   - **Data sensitivity:** the most sensitive data it holds.
   - **Owner:** the team or person responsible.
3. Click **Save and re-score**. Every finding on that asset is re-scored at once, and you see which priorities changed.

You only do this once per asset. It applies to all its current and future findings.

### Step 11. Go through the findings

Sidebar → **Findings**.

- **Tabs along the top:** Open, Awaiting review, High priority, Reviewed, In remediation, Closed, All.
- **Search box:** filter by CVE, CWE, asset, IP, title, organisation or uploader.
- **High / Medium / Low buttons:** filter by priority.
- **Organisation menu:** show one client's findings.
- **Sort menu:** change the order.
- **"How the score is built"** column: a coloured bar showing what drives each score, and how much of it rests on real evidence.

Click a finding to open it (next step).

### Step 12. Read a finding and give your verdict

Opening a finding shows:

- **How this priority was calculated:** the score, the confidence, the four factors and the reasons in plain sentences.
- **Signals available to ASTRA:** every piece of evidence, with **Unknown** wherever nothing is known. If exposure or criticality is unknown, an **Add asset context** button takes you to the inventory.
- **From the report** (or **Where this finding came from** for manual findings): organisation, engagement, who uploaded or entered it and when, the testing firm and date, the report's own severity, whether the testers exploited it, description, proof of concept and recommendation.

- **What ASTRA added to the report:** what ASTRA found that the report didn't state:
  - the **CVEs** affecting the software version the report names, with the one the score uses marked **scored**;
  - the **weakness type** (CWE) read from the description;
  - suggested **MITRE ATT&CK techniques**, each labelled **Mapped for this CVE**, **ATT&CK definition** or **Typical for this weakness**.

  Click **Confirm** on a technique that applies; it becomes the finding's ATT&CK mapping.

Then answer **"Do you agree with ASTRA?"**:

- **Agree: keep HIGH / MEDIUM / LOW**: you accept ASTRA's priority.
- **Change the priority**: pick your own and write why. ASTRA keeps its recommendation beside yours.
- **Not a real vulnerability**: a false positive. Say why; the finding is closed.

Also move the finding through its **lifecycle** as work happens: **Open** → **In remediation** → **Remediated**.

### Step 13. Watch the threat data

Sidebar → **Threat Intelligence**.

- See which findings have exploitation evidence (EPSS, CISA KEV, threat intelligence, MITRE ATT&CK).
- ASTRA refreshes all of this automatically every 24 hours. Click **Refresh now** to do it immediately.
- After a refresh, anything important appears under the **bell**.

### Step 14. See how the findings connect

Sidebar → **Analysis**.

1. **Risk matrix:** each dot is a finding, placed by its CVSS score against its ASTRA score. Dots far from the diagonal are where context changed the picture. Click a dot to open it.
2. **Relationship map:** switch between the two views with the buttons at its top right.
   - **Mind map:**
     - The assessment is in the centre, with your assets as branches and findings as leaves, coloured red / amber / green by priority.
     - A **red ring** means the vulnerability is on the CISA KEV list; a **purple dot** means it was exploited during the test.
     - **Dashed purple lines** join findings that share a weakness (CWE) or vulnerability (CVE). Those usually share a root cause, so one fix can close several.
   - **Flow:** reads left to right, from assets to findings, then to weaknesses and CVEs, then to threat evidence.
   - **Hover** over anything to highlight its connections; **click** a finding to open it.

### Step 14b. Follow your software across versions (Software Journey)

Use this when the reports are tests of **your own software**, version after version.

1. **When you upload**, open **Software version** under the report details and fill in:
   - **Product**, e.g. "Contoso Shop" (names you used before are suggested);
   - **Version**, e.g. 1.5, and the **Build** if you have one;
   - **SDLC stage tested**: Development, Testing / QA, Staging / UAT or Production.
2. After the upload, the **Software journey** card compares this version with the previous one:
   - **New in this version** (red), **Still open** (amber), **Gone: likely fixed** (green), **Came back** (purple, a regression).
   - "Gone" is only *likely* fixed: a smaller test also hides findings. Confirm it on the finding.
3. Sidebar → **Software Journey** shows the whole product:
   - **Version journey:** one card per version or build with its open findings, +new / −gone and a risk line; the dashed card at the end is the **next version forecast**.
   - **What if:** tick the findings the next release will fix (ASTRA ticks the open High ones) and watch the forecast and risk line change.
   - **Where vulnerabilities were caught:** findings per SDLC stage, and the % caught before production. Higher is better.
   - **Traceability:** every finding, version by version (dot = found, tick = not found again), with its feature, the version it was introduced in, where it was found and where it was fixed.
   - **Features and segments:** add the product's features, each in one segment (Payments, Accounts, Mobile app …).
4. **On a finding** (Findings → open one), the **Software journey** panel records which feature introduced it, the versions it was introduced / found / fixed in, the stage it was caught at, **what caused it**, and **Fix confirmed** once it was retested.

---

## Part 4 — Decide

### Step 15. Work the priority queue

Sidebar → **Decision Center**.

- The top part is the **global queue**: every finding in the order to deal with it.
- **Decision integrity** lists every risk you accepted or deferred, and whether the evidence it was based on still holds. A decision turns **stale** (amber) by itself when:
  - the vulnerability is newly added to the CISA KEV list;
  - its priority rises to High; or
  - the acceptance has passed its expiry date.
- For each stale decision, open it and either confirm it or change it. ASTRA never overturns a decision by itself.

### Step 16. Try "what if" and record decisions

Sidebar → **Decision Lab**.

1. Pick a finding.
2. **Simulate environmental context:** change exposure, criticality, data sensitivity or CIA impact, and compare **Current ASTRA** with **Simulated ASTRA**. Nothing is saved. Use it to answer questions like "would this still be High if the server were internal?".
3. **Record an analyst decision:**
   - Choose **Accepted** (live with the risk), **Deferred** (fix later) or **Cleared**.
   - Write the **Decision reason**.
   - Set an **Expiry date**: when the decision must be looked at again.
4. ASTRA saves the evidence the decision was based on, so it can tell you when that evidence changes. **Decision history** shows every decision ever made on the finding.

---

## Part 5 — Act and report

### Step 17. Plan the fixes

Sidebar → **Risk Operations**.

1. Select a finding.
2. Add **remediation actions** (what must be done) with an **Owner**.
3. **Set SLA**: the due date for the fix. Overdue items are highlighted.
4. Optionally describe **attack paths**: how an attacker could get from this weakness to something valuable, with MITRE technique IDs.
5. Click **Complete** on each action when it is done, and move the finding to **Remediated** when it is fixed.

### Step 18. Produce the report

Sidebar → **Reports**.

1. **Your reports** shows one card per uploaded report, newest first. Each card shows:
   - the file name, organisation and engagement;
   - who uploaded it and when;
   - how many findings it has, split into high, medium and low.

   Manually entered findings get their own card per organisation.
2. To get a PDF straight away, click **PDF** on a card. ASTRA builds that report and downloads it as a PDF file, named after the organisation, the report and the date.
3. To look first, click **View**. The report opens below the cards.
4. Above the preview you can change:
   - **Report title**;
   - **Prepared for**, which is filled in from the report's organisation;
   - **Prepared by**, which is you or your team;
   - **Include closed findings**;
   - **Mind map** or **Flow** for the relationship diagram.
5. The report is a **Remediation Decision Plan**, not a copy of the testers' report. It contains:
   - **Decision brief:** the actions to do first, the risk left after each (chart), and the questions to answer before starting.
   - **Fix sequence:** every action with what to do, the findings it closes, its deadline, its effort, and how to confirm it worked.
   - **Attack chains:** how the findings combine, with "break here" on the cheapest step.
   - **Verify first, then re-test:** the facts that change priorities and how to answer them, findings to reproduce before a big fix, and the re-test order.
   - **What ASTRA adds to the testers' report.**

   After those comes the detailed record:
   1. **Cover:** findings in the report, actions to fix them, risk removed by the first three actions, attack chains; date, testing firm, test date, who recorded the findings, and the source file.
   2. **What ASTRA adds** (also on this page): the priority split, the top priorities with reasons, where ASTRA disagrees with the report's own severity and why.
   3. **Relationship mind map**.
   4. **Findings overview** table.
   5. **Detailed findings:** each with evidence, score breakdown, reasons, analyst notes and a **remediation plan**:
      - **Fix by** a date, and who should do it. The date is CISA's due date for known-exploited CVEs; otherwise 48 hours for exploited findings on exposed systems, 7 days for High, 30 for Medium and 90 for Low.
      - **1. Fix:** exactly what to change, on which host and port, to which version. The fixed version comes from NVD, and if NVD does not name one, the plan says where to find it.
      - **2. Until it is fixed:** a stop-gap for that same host.
      - **3. Check the fix worked:** the exact command or test that proves it.
      - **4. Watch for:** the signs of an attack using this weakness.
   6. **Risk treatment and crisis plan:** every finding in a wave (within 48 hours, 7 days, 30 days, 90 days) with action, owner, "done when" and deadline. Then **what to do if an attacker gets in first**: an hour-by-hour timeline, including the 6-hour CERT-In reporting window in India; who does what; and for each finding attackers are most likely to use, the signs to watch for, how to contain it and what evidence to keep.
   7. **Methodology:** how the score works, the sources, and the limitations.

   The same remediation plan appears on every finding's page in **Findings**.
6. Download it with the buttons above the preview:
   - **Download PDF**: a PDF file, ready to send.
   - **Print**: the print window; choose **Save as PDF** there for a sharper, text-searchable PDF.
   - **HTML**: a single file that opens in any browser.
   - **CSV**: all findings as a spreadsheet.
7. **Combined reports** under the cards put several reports together: all findings for one organisation, or everything in ASTRA.

### Step 19. Send the fixes to the teams and check the re-test

Sidebar → **Fix Tracker**.

1. At the top, choose a report (or **All findings in ASTRA**). The bar shows how many findings are fixed, in progress and still open, how much of the risk is already removed, and how many actions are past their deadline.
2. Each **work package** is one team's list of actions, in fix order. The team is the asset's **Owner** from **Asset Inventory**; if no owner is set, it says "Team that runs" the host, so set the real owner there.
3. Click an action to see why it is urgent, the steps, **how to check the fix worked**, the hosts and the findings it closes.
4. **Send the work out:**
   - **Tasks (CSV):** one task per action, with priority, due date, team, labels and a full description. Import it in Jira (*Settings → System → External system import → CSV*), Azure DevOps (*Boards → Import work items*) or ServiceNow.
   - **Deadlines (.ics):** every deadline as an all-day event. Open it with Outlook or Google Calendar.
5. As work happens, click **Started** on an action, and **Fixed** once its check has passed. Fixed actions leave the list and the progress bar moves.
6. **When the re-test arrives:**
   1. Upload it on **Add Findings** like any report, with the same organisation name.
   2. Back in **Fix Tracker**, under **Did the fixes work?**, choose the **Original report** and the **Re-test report**, and click **Compare**.
   3. ASTRA sorts every finding:
      - **Fixed:** not reported again, and the re-test still found other things on that host, so the host was tested.
      - **Not found again:** nothing at all was reported on that host. It may have been left out of the re-test, so confirm before closing.
      - **Still open:** reported again, so the fix did not work or was not made.
      - **New:** only in the re-test. It joins the plan automatically.
   4. Click **Close … as fixed**. Tick the box first if you have confirmed the "not found again" hosts were re-tested. Findings you had marked fixed but that the re-test still reports are re-opened. Every change is written to the finding's history.

### Step 20. Give the auditor their evidence

Sidebar → **Audit Evidence**.

1. Choose the organisation at the top.
2. The numbers show how many findings were recorded, closed and still open, how many were **closed within their deadline**, how many are **overdue**, how many fixes a re-test confirmed, and the median days to close by priority.
3. **Overdue** lists open findings past their deadline. Fix them, or record a risk acceptance, before the audit.
4. Click **Download evidence pack**. You get one ZIP file containing:
   - **index.html:** the readable evidence report. Open it in a browser and print it to PDF.
   - **findings.csv:** every finding with when it was recorded, its deadline, when it was closed, and whether that was on time.
   - **history.csv:** every review, status change, priority change and re-test result.
   - **risk_acceptances.csv:** risks accepted or deferred, with reason and expiry.
   - **reports.csv:** the reports and scans the findings came from.
   - **manifest.json:** a SHA-256 fingerprint of every file. Anyone can recompute it (`certutil -hashfile findings.csv SHA256` on Windows) to check nothing was changed afterwards.
5. The pack shows where the evidence is relevant to ISO/IEC 27001 (Annex A 8.8), PCI DSS v4.0, SEBI CSCRF, RBI's directions, CERT-In and NIST SP 800-40. It does not certify compliance: that is the auditor's decision.

Deadlines are counted from the day each finding was first recorded: CISA's due date for known-exploited vulnerabilities when it is earlier, otherwise 48 hours, 7, 30 or 90 days by urgency.

---

## Part 6 — Every day after that

1. Open **Command Center**. From top to bottom it shows:
   - the headline, with open findings by priority;
   - the **Workflow** row: click a step to see those findings;
   - **Fix first**, the five most urgent findings;
   - **Accepted risks to re-review**;
   - a one-line summary of where ASTRA disagrees with a "fix every CVSS ≥ 7" rule. Click **Show chart** to see it.
2. Check the **bell** for overnight changes.
3. Clear **Awaiting review** in Findings.
4. Re-review any **stale** decisions in Decision Center.
5. Upload new reports as they arrive, and add context for new assets.

---

## Part 7 — Delete your data

You decide what stays in ASTRA. Nothing is deleted without asking you first, and a deletion cannot be undone.

| To delete | Where | What happens |
|---|---|---|
| **One finding** | Open the finding → **Delete** (top right) | The finding and everything about it (score history, decisions, plans, deadlines, version records) is removed. |
| **One uploaded report** | **Add Findings** → upload register at the bottom → bin icon on the row | Choose **Delete the report and the findings only it reported**, or **Delete the report, keep its findings**. Findings that another report also contains are always kept. The stored file is removed. |
| **A product's journey** | **Software Journey** → **Delete** | The product, its versions and features are removed. The findings stay. |
| **Everything** | **Engine Health** → **Your data** → **Delete everything**, then type `DELETE ALL` | All findings, uploaded reports and files, products, the asset inventory, decisions and history are removed. Sign-in accounts stay. |

PDF reports you downloaded are files on your own computer; ASTRA does not keep a copy.

**You do not need many reports.** One report is enough for everything above. Uploading more is optional; it only adds comparisons between versions and a combined plan.

## Troubleshooting

| Problem | What to do |
|---|---|
| The browser shows "cannot reach the ASTRA backend" | Run `.\astra.ps1 status`; if stopped, run `.\astra.ps1 start`. |
| **Assess report** is greyed out | Fill in **Organisation** and **Uploaded by**, and choose a PDF. |
| "No vulnerability findings were identified" | The PDF has no recognisable findings (no severity ratings, CVEs or finding headings). If it is a scan, check it is legible. |
| A scanned report is slow | OCR takes about 4 seconds per page; reports over 60 scanned pages are only partly read. |
| Values show **Unknown** | Nothing reported them. Add asset context in **Asset Inventory**; unknown threat data fills in after the next **Refresh now**. |
| A finding has a low confidence | Its score rests on defaults. Add the asset's exposure and criticality. |
| The Engine box says offline | Open **Engine Health** to see which part is down. |
| An upload or start-up feels slow | Turn on **Debug mode** (below) and try again. |

### Debug mode: find out what is slow

1. Open **Engine Health** and switch **Debug mode** on (or open ASTRA with `?debug=1` at the end of the address).
2. Upload a report as usual. Under the results, **Where the time went** lists every step with how long it took: reading the PDF, OCR per page, finding the findings, each NVD / EPSS / KEV lookup, scoring and saving.
3. Steps slower than 3 seconds are shown in **amber**. The longest bar is your bottleneck.
4. Back on **Engine Health** you also see how long the server took to start, the last operations (uploads, refreshes) and how long each of this browser's requests took.

Debug mode only changes what you see; scores are not affected. Change the 3-second limit with `ASTRA_SLOW_STEP_SECONDS`. The same timings are at `GET /api/debug/timings`, and slow steps are written to the server log.
