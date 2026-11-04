# ASTRA

**Adaptive Security Threat Reasoning and Assessment**

ASTRA helps a security team answer three questions:

1. **Which of our vulnerabilities should we fix first?**
2. **Has anything changed since we last looked?**
3. **Is a risk we decided to live with still safe to live with?**

You give ASTRA a penetration-test report (a PDF). It finds every vulnerability in it, checks each one against live public threat data, ranks them, and explains why. It then keeps watching. If a vulnerability you decided not to fix yet starts being used by attackers, ASTRA tells you.

ASTRA advises; people decide. It never closes, accepts or changes anything on its own.

**ASTRA is not another VAPT report.** The testers' report says *what is wrong*. ASTRA turns it into a **decision plan**: findings grouped into a few actions in the order to do them (with how much risk each removes), the attack chains the findings form and where to break them, the questions that would change the plan, and the order to re-test. Every finding also gets a **CISA SSVC decision** (Act, Attend, Track*, Track) as an independent check, with its assumptions shown. See [Why ASTRA](docs/WHY_ASTRA.md) and [Research gaps](docs/RESEARCH_GAPS.md).

▶ **[Watch the 5-minute narrated walkthrough](docs/media/ASTRA_walkthrough.mp4)**: from uploading a report to downloading the final PDF.

---

## The problem, in plain words

No organisation can fix every vulnerability at once. So teams prioritise, and they also decide to leave some vulnerabilities for later ("we accept this risk until March").

Two things go wrong:

- **Severity scores alone are misleading.** Most teams rank vulnerabilities by their CVSS score, a 0–10 rating of how bad a vulnerability *could* be. CVSS says nothing about whether attackers are actually using it, or whether the affected server matters to the business.
- **Decisions go out of date silently.** A risk accepted in January was reasonable on January's evidence. If attackers start exploiting that vulnerability in February, nobody notices until the next yearly review.

ASTRA addresses both: it ranks with real-world evidence and business context, and it re-checks every decision every day.

---

## What ASTRA does

| Step | What happens |
|---|---|
| **Reads reports** | Upload a VAPT / penetration-test PDF, typed or scanned. ASTRA separates it into individual findings and reads each one's severity, CVE, affected host and recommendation. |
| **Adds evidence** | For every known vulnerability (CVE) it fetches the official severity (NIST NVD), the chance it will be exploited (FIRST EPSS), and whether it is already being exploited (the US CISA KEV list and India's CERT-In vulnerability notes). |
| **Fills the gaps** | The report doesn't need CVE numbers, CVSS scores or CWEs. From "the server runs Apache 2.4.49" ASTRA finds the CVEs affecting that version (NVD) and picks the most dangerous one. From "SQL injection in the search page" it works out the weakness type (CWE-89). |
| **Maps attacks** | Each finding gets **MITRE ATT&CK** techniques: MITRE's own expert mapping for known exploited CVEs, otherwise the technique ATT&CK defines for that weakness, each labelled with its basis, for the analyst to confirm. |
| **Ranks** | Each finding gets a score from 0 to 100 and a priority: **High**, **Medium** or **Low**, with the reasons written out. |
| **Asks you** | You confirm or change each priority. ASTRA keeps both your answer and its own. |
| **Keeps watching** | Every 24 hours it re-checks all evidence, re-scores findings, and flags any accepted risk that is no longer safe. |
| **Reports** | Every uploaded report gets its own professional assessment report, with a mind map of how the findings relate, downloadable as a PDF. |
| **Turns the plan into work** | **Fix Tracker** groups the fixes by team (the owner from Asset Inventory), downloads them as tasks for Jira, Azure DevOps or ServiceNow (CSV) and as calendar deadlines (.ics), and shows how much of the risk is fixed so far. Nobody copies fixes out of a PDF. |
| **Proves it to the auditor** | **Audit Evidence** downloads one ZIP file per organisation: every finding with its deadline and closure date (on time or late), re-test proof, accepted risks, the reports they came from, and the full history, mapped to ISO 27001, PCI DSS, SEBI CSCRF, RBI and CERT-In. A SHA-256 fingerprint of every file shows nothing was changed afterwards. |
| **Keeps clients apart** | With sign-in on, each person can be given **workspaces**: the organisations they work on. They then see only those organisations' reports, findings, products and plans, and cannot upload into another one. Admins see everything. |
| **Checks the re-test for you** | Upload the re-test report or scan like any other, and Fix Tracker compares it with the original: **fixed**, **still open** (the fix did not work), **new**, and **not found again** when the re-test reported nothing on that host (so you confirm it was tested). One click closes the confirmed fixes and re-opens anything that came back, with every change in the finding's history. |
| **Keeps a record** | Every report and finding records the organisation, who uploaded or entered it, and when. |
| **Follows the software** | Tell ASTRA which product version, build and SDLC stage a report tested. It compares each version with the previous one (new, still open, likely fixed, came back), records which feature introduced each vulnerability and why, shows how many were caught before production, and forecasts the next version if chosen fixes ship. |
| **Shows its timing** | **Debug mode** (Engine Health) shows how long every step of an upload took, so a slow report points straight at the slow step. |

---

## Words you will see

| Term | Meaning |
|---|---|
| **VAPT report** | A Vulnerability Assessment and Penetration Testing report: the document testers write after checking systems for weaknesses. |
| **Finding** | One weakness found in the test, e.g. "SQL injection on the login page". |
| **CVE** | A public ID for a known vulnerability, e.g. `CVE-2021-44228` (Log4Shell). Web-application findings often have none. |
| **CWE** | The *type* of weakness, e.g. `CWE-89` = SQL injection. Findings that share a CWE often share a root cause. |
| **CVSS** | A 0–10 score for how severe a vulnerability is technically. |
| **EPSS** | The probability (0–100%) that a vulnerability will be exploited in the next 30 days, published daily by FIRST. |
| **CISA KEV** | The US government's list of vulnerabilities attackers are known to be exploiting right now. |
| **CERT-In** | India's Computer Emergency Response Team. Its vulnerability notes give a severity and say when a vulnerability is being actively exploited. |
| **Asset** | A server, application or device that a finding affects. |
| **Stale decision** | An accepted or deferred risk whose evidence has changed, so it needs a fresh look. |

---

## How the score works

Every finding is scored on four things:

| Factor | Share of score | Based on |
|---|---:|---|
| How severe it is | 30% | CVSS, or the report's own rating when there is no CVSS |
| How likely it is to be exploited | 35% | CISA KEV (US), CERT-In (India), EPSS, or the testers actually exploiting it |
| How exposed the asset is | 15% | Internet-facing or internal only |
| How much the asset matters | 20% | Business criticality, data sensitivity, impact |

**High** is 70 or more, **Medium** 57–69, **Low** below 57. Anything on the CISA KEV list, or reported by CERT-In as actively exploited, is always at least **High**.

When something is unknown, ASTRA never assumes the safe answer. It uses a neutral middle value, says so in the reasons, and shows a lower **confidence**. Add what you know about your assets and the confidence rises.

The full model, its design choices and its evaluation are in [docs/SCORING_MODEL.md](docs/SCORING_MODEL.md).

---

## Start ASTRA yourself

You do not need Claude, an API key or Docker to run ASTRA on your computer.

### 1. Install these once

| Program | Where to get it | Notes |
|---|---|---|
| **Python 3.13** | python.org → Downloads | In the installer, tick **"Add python.exe to PATH"**. |
| **Node.js 20 or newer** (LTS) | nodejs.org | Default options are fine. |
| **Git** (optional) | git-scm.com | Only needed to download or update the project from GitHub. |

**Docker is not needed.** It is only used by Render when ASTRA is put online, and Render installs it itself.

### 2. Get the project (once)

If the folder `D:\Astra_project` is already on your computer, skip this. Otherwise, in PowerShell:

```powershell
cd D:\
git clone https://github.com/aditikp0907/Astra_project.git
```

### 3. Set it up (once, about 5 minutes)

1. Press the **Windows key**, type **PowerShell**, and open **Windows PowerShell**.
2. Type these two lines, pressing **Enter** after each:

```powershell
cd D:\Astra_project
.\astra.ps1 setup
```

This creates ASTRA's Python environment and installs everything the backend and website need. It needs an internet connection.

### 4. Start ASTRA (every time)

```powershell
cd D:\Astra_project
.\astra.ps1 start
```

Wait until both lines say **[ok]**. Your browser opens **http://localhost:5173** by itself; if it does not, open that address yourself.

### 5. Stop ASTRA (when you are done)

```powershell
.\astra.ps1 stop
```

### If something goes wrong

| Message | What to do |
|---|---|
| "running scripts is disabled on this system" | Run `powershell -ExecutionPolicy Bypass -File .\astra.ps1 start` instead. |
| "Python environment not found" | Run `.\astra.ps1 setup` first. |
| "Node.js was not found" | Install Node.js (step 1), close and reopen PowerShell, then try again. |
| The page says it cannot reach the backend | Run `.\astra.ps1 status`. If anything is stopped, run `.\astra.ps1 start` again. |
| Anything else | Run `.\astra.ps1 status` and look in the `logs` folder. |

### Starting without the script (if you prefer)

Open **two** PowerShell windows.

In the **first** window, start the backend:

```powershell
cd D:\Astra_project
.\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000
```

In the **second** window, start the website:

```powershell
cd D:\Astra_project\frontend
npm run dev
```

Then open **http://localhost:5173**. Press **Ctrl + C** in each window to stop.

### First use

1. A short **guided tour** opens. Follow it, or reopen it later with **Guide** in the top bar.
2. Go to **Add Findings**, enter the organisation and your name, and drop in a report PDF.
3. Open **Reports**. Every uploaded report has its own card; click **PDF** to download its assessment report.
4. No report to hand? On the empty home page click **Load the demo environment** to explore with a fictional hospital's data.

The complete walkthrough, page by page, is in the **[User Guide](docs/USER_GUIDE.md)**.

### Which VAPT reports work best

ASTRA reads any PDF report, typed or scanned. What it needs from the report is only what a tester naturally writes:
- each finding under its own **heading**, such as "4.1 SQL Injection", "Finding 3: …" or "VAPT-004 …";
- a **severity**, the **affected host** or URL, and a short **description** that names the software and version when it matters ("Apache 2.4.49", "jQuery 1.8.3").

Everything else ASTRA can find itself:

| Not in the report | ASTRA gets it from |
|---|---|
| CVE numbers | NVD, using the product version in the description |
| CVSS score, CWE | NVD, for the CVE |
| CWE when there is no CVE | The finding's own words ("SQL injection" → CWE-89) |
| Exploitation likelihood | FIRST EPSS |
| Actively exploited? | CISA KEV (US) and CERT-In vulnerability notes (India) |
| ATT&CK techniques | MITRE CTID mappings and ATT&CK definitions |

Anything nobody can establish is shown as **Unknown**, with lower confidence, so an analyst knows to check it. Values the report does state (CVE, CVSS, CWE) are always used as given. Scanner exports with one issue per table row also work.

**Scanner files work too, and are the most accurate.** Instead of a PDF you can upload the file your tool saves:

| Tool | File to upload |
|---|---|
| Nessus / Tenable | `.nessus` export, or the CSV export |
| OpenVAS / Greenbone | Report → download as XML |
| Burp Suite | Issues → *Report selected issues* → XML |
| OWASP ZAP | Report → XML or JSON |
| Nuclei | output of `-json`, `-jsonl` or `-je` |
| Nmap | output of `-sV -oX scan.xml` (each service with a version becomes a finding; NVD supplies its CVEs) |
| Qualys and others | CSV export (columns such as Title/Name, Severity/Risk, IP/Host, CVE) |

ASTRA recognises the tool from the file's contents. Informational items (no risk rating) are left out. PDFs printed by these tools (for example a Nessus "Vulnerabilities by Host" PDF or a Burp HTML/PDF report) are also understood. Try the samples in `data/samples/tool_exports/`.

### Put ASTRA online for others (free)

ASTRA can run on the internet for free, so people use it from a browser with nothing to install:
- the website on **Vercel**;
- the engine on **Render**;
- the data in **Neon**;
- with **sign-in and roles** (admin, analyst, viewer).

No Claude or API key is needed. Follow the click-by-click **[Deployment Guide](docs/DEPLOYMENT.md)** (about 30 minutes).

### Ask ASTRA from an AI assistant (MCP)

ASTRA includes an MCP server, so Claude Desktop, Claude Code or another MCP client can read ASTRA's findings, fix plan, re-test results, stale decisions and audit evidence. You can then ask, for example, "What should Woodgrove Bank fix first?". The server only reads, and it goes through ASTRA's normal API with its sign-in and workspace rules. In Claude Code it is ready as soon as you open this folder (`.mcp.json`). For Claude Desktop, see the **[MCP guide](docs/MCP.md)**.

---

## All commands

| Command | What it does |
|---|---|
| `.\astra.ps1 setup` | Install everything ASTRA needs |
| `.\astra.ps1 start` | Start ASTRA and open the browser |
| `.\astra.ps1 stop` | Stop ASTRA |
| `.\astra.ps1 status` | Show whether ASTRA is running |
| `.\astra.ps1 refresh` | Re-check all threat data now instead of waiting for the daily run |
| `.\astra.ps1 test` | Run the automated tests |
| `.\astra.ps1 check` | Run every quality and security check |
| `.\astra.ps1 research` | Re-run the research evaluation |

### Optional settings

Put these in a `.env` file in the project folder:

| Setting | Effect |
|---|---|
| `ANTHROPIC_API_KEY=...` | Use Claude AI to read reports. Every value it extracts is checked against the report text. Without a key, ASTRA's own rule-based reader is used. |
| `ASTRA_AI_EXTRACTION=off` | Never send report text to the AI, even if a key is set |
| `ASTRA_REFRESH_HOURS=24` | How often threat data is re-checked (`0` turns it off) |
| `ASTRA_DB_PATH=...` | Use a different database file, e.g. a separate one for demos |
| `NVD_API_KEY=...` | **Recommended for big reports.** A free key from [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) raises NVD's limit from 5 to 50 lookups per 30 seconds. Without it, results still appear quickly and the remaining NVD details are filled in within a few minutes in the background. |
| `ASTRA_CERTIN=off` | Do not read India's CERT-In vulnerability notes (on by default; the first sync reads about three years of notes in the background, a few minutes, then only new notes) |
| `ASTRA_NVD_UPLOAD_WAIT=15` | Seconds an upload waits for NVD before showing results and finishing the lookups in the background |
| `ASTRA_MAX_OCR_PAGES=300` | Most scanned pages read per upload (scanned pages take about 4 seconds each) |
| `ASTRA_SLOW_STEP_SECONDS=3` | Steps slower than this are highlighted in debug mode |

**Big reports.** A typed 110-page report with 400 findings shows its results in about 20 seconds; every finding is read, including the same issue on many hosts (one finding per host). Scanned reports take about 4 seconds per page.

---

## Your data, your choice

- **One report is enough.** Upload one report or many, one at a time or whenever you like; nothing requires more than one.
- **Delete anything:** a single finding, a single uploaded report (with or without its findings), a product's journey, or everything at once (Engine Health → Your data). Deletions are complete and are recorded in the audit log.

## What ASTRA will never do

- **Make up data.** If a report or feed does not say something, ASTRA shows it as unknown.
- **Change official scores.** CVSS is used as given and never edited.
- **Decide for you.** It recommends; analysts confirm, change or reject, and both views are kept.
- **Hide where a value came from.** Every piece of evidence keeps its source and the time it was retrieved.
- **Count a report twice.** Uploading the same report again updates its findings instead of duplicating them.

---

## Does it work? (research results)

ASTRA was tested against what really happened: every vulnerability known on 1 January 2024 (132,118 of them), checked against which ones attackers went on to exploit afterwards.

- **Better ranking.** If a team can only fix the top 5% of vulnerabilities, ranking by CVSS alone catches 13.6% of those later exploited. ASTRA catches **39.7%**, about three times as many.
- **Decisions caught early.** Suppose a team put off everything not rated High. 84 of those postponed vulnerabilities were later confirmed as exploited. With a yearly review, each stayed "accepted" for a median of 188 days after attackers were known to be using it. ASTRA's daily check removes **99.5%** of that exposure compared with yearly review, and 97.6% compared with quarterly review.
- **Honest limit.** Without information about your assets, ASTRA ranks about as well as EPSS alone. Its extra value comes from your asset context and from keeping decisions valid over time.

Details and the reproducible method: [research/README.md](research/README.md).

---

## More documentation

| Document | For |
|---|---|
| [Why ASTRA](docs/WHY_ASTRA.md) | How ASTRA's decision plan differs from a VAPT report |
| [Research gaps](docs/RESEARCH_GAPS.md) | Five papers, the gap each leaves, and how ASTRA closes it (SSVC, evaluation) |
| [Walkthrough video](docs/media/ASTRA_walkthrough.mp4) | A narrated 5-minute tour of every step |
| [User Guide](docs/USER_GUIDE.md) | Step-by-step use of every page |
| [Deployment Guide](docs/DEPLOYMENT.md) | Putting ASTRA online for free, with sign-in |
| [MCP guide](docs/MCP.md) | Connecting Claude Desktop or Claude Code to ASTRA |
| [Technical Overview](docs/TECHNICAL_OVERVIEW.md) | Full feature list, research questions, architecture, configuration |
| [Scoring Model](docs/SCORING_MODEL.md) | Exactly how scores are calculated, and why |
| [Security](docs/SECURITY.md) | How ASTRA itself is protected |
| [Research](research/README.md) | The evaluation and how to reproduce it |

### How it is built

Python (FastAPI) backend with a local SQLite database, and a React + TypeScript web interface. Scanned PDFs are read with RapidOCR, which needs no extra software installed. Project layout and API notes are in the [Technical Overview](docs/TECHNICAL_OVERVIEW.md).

---

## Disclaimer

ASTRA is a research and decision-support tool. Its results should be reviewed by qualified security staff and do not replace professional judgement. On your own computer it needs no sign-in, because only that computer can reach it. Online, it always requires sign-in (see the deployment guide).
