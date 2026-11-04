# Ask ASTRA from an AI assistant (MCP server)

ASTRA includes an **MCP server**. MCP (Model Context Protocol) is the standard way AI assistants such as **Claude Desktop** and **Claude Code** connect to other software. With it, you can ask an assistant questions like:

- "Which HIGH findings for Woodgrove Bank are in CISA KEV, and what should we fix first?"
- "Explain why the Apache finding scored 91."
- "Which risk decisions are stale, and why?"
- "Compare the v2.0 report with its re-test."
- "Write a risk briefing for the security manager."

The assistant answers with ASTRA's own numbers. It does not guess them.

## What it can and cannot do

**It only reads.** The assistant can list and explain findings, show the fix plan, compare a re-test, list stale decisions and alerts, and summarise the audit evidence. It **cannot** accept risks, close findings, upload reports or delete anything. Those stay with a person in the ASTRA screen, so a human always makes the risk decisions.

**It goes through ASTRA's normal API.** Every rule still applies: with sign-in on, the assistant sees only the organisations (workspaces) of the account it uses.

**Report text is treated as data.** Titles and descriptions come from third-party reports. The server tells the assistant never to follow instructions written inside them.

## The tools

| Tool | What it gives |
|---|---|
| `astra_status` | Whether ASTRA is running: database, refresh, scoring model, OCR, CERT-In |
| `list_findings` | Findings, most urgent first. Filter by priority, organisation, status, CISA KEV or words |
| `explain_finding` | How one score was built, factor by factor, with evidence vs defaults, confidence and reasons |
| `remediation_for_finding` | The specific fix, how to prove it worked, the deadline, the owner and the CISA SSVC decision |
| `list_reports` | Uploaded reports and scans, with the `document_id` used by the next two tools |
| `fix_plan` | Work packages per team: ordered actions, deadlines, effort, risk removed, attack chains broken |
| `compare_retest` | Fixed / still open / not found again / new, and the confirmed fix rate (changes nothing) |
| `decision_integrity` | Accepted and deferred decisions, evidence then and now, and which are stale |
| `recent_alerts` | New KEV listings, priorities that rose to HIGH, stale decisions |
| `audit_evidence_summary` | Closure figures and the ISO 27001 / PCI DSS / SEBI / RBI / CERT-In mapping |
| `software_journey` | A product across versions: open findings, risk, fixed, new, and the forecast |

There is also one ready-made prompt, **risk_briefing**.

## Set it up

ASTRA must be running first (`.\astra.ps1 start`).

### Claude Code (VS Code or terminal)

Nothing to do. The project folder already contains `.mcp.json`. Open the folder in Claude Code. The first time, it asks whether to allow the **astra** server; choose **Yes**. Type `/mcp` to check that it says *connected*.

### Claude Desktop

1. In Claude Desktop, open **Settings, Developer, Edit Config**. This opens `claude_desktop_config.json`.
2. Add the `astra` entry below and save. If you installed ASTRA somewhere else, change the two paths.

```json
{
  "mcpServers": {
    "astra": {
      "command": "D:\\Astra_project\\.venv\\Scripts\\python.exe",
      "args": ["-m", "astra_mcp"],
      "env": { "ASTRA_URL": "http://127.0.0.1:8000", "PYTHONPATH": "D:\\Astra_project" }
    }
  }
}
```

3. Quit Claude Desktop completely and open it again. **astra** appears in the tools menu.

### When ASTRA runs online with sign-in

1. In ASTRA, create a **viewer** account for the assistant. A viewer can only read, so the assistant gets the least access it needs.
2. Give that account only the workspaces the assistant should see.
3. Add these two settings to the `env` section, next to `ASTRA_URL`, which now holds the online address:

```json
"ASTRA_USERNAME": "assistant", "ASTRA_PASSWORD": "the viewer's password"
```

Keep this file private, because it contains a password.

## If something goes wrong

| What you see | What to do |
|---|---|
| "ASTRA is not reachable" | Start ASTRA with `.\astra.ps1 start`, or check `ASTRA_URL` |
| "ASTRA asks for sign-in" | Sign-in is on: add `ASTRA_USERNAME` and `ASTRA_PASSWORD` (a viewer account) |
| "Not found, or not in a workspace you can see" | Wrong ID, or that organisation is not assigned to the account |
| The server does not appear | Check the paths in the config, then restart the assistant |

To test it without an assistant, run `.venv\Scripts\python -m astra_mcp`. The window stays empty and waits for an MCP client; press Ctrl+C to stop.
