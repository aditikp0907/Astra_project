# ASTRA Security

This document records ASTRA's threat model, the OWASP Top 10 (2021) review
of the application, and how to deploy it safely. Controls live in
`app/security.py`; each is exercised by an attack test in
`tests/test_security.py`.

## Threat model

ASTRA runs in two modes. It stores vulnerability findings, which are
sensitive, in both.

- **Local** (default): a single-user tool bound to localhost (`uvicorn`
  default `127.0.0.1:8000`), used from its own web UI on `localhost:5173`.
  Sign-in is off because nothing else can reach it.
- **Deployed** ([DEPLOYMENT.md](DEPLOYMENT.md)): reachable over the
  internet, with `ASTRA_AUTH=on`. Every API request except signing in
  needs a session token, and users have roles.

Primary risks:

1. Other websites open in the same browser sending requests to the local
   API (cross-site request forgery).
2. Malicious or oversized uploads.
3. Leaking internal details (paths, SQL errors) through API errors.
4. Untrusted report content steering the AI extractor (prompt injection).

**Never expose ASTRA beyond localhost without `ASTRA_AUTH=on`.** The
hosted setup in DEPLOYMENT.md enables it and serves everything over HTTPS.

### Sign-in design (`app/auth/`)

- Passwords are hashed with scrypt (n=2^14, r=8, p=1), salted per user, and
  compared in constant time. A sign-in attempt for an unknown username checks
  a dummy hash, so it takes as long as a wrong password and both return the
  same message (no username enumeration).
- Session tokens are 256-bit random values sent as `Authorization: Bearer`.
  Only their SHA-256 is stored. They expire after `ASTRA_SESSION_HOURS`
  (default 12), and are revoked on sign-out, password change, password
  reset and account disabling.
- Bearer tokens are not sent automatically by browsers, so cross-site
  requests cannot act as a signed-in user; the Origin check remains.
- The first admin comes from server environment variables, so a fresh
  deployment cannot be claimed by whoever signs up first. The last active
  admin cannot be demoted or disabled.
- Roles: admin (manages users), analyst, viewer. Viewer writes are refused
  by the server, not just hidden in the interface.
- Sign-in attempts are rate-limited (10 per minute per client) and every
  success and failure is written to the audit log.
- With sign-in on, "uploaded by" and "entered by" come from the account,
  not from form fields.

### Workspaces (`app/auth/workspaces.py`)

- A workspace is an organisation. An admin assigns each user their
  workspaces; admins, and users with none assigned, see every workspace.
- The security middleware sets the signed-in user's scope for the request
  (a context variable). `FindingRepository.get()` returns nothing for a
  finding outside it, so every endpoint that loads findings through the
  repository is covered without per-endpoint code: another workspace's
  finding looks exactly like one that does not exist (404).
- Code that reads tables directly applies the same rule: the upload
  register and organisation list, products and journeys, Fix Tracker
  uploads, alerts, history, attack paths, remediation actions, SLAs,
  asset inventory and deletion.
- Uploads and manual findings are accepted only for the user's own
  workspaces (403 otherwise). Actions that span every workspace (delete
  everything, cross-workspace correlation, demo data, risk-register import)
  need access to every workspace. An asset shared by two workspaces can
  be changed only by someone who sees both.
- Background work (the daily refresh, decision checks) runs outside any
  request and sees everything. Without sign-in there is no scope.
- `tests/test_workspaces.py` signs in as restricted users and checks each
  of these paths.

## OWASP Top 10 review

| Category | Finding | Status |
|---|---|---|
| A01 Broken Access Control | PDF upload wrote to `uploads/<client filename>`, allowing path traversal (`..\..\x.pdf`, `C:\...\x.pdf`) to write files anywhere | **Fixed:** files stored as `<random id>.pdf`; client name is display-only and sanitised |
| A01 Broken Access Control | Uploads and body-less POSTs are "simple" requests that skip CORS preflight, so any website could trigger them (CSRF) | **Fixed:** state-changing requests from browsers must carry an allowed `Origin`; cross-site `Sec-Fetch-Site` without Origin is rejected |
| A01 Broken Access Control | No user authentication | **Fixed for deployments:** `ASTRA_AUTH=on` requires sign-in for every API call; roles enforced server-side. Local mode stays localhost-only |
| A02 Cryptographic Failures | Anthropic API key stored in `.env` | `.env` is git-ignored and was never committed; no other secrets |
| A03 Injection | All SQL uses bound parameters; schema DDL uses constant identifiers only | No issue |
| A03 Injection | CVE IDs from URLs were forwarded to external APIs unvalidated | **Fixed:** strict `CVE-YYYY-NNNN` validation before any lookup |
| A03 Injection | Frontend renders data through React escaping; no `innerHTML`/`dangerouslySetInnerHTML`; printing uses `window.print()` | No issue |
| A04 Insecure Design | Uploads read fully into memory with no size limit; no file-type check | **Fixed:** 25 MB cap enforced while streaming, 30 MB request cap, PDF signature check |
| A04 Insecure Design | No rate limiting on uploads or AI extraction (cost abuse) | **Fixed:** 10 uploads/min and 120 writes/min per client |
| A04 Insecure Design | Free-text fields unbounded | **Fixed:** request strings capped at 5,000 characters |
| A04 Insecure Design | PDF parsing and OCR blocked the event loop | **Fixed:** run in a worker thread |
| A05 Security Misconfiguration | Raw exception text returned in ~10 responses; absolute upload path returned | **Fixed:** generic messages with a request ID; details logged server-side |
| A05 Security Misconfiguration | No security headers | **Fixed:** `nosniff`, `X-Frame-Options: DENY`, strict CSP, `no-referrer`, `no-store`, Permissions-Policy |
| A05 Security Misconfiguration | CORS allowed all methods and headers with credentials | **Fixed:** UI origins only, used methods, `Content-Type` and `Authorization` headers, no cookies |
| A06 Vulnerable Components | `npm audit`: 1 high (source-map-js) | **Fixed** (`npm audit fix`); `pip-audit`: no known vulnerabilities |
| A07 Identification & Auth Failures | Accounts added for deployments | scrypt password hashing, 10-character minimum, hashed expiring tokens, rate-limited sign-in, no username enumeration, revocation on password change and disabling |
| A08 Software & Data Integrity | AI output could carry injected or invented values | Mitigated: every security identifier is checked against the report text and dropped if absent; AI findings are marked unverified and require review |
| A09 Logging & Monitoring | No security or audit logging | **Fixed:** `logs/astra.log` (rotating) records blocked requests, rate limiting, uploads, every state-changing request and server errors with request IDs |
| A10 SSRF | Outbound requests go only to fixed NVD, FIRST and CISA URLs; user input is a validated query parameter | No issue |

### Static analysis notes

`bandit` reports B310 (`urllib.urlopen`) in the offline knowledge importers
(`app/knowledge/*_importer.py`, `kev_detail_refresh.py`). Each call opens a
fixed `https://` URL with no user input, so these are suppressed with
`# nosec B310` after review.

## Running the checks

```powershell
python -m pytest tests                    # includes tests/test_security.py
python -m bandit -r app -q                # Python static analysis
python -m pip_audit -r requirements.txt   # Python dependency CVEs
cd frontend; npm audit                    # frontend dependency CVEs
```

`.stra.ps1 check` runs all of them, plus eslint and the production build.
GitHub Actions runs the same gate on every push and pull request
([.github/workflows/ci.yml](../.github/workflows/ci.yml)).

## Deployment rules

- Keep the API on `127.0.0.1`. To serve other machines, put it behind a
  reverse proxy that enforces authentication and TLS.
- If the UI is served from another address, set `ASTRA_ALLOWED_ORIGINS`
  (comma-separated) to that origin only.
- Set `ASTRA_AI_EXTRACTION=off` for reports that must not leave the machine.
- The intelligence refresh sends CVE identifiers (never report content) to
  NVD, FIRST EPSS and CISA once a day. Set `ASTRA_REFRESH_HOURS=0` on
  machines that must make no outbound requests on their own.
- Review `logs/astra.log` for `astra.security` warnings.
