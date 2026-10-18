"""
Specific remediation plans and a risk treatment / crisis plan.

A recommendation such as "apply the vendor's fix" leaves the reader asking
what, where, by when and how to check. Every plan here is built from the
finding's own facts and answers exactly those questions:

    fix            what to change, naming the product, the installed version
                   and the version that fixes it (NVD), the host, port and URL
    until_fixed    a stop-gap for the same host and port if the fix waits
    verify         the command or test that proves the fix worked
    watch_for      signs of exploitation to look for while it is open
    deadline       CISA's due date for KEV entries, otherwise by priority
    owner          who should act (the team that runs the asset)

Plans are deterministic: the same finding always gives the same plan, and
every specific value comes from the finding, NVD or CISA KEV. Where ASTRA
does not know a value (a fixed version NVD does not list), the plan says
how to find it instead of inventing it.

The programme groups the plans into time-boxed waves and adds a crisis
playbook for the findings most likely to be exploited.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any

from app.domain.models.canonical_finding import CanonicalFinding

# Days to fix, by priority. Exploited or KEV-listed findings on exposed
# assets get 48 hours, or CISA's due date if that is sooner.
FIX_DAYS = {"CRITICAL": 2, "HIGH": 7, "MEDIUM": 30, "LOW": 90}


# ============================================================
# Facts
# ============================================================

def _facts(finding: CanonicalFinding) -> dict[str, Any]:
    raw = finding.raw_fields or {}
    asset = finding.asset
    host = asset.hostname or asset.asset_name or asset.asset_ip or "the affected host"
    ip = asset.asset_ip
    port = asset.port
    urls = [u for u in raw.get("urls") or [] if isinstance(u, str)]
    version_match = raw.get("version_match") or {}
    product = version_match.get("product") or raw.get("product")
    version = version_match.get("version") or raw.get("version")
    priority = (
        (finding.analyst_review.priority.value if finding.analyst_review.priority else None)
        or (finding.assessment.priority.value if finding.assessment.priority else None)
        or "LOW"
    )
    title = finding.title or "this finding"
    text = " ".join(filter(None, [title, finding.description or "", raw.get("remediation") or ""])).lower()
    return {
        "title": title,
        "text": text,
        "host": host,
        "ip": ip,
        "target": ip or host,
        "port": port,
        "where": _where(host, ip, port, urls),
        "url": urls[0] if urls else None,
        "cve": finding.vulnerability.cve_id,
        "cwe": finding.vulnerability.cwe_id,
        "product": product,
        "version": version,
        "fixed": _fixed_for(raw.get("fixed_versions") or [], version_match.get("cpe"), product, version),
        "kev": bool(finding.threat.kev_listed),
        "kev_action": raw.get("kev_required_action"),
        "kev_due": raw.get("kev_due_date"),
        "ransomware": str(raw.get("kev_ransomware") or "").lower() == "known",
        "exploited": bool(finding.threat.exploit_demonstrated),
        "epss": finding.threat.epss_score,
        "exposed": asset.internet_facing,
        "priority": priority,
        "score": finding.assessment.astra_score,
        "report_fix": raw.get("remediation"),
        "related": [c.get("cve_id") for c in raw.get("related_cves") or [] if isinstance(c, dict) and not c.get("primary")],
    }


def _where(host: str, ip: str | None, port: int | None, urls: list[str]) -> str:
    parts = [host]
    if ip and ip != host:
        parts.append(f"({ip})")
    if port:
        parts.append(f"port {port}")
    where = " ".join(parts)
    if urls:
        match = re.match(r"\w+://([^/:\s]+)(.*)", urls[0])
        path = match.group(2).strip("/") if match else urls[0]
        if not match or match.group(1).lower() != host.lower() or path:
            where += f", {urls[0]}"
    return where


_PRODUCT_SLUGS = {
    "apache http server": "http_server", "apache httpd": "http_server", "apache tomcat": "tomcat",
    "apache log4j": "log4j", "openssh": "openssh", "openssl": "openssl", "nginx": "nginx",
    "jquery": "jquery", "jquery ui": "jquery_ui", "php": "php", "microsoft iis": "internet_information_services",
}


def _fixed_for(fixed_versions: list[dict], cpe: str | None, product: str | None, installed: str | None) -> str | None:
    """
    The version that fixes the installed one, from NVD's ranges for exactly
    this product. A version is only named when it is certain: same product,
    and newer than the installed version (the range the installed version
    falls in). Otherwise None, and the plan says where to look instead.
    """
    if not fixed_versions:
        return None
    slug = None
    if cpe and cpe.count(":") >= 4:
        slug = cpe.split(":")[4]
    elif product:
        slug = _PRODUCT_SLUGS.get(product.strip().lower()) or re.sub(r"[^a-z0-9]+", "_", product.strip().lower())
    if not slug:
        return None
    candidates = [item for item in fixed_versions if str(item.get("product", "")).lower() == slug]
    upto = [item for item in candidates if not item.get("fixed_in") and item.get("affected_to")]
    candidates = [item for item in candidates if item.get("fixed_in")]
    if installed:
        mine = _version_key(installed)
        candidates = [
            item for item in candidates
            if _version_key(item.get("fixed_in")) > mine
            and (not item.get("affected_from") or _version_key(item["affected_from"]) <= mine)
        ]
    if not candidates:
        # Only "affected up to and including X" is known: newer than X.
        if installed:
            mine = _version_key(installed)
            upto = [item for item in upto if _version_key(item["affected_to"]) >= mine]
        return f">{max(upto, key=lambda item: _version_key(item['affected_to']))['affected_to']}" if upto else None
    return min(candidates, key=lambda item: _version_key(item.get("fixed_in")))["fixed_in"]


def _version_key(version: str | None) -> tuple:
    """'2.4.49' -> (2, 4, 49); '7.4p1' -> (7, 4, 1); unknown -> ()."""
    return tuple(int(part) for part in re.findall(r"\d+", str(version or ""))[:5])


# ============================================================
# Playbooks by weakness
# ============================================================
# Each returns (fix, until_fixed, verify, watch_for) as lists of steps.

def _outdated(f) -> tuple[list[str], list[str], list[str], list[str]]:
    name = f["product"] or "the outdated software"
    installed = f" {f['version']}" if f["version"] and f["product"] else ""
    if f["version"] and not f["product"]:
        name = f"the outdated software (installed version {f['version']})"
    if f["fixed"] and f["fixed"].startswith(">"):
        target = f"to a release newer than {f['fixed'][1:]} (NVD lists versions up to and including {f['fixed'][1:]} as affected{f' by ' + f['cve'] if f['cve'] else ''}); prefer the latest supported release"
    elif f["fixed"]:
        target = f"to {f['fixed']} or later (the first version NVD lists as fixed{f' for ' + f['cve'] if f['cve'] else ''}); prefer the latest supported release of that branch"
    else:
        target = (
            "to the latest supported release; find the first fixed version in the vendor's advisory"
            + (f" for {f['cve']}" if f["cve"] else "")
        )
    fix = [
        f"Upgrade {name}{installed} on {f['where']} {target}.",
        "Apply the upgrade in staging first, run the application's smoke tests, then roll out to production in the agreed change window.",
        f"Upgrade every other host running {name}{installed}, not only the one in this finding (search the asset inventory and package lists)." if f["product"] else "Check the asset inventory for other hosts running the same version and upgrade them too.",
    ]
    if f["related"]:
        fix.append(f"The same upgrade also closes {', '.join(f['related'][:5])}.")
    until = [
        f"Restrict access to {f['target']}" + (f" port {f['port']}" if f["port"] else "") + " to known source addresses (firewall or security group allow-list).",
        "Disable the vulnerable module or feature if the advisory names one, and put a WAF/IPS rule for the CVE in blocking mode.",
    ]
    verify = [
        f"Confirm the installed version on {f['target']} is the fixed one: {_version_command(name)}.",
        f"Re-scan {f['target']} with the same scanner/plugin that reported it; the finding must not reappear.",
    ]
    watch = [f"Requests or processes matching public exploits for {f['cve']} in web, IDS and EDR logs." if f["cve"] else "Unexpected child processes, new admin accounts or outbound connections from the host."]
    return fix, until, verify, watch


def _version_command(product: str) -> str:
    p = product.lower()
    for key, how in (
        ("apache http", "run `httpd -v` (or `apache2 -v`)"), ("nginx", "run `nginx -v`"), ("openssh", "run `sshd -V` / `ssh -V` on the host"),
        ("openssl", "run `openssl version`"), ("php", "run `php -v`"), ("tomcat", "run `bin/version.sh`"),
        ("log4j", "run `find / -name 'log4j-core-*.jar'`"), ("mysql", "run `SELECT VERSION();`"),
        ("postgres", "run `SELECT version();`"), ("redis", "run `redis-server --version`"),
        ("jquery", "open the deployed jquery*.js and read the version in its header (or run `jQuery.fn.jquery` in the browser console)"),
        ("jenkins", "open Manage Jenkins → About Jenkins"), ("iis", "check the IIS version in Server Manager or the registry"),
    ):
        if key in p:
            return how
    return "check the version reported by its package manager or admin console"


def _sqli(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Rewrite the database query behind {where} as a parameterised query (prepared statement): no user input may be concatenated into SQL. Examples: Java `PreparedStatement`, .NET `SqlCommand` with parameters, Python `cursor.execute(sql, params)`, PHP PDO `prepare()/execute()`.",
            "Search the codebase for other queries built with string concatenation or formatting and fix them the same way.",
            "Give the application's database account only the rights it needs (no DBA/owner role; no access to other schemas).",
            "If data was extracted during the test, treat it as a data exposure: identify the tables read and follow the incident steps below.",
        ],
        [
            f"Enable a WAF rule set for SQL injection (e.g. OWASP CRS) in blocking mode for {f['host']}.",
            "Validate the affected parameter against an allow-list (type, length, format) at the API boundary.",
        ],
        [
            f"Repeat the tester's payload against {where}; the response must not change or show a database error.",
            "Run sqlmap or the scanner's SQL injection check against the same parameter; it must report no injection.",
        ],
        ["SQL keywords, quotes or `UNION SELECT` in request parameters; database errors in application logs; unusually large query results."],
    )


def _xss(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Encode every user-supplied value for the context it is written into on {where} (HTML body, attribute, JavaScript, URL); use the template engine's auto-escaping and do not bypass it.",
            "Sanitise any rich text with a maintained library (e.g. DOMPurify) before storing or rendering it.",
            "Add a Content-Security-Policy that blocks inline script: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`.",
            "Set session cookies `HttpOnly; Secure; SameSite=Lax` so a script cannot read them.",
        ],
        [f"Enable the WAF's XSS rules for {f['host']}; for stored XSS, remove the injected content already in the database."],
        [f"Submit `<script>alert(1)</script>` and `\"><img src=x onerror=alert(1)>` to {where}; they must be displayed as text, not executed."],
        ["`<script`, `onerror=` or `javascript:` in request parameters and stored content."],
    )


def _path_traversal(f):
    return (
        [
            f"Fix the file access on {f['where']}: resolve requested paths against a fixed base directory and reject any path that leaves it (`..`, encoded `%2e%2e`, absolute paths).",
            "Serve files by an internal id from an allow-list rather than by a path from the request.",
        ] + ([f"Upgrade {f['product']} {f['version'] or ''} to {f['fixed'] or 'a fixed release'}."] if f["product"] else []),
        ["Block `../`, `..%2f` and `%2e%2e` in URLs at the WAF or reverse proxy; run the service with read access only to its own directory."],
        [f"Request `{(f['url'] or 'https://' + f['host']).rstrip('/')}/..%2f..%2f..%2fetc/passwd`; it must return 400/404, never file contents."],
        ["`../` or `%2e%2e` sequences in access logs, especially with 200 responses."],
    )


def _default_creds(f):
    return (
        [
            f"Change the default/weak credentials on {f['where']} to a unique password of at least 16 random characters stored in the password manager, today.",
            "Disable or rename default accounts that are not needed; enforce MFA for every administrative login.",
            f"Restrict the management interface of {f['host']} to the admin network or VPN.",
            "Review the system's audit log since deployment for logins with the default account and treat any unknown one as an incident.",
        ],
        [f"Block access to the management interface of {f['target']} from all networks except the admin VPN until the password is changed."],
        ["Try the default credentials again (the tester's login); they must be rejected."],
        ["Successful logins with default account names; logins from unknown addresses; new administrator accounts."],
    )


def _tls(f):
    target = f"{f['target']}:{f['port'] or 443}"
    return (
        [
            f"On {f['where']}, allow only TLS 1.2 and 1.3 and disable TLS 1.0/1.1 and SSLv3.",
            "Example settings — nginx: `ssl_protocols TLSv1.2 TLSv1.3;` · Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3` · IIS: disable TLS 1.0/1.1 under SCHANNEL\\Protocols in the registry (or IIS Crypto).",
            "Allow only AEAD cipher suites (AES-GCM, ChaCha20-Poly1305); remove 3DES, RC4 and CBC-SHA1 suites.",
            "Renew certificates signed with SHA-1 or keys under 2048 bits.",
        ],
        ["None needed for a short delay: this is a configuration change with low exploitation likelihood; schedule it in the next change window."],
        [f"`openssl s_client -connect {target} -tls1` and `-tls1_1` must fail; `nmap --script ssl-enum-ciphers -p {f['port'] or 443} {f['target']}` must show only TLS 1.2/1.3 with grade A ciphers."],
        ["Clients that still negotiate old protocols (check before switching off, to avoid breaking legacy integrations)."],
    )


def _headers(f):
    return (
        [
            f"Add these response headers on {f['host']} (at the reverse proxy or web server so every response gets them):",
            "`Strict-Transport-Security: max-age=31536000; includeSubDomains`",
            "`Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` (tune script/style sources to the site)",
            "`X-Content-Type-Options: nosniff` · `Referrer-Policy: strict-origin-when-cross-origin` · `X-Frame-Options: DENY`",
        ],
        ["Not needed: low risk on its own; include it in the next release."],
        [f"`curl -sI https://{f['host']}/` must list each header; securityheaders.com should grade the site A."],
        ["—"],
    )


def _idor(f):
    where = f["url"] or f["where"]
    return (
        [
            f"On {where}, check on the server that the signed-in user owns (or may access) the object id in every request, for read, update and delete.",
            "Centralise the check (one authorisation function or middleware) instead of per endpoint, and use unguessable ids (UUIDs) as a second layer.",
            "Add automated tests that request another user's object and expect 403/404.",
        ],
        ["Log and alert on requests for ids not owned by the caller; rate-limit enumeration of ids."],
        [f"With user A's session request user B's object on {where}; the server must return 403/404."],
        ["Sequential id enumeration from one session; many 403s from a single user."],
    )


def _smb(f):
    return (
        [
            f"Install the Microsoft security update for MS17-010 on {f['where']} (Windows Update / WSUS; for Windows 7/2008 R2 KB4012212 or a later monthly rollup).",
            "Disable SMBv1: `Set-SmbServerConfiguration -EnableSMB1Protocol $false` (and remove the SMB1 feature).",
            "Block TCP 445/139 between user networks and servers except where file sharing is required.",
        ],
        [f"Isolate {f['target']} from user subnets with a firewall rule on TCP 445 until patched."],
        [f"`nmap -p445 --script smb-vuln-ms17-010 {f['target']}` must report the host as not vulnerable; `Get-SmbServerConfiguration | Select EnableSMB1Protocol` must be False."],
        ["IDS alerts for EternalBlue/DoublePulsar; new services or scheduled tasks; SMB traffic spikes between workstations."],
    )


def _log4j(f):
    return (
        [
            f"Upgrade Log4j on {f['where']} to 2.17.1 or later (2.12.4 for Java 7, 2.3.2 for Java 6) in every application and bundled dependency.",
            "Find all copies: `find / -name 'log4j-core-*.jar'` and scan inside WAR/JAR/EAR files (e.g. with a Log4Shell scanner); rebuild and redeploy affected applications.",
        ],
        ["If you cannot upgrade today: remove the JndiLookup class (`zip -q -d log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class`) and block outbound LDAP/RMI (TCP 389, 636, 1099) from the server."],
        ["Re-scan with the Log4Shell check; confirm no log4j-core jar older than 2.17.1 remains on the host."],
        ["`${jndi:` (and obfuscated forms such as `${${lower:j}ndi:`) in any log; outbound LDAP/RMI/DNS connections from Java processes."],
    )


def _generic(f):
    fix = []
    if f["report_fix"]:
        fix.append(f"Do what the testers recommended for {f['where']}: {f['report_fix'].rstrip('.')}.")
    if f["cve"]:
        fix.append(
            f"Apply the vendor's security update for {f['cve']} on {f['where']}"
            + (f" (fixed in {f['fixed']})" if f["fixed"] else "; the vendor advisory linked from NVD names the fixed version")
            + "."
        )
    if not fix:
        fix.append(f"Assign an engineer to reproduce '{f['title']}' on {f['where']} from the report's evidence and agree the fix with the system owner.")
    return (
        fix,
        [f"Limit network access to {f['target']}" + (f" port {f['port']}" if f["port"] else "") + " to the users and systems that need it until the fix is deployed."],
        [f"Re-test {f['where']} with the method in the report's evidence; the issue must no longer reproduce."],
        ["Unusual access to the affected service in its logs."],
    )


_PLAYBOOKS = [
    (lambda f: "log4j" in f["text"] or f["cve"] in {"CVE-2021-44228", "CVE-2021-45046"}, _log4j),
    (lambda f: "ms17-010" in f["text"] or "eternalblue" in f["text"] or "smbv1" in f["text"] or f["cve"] == "CVE-2017-0144", _smb),
    (lambda f: _is_outdated(f), _outdated),
    (lambda f: f["cwe"] == "CWE-89" or "sql injection" in f["text"], _sqli),
    (lambda f: f["cwe"] == "CWE-79" or "cross-site scripting" in f["text"] or "xss" in f["text"], _xss),
    (lambda f: f["cwe"] in {"CWE-639", "CWE-284", "CWE-285", "CWE-862"} or "idor" in f["text"] or "direct object" in f["text"], _idor),
    (lambda f: f["cwe"] in {"CWE-798", "CWE-1392", "CWE-521", "CWE-1393"} or "default credential" in f["text"] or "default password" in f["text"], _default_creds),
    (lambda f: f["cwe"] in {"CWE-326", "CWE-327"} or re.search(r"\btls ?1\.[01]\b|\bssl ?v?[23]\b|weak cipher|sweet32", f["text"]) is not None, _tls),
    (lambda f: f["cwe"] in {"CWE-693", "CWE-1021"} or "security header" in f["text"], _headers),
    (lambda f: f["cwe"] in {"CWE-22", "CWE-23"} or "path traversal" in f["text"] or "directory traversal" in f["text"], _path_traversal),
    (lambda f: f["product"] and f["version"] or f["cwe"] == "CWE-1104" or "outdated" in f["text"] or "end of life" in f["text"], _outdated),
]


# ============================================================
# Plans
# ============================================================

def _is_outdated(f) -> bool:
    """The finding is about running an old version, not about a coding flaw."""
    title = f["title"].lower()
    return bool(
        re.search(r"outdated|end[- ]of[- ]life|eol|unsupported|obsolete|vulnerable version|"
                  r"missing (?:security )?(?:update|patch)|out of date|old version|vulnerable (?:\w+ ){0,3}(?:library|component|software|server)", title)
        or (f["product"] and f["version"] and (f["cwe"] in (None, "CWE-1104", "CWE-1395")))
    )


def finding_plan(finding: CanonicalFinding, today: date | None = None) -> dict[str, Any]:
    """The specific remediation plan for one finding."""
    today = today or date.today()
    f = _facts(finding)
    builder = next((build for test, build in _PLAYBOOKS if test(f)), _generic)
    fix, until, verify, watch = builder(f)

    # Version-based playbooks name the fix; a KEV entry adds CISA's action.
    if f["kev"] and f["kev_action"]:
        fix.append(f"CISA's required action for {f['cve']}: {f['kev_action'].rstrip('.')}.")
    if f["report_fix"] and builder is not _generic and f["report_fix"].lower() not in " ".join(fix).lower():
        fix.append(f"Testers' recommendation: {f['report_fix'].rstrip('.')}.")

    deadline, deadline_reason = _deadline(f, today)
    return {
        "finding_id": finding.finding_id,
        "title": f["title"],
        "where": f["where"],
        "priority": f["priority"],
        "urgency": _urgency(f),
        "deadline": deadline.isoformat(),
        "deadline_reason": deadline_reason,
        "owner": f"Team that runs {f['host']}" + (" (with the application developers)" if builder in (_sqli, _xss, _idor) else ""),
        "fix": fix,
        "until_fixed": until,
        "verify": verify,
        "watch_for": watch,
        "basis": [
            item for item in (
                (f"NVD: affected up to {f['fixed'][1:]}" if f["fixed"].startswith(">") else f"NVD fixed version {f['fixed']}")
                if f["fixed"] and builder in (_outdated, _generic) else None,
                f"CISA KEV due date {f['kev_due']}" if f["kev"] and f["kev_due"] else None,
                "exploited during the test" if f["exploited"] else None,
                "internet-facing" if f["exposed"] else None,
            ) if item
        ],
    }


def _urgency(f) -> str:
    if (f["kev"] or f["exploited"]) and f["exposed"] is not False and f["priority"] == "HIGH":
        return "CRITICAL"
    return f["priority"]


def _deadline(f, today: date) -> tuple[date, str]:
    urgency = _urgency(f)
    days = FIX_DAYS.get(urgency, 30)
    due = today + timedelta(days=days)
    reason = {
        "CRITICAL": "known exploited (CISA KEV) or exploited in the test, on an exposed asset: 48 hours",
        "HIGH": "high priority: 7 days",
        "MEDIUM": "medium priority: 30 days",
        "LOW": "low priority: 90 days",
    }[urgency]
    if f["kev"] and f["kev_due"]:
        try:
            cisa = datetime.strptime(str(f["kev_due"])[:10], "%Y-%m-%d").date()
        except ValueError:
            cisa = None
        if cisa and cisa < due:
            if cisa < today:
                return today, f"CISA's due date ({cisa.isoformat()}) has passed: fix immediately"
            return cisa, f"CISA KEV due date ({cisa.isoformat()})"
    return due, reason


def programme(findings: list[CanonicalFinding], today: date | None = None) -> dict[str, Any]:
    """
    The plan for the whole report: time-boxed waves of fixes and a crisis
    playbook for the findings most likely to be exploited.
    """
    today = today or date.today()
    plans = [finding_plan(f, today) for f in findings]
    by_id = {p["finding_id"]: p for p in plans}
    facts = {f.finding_id: _facts(f) for f in findings}

    waves = []
    for urgency, label, window in (
        ("CRITICAL", "Immediately", "within 48 hours"),
        ("HIGH", "This week", "within 7 days"),
        ("MEDIUM", "This month", "within 30 days"),
        ("LOW", "This quarter", "within 90 days"),
    ):
        items = sorted((p for p in plans if p["urgency"] == urgency), key=lambda p: p["deadline"])
        if items:
            waves.append({
                "urgency": urgency,
                "label": label,
                "window": window,
                "items": [
                    {"finding_id": p["finding_id"], "title": p["title"], "where": p["where"],
                     "action": p["fix"][0], "deadline": p["deadline"], "owner": p["owner"], "verify": p["verify"][0]}
                    for p in items
                ],
            })

    # Crisis playbook: findings an attacker is most likely to use first.
    crisis_ids = [
        f.finding_id for f in findings
        if facts[f.finding_id]["kev"] or facts[f.finding_id]["exploited"]
        or (facts[f.finding_id]["epss"] or 0) >= 0.5
    ]
    scenarios = []
    for finding_id in crisis_ids[:12]:
        f = facts[finding_id]
        p = by_id[finding_id]
        scenarios.append({
            "finding_id": finding_id,
            "title": f["title"],
            "where": f["where"],
            "why": ", ".join(filter(None, [
                f"{f['cve']} is on CISA's Known Exploited Vulnerabilities list" if f["kev"] else None,
                "used in ransomware campaigns (CISA)" if f["ransomware"] else None,
                "the testers exploited it" if f["exploited"] else None,
                f"EPSS {round((f['epss'] or 0) * 100)}% chance of exploitation in 30 days" if (f["epss"] or 0) >= 0.5 else None,
            ])),
            "detect": p["watch_for"],
            "contain": _containment(f),
            "evidence": _evidence(f),
        })

    exposed_open = [p for p in plans if p["urgency"] in ("CRITICAL", "HIGH")]
    return {
        "generated_on": today.isoformat(),
        "summary": {
            "findings": len(plans),
            "immediate": sum(1 for p in plans if p["urgency"] == "CRITICAL"),
            "this_week": sum(1 for p in plans if p["urgency"] == "HIGH"),
            "this_month": sum(1 for p in plans if p["urgency"] == "MEDIUM"),
            "this_quarter": sum(1 for p in plans if p["urgency"] == "LOW"),
        },
        "waves": waves,
        "crisis": {
            "scenarios": scenarios,
            "roles": [
                {"role": "Incident lead", "does": "Decides on containment, keeps the timeline, calls the meetings below. Named before this plan is approved."},
                {"role": "System owners", "does": f"Apply containment and fixes on the affected hosts ({', '.join(sorted({by_id[i]['where'].split(',')[0] for i in crisis_ids[:6]})) or 'see the waves above'})."},
                {"role": "Security operations", "does": "Watches for the signs listed per scenario, preserves evidence, confirms each fix by re-test."},
                {"role": "Management / legal", "does": "Approves outages and external notification; owns communication with customers and regulators."},
            ],
            "timeline": [
                {"when": "0–1 hour", "do": "Confirm the alert, open an incident ticket, name the incident lead, start a written timeline (UTC times)."},
                {"when": "1–4 hours", "do": "Contain: apply the containment steps for the affected finding below; preserve evidence before rebuilding anything."},
                {"when": "Within 6 hours", "do": "Report the incident where the law requires it (in India, CERT-In requires reporting of covered cyber incidents within 6 hours); inform the data protection officer if personal data may be affected."},
                {"when": "24–72 hours", "do": "Eradicate (patch, rebuild from known-good images, rotate credentials and keys), then restore service under heightened monitoring."},
                {"when": "Within 2 weeks", "do": "Lessons-learned review: root cause, why it was not found earlier in the SDLC, and the controls that change."},
            ],
            "decision_rules": [
                "Findings in the 'Immediately' wave cannot be risk-accepted; only a dated, compensating control approved by management may delay them.",
                "If a fix misses its deadline, the system owner records why, the compensating control in place, and a new date; the incident lead reviews it.",
                f"{len(exposed_open)} high-urgency finding{'s' if len(exposed_open) != 1 else ''} must be re-tested after the fix; a finding is closed only when the re-test passes.",
            ],
        },
    }


def _containment(f) -> list[str]:
    target = f["target"]
    steps = [f"Isolate {f['where']} from the network (EDR isolation or firewall deny-all except the management jump host)."]
    if f["exposed"]:
        steps.append(f"Remove public access to {target}" + (f" port {f['port']}" if f["port"] else "") + " at the perimeter firewall / load balancer.")
    if "citrix" in f["text"] or "session" in f["text"] or f["cve"] == "CVE-2023-4966":
        steps.append("Terminate all active sessions (e.g. `kill aaa session -all`, `kill icaconnection -all` on Citrix) and force re-authentication.")
    if "credential" in f["text"] or "password" in f["text"] or "exchange" in f["text"]:
        steps.append("Reset the passwords and revoke the tokens of accounts that used the system; rotate service-account secrets.")
    steps.append("Rotate keys and certificates stored on the host if compromise is confirmed, and rebuild it from a known-good image rather than cleaning it.")
    return steps


def _evidence(f) -> list[str]:
    return [
        f"Memory image and disk snapshot of {f['target']} before shutdown or rebuild.",
        "Web/application, authentication, firewall and EDR logs for at least the last 30 days (export them off the host).",
        "List of running processes, network connections, scheduled tasks/cron and local accounts at the time of detection.",
    ]
