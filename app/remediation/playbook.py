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
from app.remediation.ssvc import decide as ssvc_decide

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


def _auth(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Enforce authentication and authorisation on the server for every page and API call of {where}: each request must carry a valid server-side session, and the server must check the caller's role before acting. Never decide access from values the client sends (hidden fields, response flags, cookies it can edit).",
            "Put the check in one place (a filter, middleware or base controller) that runs before every handler, deny by default, and list the few public pages explicitly.",
            "For user and account management (create, change role, reset password), allow only administrators, and record who did what in an audit log.",
            "Add automated tests that call each protected page without a session and with a low-privilege user; all must return 401/403.",
        ],
        [f"Restrict {f['target']} to the internal network or VPN until the fix is deployed, and review the audit log for accounts or actions created without a valid login."],
        [f"Replay the testers' requests against {where} without a session cookie and with a normal user's session: every protected page and action must return 401/403 or redirect to login."],
        ["Requests to protected pages without a session; accounts created or roles changed outside the admin workflow."],
    )


def _session(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Session handling on {where}: create a new session ID at login (ASP.NET: abandon the old session and issue a new ASP.NET_SessionId/forms ticket after authentication) so an ID set before login is never reused.",
            "On logout, destroy the session on the server (Session.Abandon() and expire the authentication cookie), not only in the browser.",
            "Expire idle sessions after 15–30 minutes and all sessions after a maximum lifetime (e.g. 8 hours).",
            "Limit each user to one active session, or show and allow ending other sessions, if the business requires it.",
        ],
        ["Shorten the session timeout now (web.config `<sessionState timeout=\"15\">`) and force re-login for administrative actions."],
        [f"Log in, copy the session cookie, log out, then replay a request with the old cookie on {where}: it must be rejected. Log in twice from two browsers: the policy must apply. The session ID before and after login must differ."],
        ["The same session ID used from different IP addresses; requests with a session ID after its logout."],
    )


def _cookies(f):
    return (
        [
            f"Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on every session and authentication cookie issued by {f['where']}.",
            "ASP.NET: in web.config set `<httpCookies requireSSL=\"true\" httpOnlyCookies=\"true\" sameSite=\"Lax\" />` and `<forms requireSSL=\"true\" />`; other stacks: set the flags where the cookie is created.",
            "Serve the site only over HTTPS, otherwise Secure cookies are not sent.",
        ],
        ["Not needed for a short delay: low risk on its own; include it in the next release."],
        [f"`curl -sI https://{f['host']}/` (and the login response) must show each Set-Cookie with Secure, HttpOnly and SameSite."],
        ["—"],
    )


def _csrf(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Add an anti-CSRF token to every state-changing request on {where} and validate it on the server (ASP.NET Web Forms: `ViewStateUserKey = Session.SessionID` in the page base class; MVC: `[ValidateAntiForgeryToken]`).",
            "Set session cookies `SameSite=Lax` as a second layer, and accept state changes only by POST.",
        ],
        ["Not needed for a short delay if users are internal; otherwise add SameSite=Strict to the session cookie now."],
        [f"Submit a state-changing form on {where} from another origin (an HTML page on another host) with a valid session: the server must reject it."],
        ["State-changing requests whose Referer/Origin is another site."],
    )


def _credentials(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Login protection on {where}: lock or slow down an account after 5 failed attempts (e.g. 15-minute lockout or growing delay), and rate-limit login attempts per IP address.",
            "Return the same message and timing for 'unknown user' and 'wrong password' so usernames cannot be discovered.",
            "Password policy: at least 12 characters, check new passwords against a breached-password list, no forced periodic change without cause (NIST SP 800-63B).",
            "Offer or require multi-factor authentication for administrators.",
        ],
        ["Put a CAPTCHA or WAF rate limit on the login page until the lockout is in place."],
        [f"Try 10 wrong passwords for one account on {where}: the account must lock or slow down. Try an existing and a non-existing username: the responses must be identical."],
        ["Many failed logins from one IP or for one account; logins from unusual locations after failures."],
    )


def _cleartext(f):
    where = f["url"] or f["where"]
    return (
        [
            f"Serve {where} only over HTTPS: redirect all HTTP to HTTPS and send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            "Make sure the login form posts to an https:// URL, and never put passwords in URLs, logs or hidden fields.",
            "If the application hashes the password in the browser instead, still use HTTPS: client-side hashing alone can be replayed.",
        ],
        ["Block plain HTTP (port 80) to the login page at the firewall or reverse proxy until the redirect is in place."],
        [f"`curl -sI http://{f['host']}/` must return a redirect to https://; capture a login with the browser's developer tools: the request must go over HTTPS."],
        ["Logins arriving over HTTP."],
    )


def _certificate(f):
    target = f"{f['target']}:{f['port'] or 443}"
    return (
        [
            f"Replace the certificate on {f['where']} with one issued by a trusted CA (public CA, or the organisation's internal CA for internal hosts) that matches the host name, and install the full chain.",
            "For SQL Server, set the certificate in SQL Server Configuration Manager → Network Configuration → Protocols → Certificate, and enable Force Encryption.",
            "Track expiry dates and renew automatically (ACME/internal PKI).",
        ],
        ["Not needed for a short delay on internal hosts; tell users not to accept certificate warnings."],
        [f"`openssl s_client -connect {target} -showcerts` must show a trusted issuer, a matching name and a valid date range, with no verification error."],
        ["Certificate warnings accepted by users; unexpected certificates on the same host (possible interception)."],
    )


def _smb_signing(f):
    return (
        [
            f"Require SMB signing on {f['where']}: Group Policy → Computer Configuration → Windows Settings → Security Settings → Local Policies → Security Options → 'Microsoft network server: Digitally sign communications (always)' = Enabled (and the same for 'client').",
            "Or by PowerShell on each server: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force`. On Samba: `server signing = mandatory` in smb.conf.",
            "Apply to every listed host, ideally through one GPO linked to the servers' OU.",
        ],
        ["Block SMB (TCP 445) from user subnets to servers that do not need file sharing."],
        [f"`nmap -p445 --script smb2-security-mode {f['target']}` must report 'Message signing enabled and required'."],
        ["NTLM authentications relayed between hosts; SMB sessions from unexpected hosts."],
    )


def _disclosure(f):
    text = f["text"]
    if "icmp" in text:
        fix = [
            f"Block ICMP timestamp requests (type 13) and replies (type 14) on {f['where']}: Windows Firewall `netsh advfirewall firewall add rule name=\"Block ICMP timestamp\" protocol=icmpv4:13,any dir=in action=block`; Linux `iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP`.",
            "Or block types 13/14 at the perimeter firewall for all listed hosts.",
        ]
        verify = [f"`nmap -sn -PP {f['target']}` (ICMP timestamp ping) must get no reply."]
    elif "sql server" in text or "1434" in text:
        fix = [
            f"Stop the SQL Server Browser service on {f['where']} if clients connect on a fixed port (`sc config SQLBrowser start= disabled`), or block UDP 1434 from untrusted networks.",
            "Hide the instance: SQL Server Configuration Manager → Protocols → Properties → Hide Instance = Yes.",
        ]
        verify = [f"`nmap -sU -p1434 --script ms-sql-info {f['target']}` must return no instance or version details."]
    elif "os fingerprint" in text:
        fix = [f"Reduce what {f['where']} reveals: close unused ports, remove service banners, and filter it behind a firewall so only required ports answer."]
        verify = [f"`nmap -O {f['target']}` should no longer identify the operating system with high confidence."]
    else:
        fix = [
            f"Remove version details from {f['where']}: server banners and headers (IIS: remove `Server` and `X-Powered-By`/`X-AspNet-Version` with `<httpRuntime enableVersionHeader=\"false\" />` and URL Rewrite; MySQL: restrict port 3306 to application servers).",
            "Show generic error pages instead of stack traces or product versions.",
        ]
        verify = [f"`curl -sI http://{f['host']}/` and an `nmap -sV` scan must not show product versions."]
    return (
        fix,
        ["Not needed for a short delay: low risk on its own; include it in the next hardening change."],
        verify,
        ["Repeated scanning of the host (many ports or probes from one source)."],
    )


def _http_methods(f):
    return (
        [
            f"Disable TRACE and unneeded methods on {f['where']}: IIS → Request Filtering → HTTP Verbs → deny TRACE, TRACK (and OPTIONS if CORS is not used); Apache `TraceEnable off`; nginx `if ($request_method !~ ^(GET|HEAD|POST)$) {{ return 405; }}`.",
        ],
        ["Not needed for a short delay: low risk on its own."],
        [f"`curl -i -X TRACE http://{f['host']}/` must return 405 or 501; `nmap -p80,443 --script http-methods {f['target']}` must not list TRACE."],
        ["—"],
    )


def _default_page(f):
    return (
        [
            f"Remove the IIS default site and welcome page (iisstart.htm) from {f['where']}, or stop the 'Default Web Site' if it is not used.",
            "Bind only the required site to its host name; return 404 for requests to the bare IP address.",
        ],
        ["Not needed for a short delay: low risk on its own."],
        [f"`curl -s http://{f['target']}/` must not return the IIS welcome page."],
        ["—"],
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


# Plans by weakness type (the finding's CWE: from the report, NVD or ASTRA's
# reading of its title). Checked before any word search of the text, whose
# descriptions mention other weaknesses as consequences ("...enables XSS").
_BY_CWE = {
    "CWE-89": "_sqli", "CWE-79": "_xss", "CWE-22": "_path_traversal", "CWE-23": "_path_traversal",
    "CWE-639": "_idor", "CWE-287": "_auth", "CWE-306": "_auth", "CWE-862": "_auth", "CWE-285": "_auth",
    "CWE-284": "_auth", "CWE-863": "_auth",
    "CWE-613": "_session", "CWE-384": "_session", "CWE-1018": "_session",
    "CWE-1004": "_cookies", "CWE-614": "_cookies", "CWE-352": "_csrf",
    "CWE-521": "_credentials", "CWE-307": "_credentials", "CWE-204": "_credentials",
    "CWE-798": "_default_creds", "CWE-1392": "_default_creds", "CWE-1393": "_default_creds",
    "CWE-319": "_cleartext", "CWE-295": "_certificate", "CWE-326": "_tls", "CWE-327": "_tls",
    "CWE-693": "_headers", "CWE-1021": "_headers", "CWE-294": "_smb_signing",
    "CWE-200": "_disclosure", "CWE-749": "_http_methods", "CWE-1188": "_default_page",
}

_PLAYBOOKS = [
    (lambda f: "log4j" in f["title"].lower() or f["cve"] in {"CVE-2021-44228", "CVE-2021-45046"}, _log4j),
    (lambda f: re.search(r"ms17-010|eternalblue|smbv1", f["title"].lower()) is not None or f["cve"] == "CVE-2017-0144", _smb),
    (lambda f: _is_outdated(f), _outdated),
    (lambda f: f["cwe"] in _BY_CWE, lambda f: globals()[_BY_CWE[f["cwe"]]](f)),
    (lambda f: "smb signing" in f["title"].lower(), _smb_signing),
    (lambda f: re.search(r"trace|http methods", f["title"].lower()) is not None, _http_methods),
    (lambda f: re.search(r"default (?:install|web server)? ?page|unconfigured", f["title"].lower()) is not None, _default_page),
    (lambda f: re.search(r"disclos|fingerprint|version discloser|banner", f["title"].lower()) is not None, _disclosure),
    (lambda f: f["cwe"] in {"CWE-16", "CWE-2"}, _default_page),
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


# Root-cause theme (findings with one theme are fixed by one piece of work)
# and typical effort: S = configuration change (hours), M = upgrade or
# focused change (days), L = application code change (a sprint).
THEMES = {
    "access": ("Enforce authentication and authorisation on the server", "L"),
    "session": ("Fix session management", "M"),
    "credentials": ("Protect logins and passwords", "M"),
    "injection": ("Validate and encode untrusted input", "L"),
    "transport": ("Encrypt connections with trusted TLS", "S"),
    "patching": ("Upgrade outdated software", "M"),
    "network": ("Harden network protocols", "S"),
    "hardening": ("Harden the web server configuration", "S"),
    "disclosure": ("Stop disclosing system details", "S"),
    "other": ("Fix individually", "M"),
}
_BUILDER_THEME = {
    "_auth": "access", "_idor": "access", "_default_creds": "credentials", "_credentials": "credentials",
    "_session": "session", "_cookies": "session", "_csrf": "session",
    "_sqli": "injection", "_xss": "injection", "_path_traversal": "injection",
    "_cleartext": "transport", "_certificate": "transport", "_tls": "transport",
    "_outdated": "patching", "_log4j": "patching", "_smb": "patching",
    "_smb_signing": "network", "_headers": "hardening", "_http_methods": "hardening",
    "_default_page": "hardening", "_disclosure": "disclosure", "_generic": "other",
}
EFFORT_POINTS = {"S": 1, "M": 3, "L": 5}


def _builder_for(f):
    for test, build in _PLAYBOOKS:
        if test(f):
            if build.__name__ == "<lambda>":
                name = _BY_CWE[f["cwe"]]
                return globals()[name], name
            return build, build.__name__
    return _generic, "_generic"


def finding_plan(finding: CanonicalFinding, today: date | None = None) -> dict[str, Any]:
    """The specific remediation plan for one finding."""
    today = today or date.today()
    f = _facts(finding)
    builder, builder_name = _builder_for(f)
    fix, until, verify, watch = builder(f)
    theme = _BUILDER_THEME.get(builder_name, "other")
    # An upgrade is an hour's work for a config-only package, but plan days.
    effort = THEMES[theme][1]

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
        "owner": f"Team that runs {f['host']}" + (" (with the application developers)" if theme in ("access", "session", "injection", "credentials") else ""),
        "theme": theme,
        "effort": effort,
        "score": f["score"] or 0,
        "hosts": _hosts(finding),
        "cwe": f["cwe"],
        "ssvc": ssvc_decide(finding),
        "reported": str(finding.vulnerability.reported_severity or "").upper() or None,
        "cvss": finding.vulnerability.cvss_score,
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


def _hosts(finding: CanonicalFinding) -> list[str]:
    raw = finding.raw_fields or {}
    hosts = [h for h in (raw.get("asset_ips") or []) + (raw.get("hostnames") or []) if isinstance(h, str)]
    first = finding.asset.asset_ip or finding.asset.hostname or finding.asset.asset_name
    return list(dict.fromkeys(([first] if first else []) + hosts))[:12]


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
