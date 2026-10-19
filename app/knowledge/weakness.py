"""
Weakness type (CWE) from a finding's own words.

Many VAPT findings name the weakness ("SQL injection in the login form")
without a CWE ID. The CWE is then read from the title, or failing that
the description, with a fixed table of well-known weakness names. Each
entry also names the MITRE CTID vulnerability class used to suggest ATT&CK
techniques (app/knowledge/attack_mapping.py).

This is classification of what the report says, not new evidence: the
result is labelled "inferred from the finding text", and an explicit CWE
in the report or from NVD always wins.
"""

import re

# (pattern, CWE, name, CTID capability group). Order matters: specific
# names come before the general ones they contain.
WEAKNESSES: list[tuple[str, str, str, str]] = [
    # Session and cookie findings first: their descriptions mention XSS and
    # CSRF as consequences, which must not decide the weakness.
    (r"\bcookies?\s+(?:attributes?|flags?)\s+(?:missing|not\s+set)|\bmissing\s+(?:secure|httponly)\s+(?:flag|attribute)|\bcookie\s+without\s+(?:the\s+)?(?:secure|httponly)", "CWE-1004", "Sensitive Cookie Without 'HttpOnly' Flag", "other"),
    (r"\bsession\s+(?:not\s+invalidated|not\s+terminated|does\s+not\s+expire|timeout)|\binsufficient\s+session\s+expiration|\blogout\s+does\s+not", "CWE-613", "Insufficient Session Expiration", "auth_bypass"),
    (r"\b(?:multiple|concurrent|simultaneous)\s+(?:concurrent\s+)?sessions?", "CWE-1018", "Concurrent Sessions Not Restricted", "other"),
    (r"\buser(?:name)?\s+enumeration|\baccount\s+enumeration", "CWE-204", "Observable Response Discrepancy", "other"),
    (r"\b(?:weak|no|missing|insufficient)\s+account\s+lockout|\baccount\s+lockout\s+policy", "CWE-307", "Improper Restriction of Excessive Authentication Attempts", "auth_bypass"),
    (r"\bself[- ]signed\s+certificate|\b(?:missing|invalid|untrusted|expired)\s+(?:tls/ssl|ssl/tls|ssl|tls)\s+certificate|\bcertificate\s+(?:validation|not\s+trusted)", "CWE-295", "Improper Certificate Validation", "other"),
    (r"\baccount\s+(?:validation|creation|registration)\s+bypass", "CWE-862", "Missing Authorization", "access_ctrl"),
    (r"\bdefault\s+(?:install|web\s+server)\s+page|\bweb\s+server\s+unconfigured", "CWE-1188", "Insecure Default Initialization of Resource", "default_cfg"),
    (r"\btrace\s+(?:method|enabled)|\bhttp\s+methods?\s+allowed|\bdangerous\s+http\s+methods", "CWE-749", "Exposed Dangerous Method or Function", "other"),
    (r"\bsql\s*injection|\bsqli\b", "CWE-89", "SQL Injection", "sql_injection"),
    (r"\bos\s+command\s+injection|\bcommand\s+injection|\bshell\s+injection", "CWE-78", "OS Command Injection", "command_injection"),
    (r"\b(?:server[- ]side\s+)?template\s+injection|\bssti\b", "CWE-1336", "Template Injection", "code_injection"),
    (r"\bldap\s+injection", "CWE-90", "LDAP Injection", "inject"),
    (r"\bxpath\s+injection", "CWE-643", "XPath Injection", "inject"),
    (r"\bcode\s+injection|\bremote\s+code\s+execution|\brce\b", "CWE-94", "Code Injection", "code_injection"),
    (r"\bcross[- ]site\s+scripting|\bxss\b", "CWE-79", "Cross-site Scripting", "xss"),
    (r"\bcross[- ]site\s+request\s+forgery|\bcsrf\b|\bxsrf\b", "CWE-352", "Cross-Site Request Forgery", "other"),
    (r"\bserver[- ]side\s+request\s+forgery|\bssrf\b", "CWE-918", "Server-Side Request Forgery", "ssrf"),
    (r"\bxml\s+external\s+entit|\bxxe\b", "CWE-611", "XML External Entity", "xxe"),
    (r"\b(?:insecure\s+)?deserializ", "CWE-502", "Deserialization of Untrusted Data", "untrusted_data"),
    (r"\bpath\s+traversal|\bdirectory\s+traversal|\blocal\s+file\s+inclusion|\blfi\b", "CWE-22", "Path Traversal", "dir_traversal"),
    (r"\bremote\s+file\s+inclusion|\brfi\b", "CWE-98", "Remote File Inclusion", "code_injection"),
    (r"\b(?:unrestricted|arbitrary|insecure)\s+file\s+upload|\bfile\s+upload\s+(?:vulnerab|bypass)", "CWE-434", "Unrestricted File Upload", "unrestricted_upload"),
    (r"\binsecure\s+direct\s+object\s+reference|\bidor\b", "CWE-639", "Insecure Direct Object Reference", "access_ctrl"),
    (r"\bbroken\s+access\s+control|\bauthori[sz]ation\s+bypass|\bmissing\s+authori[sz]ation|\bforced\s+browsing", "CWE-285", "Improper Authorization", "access_ctrl"),
    (r"\bprivilege\s+escalation", "CWE-269", "Improper Privilege Management", "priv_escalation"),
    (r"\bauthentication\s+bypass", "CWE-287", "Improper Authentication", "auth_bypass"),
    (r"\bmissing\s+authentication|\bunauthenticated\s+access|\bno\s+authentication", "CWE-306", "Missing Authentication", "auth_missing"),
    (r"\bdefault\s+(?:credentials|password|admin)|\bfactory\s+default", "CWE-1392", "Default Credentials", "default_cfg"),
    (r"\bhard[- ]?coded\s+(?:credentials|password|secret|key)", "CWE-798", "Hard-coded Credentials", "hardcoded_creds"),
    (r"\bweak\s+password|\bpassword\s+policy|\bbrute[- ]?force|\bno\s+account\s+lockout", "CWE-521", "Weak Password Requirements", "auth_bypass"),
    (r"\bsession\s+fixation", "CWE-384", "Session Fixation", "auth_bypass"),
    (r"\bopen\s+redirect|\bunvalidated\s+redirect", "CWE-601", "Open Redirect", "spoofing_vuln"),
    (r"\bclickjacking|\bui\s+redress", "CWE-1021", "Clickjacking", "spoofing_vuln"),
    (r"\bbuffer\s+overflow|\bstack\s+overflow|\bheap\s+overflow", "CWE-120", "Buffer Overflow", "buffer_overflow"),
    (r"\buse[- ]after[- ]free", "CWE-416", "Use After Free", "use_after_free"),
    (r"\bdenial\s+of\s+service|\bdos\b", "CWE-400", "Uncontrolled Resource Consumption", "dos"),
    (r"\bsmb\s+signing|\bllmnr\b|\bnbt-?ns\b|\bntlm\s+relay", "CWE-294", "Authentication Bypass by Capture-replay", "spoofing_vuln"),
    (r"\b(?:weak|insecure|outdated|deprecated)\s+(?:ssl|tls|cipher)|\bssl\s*v?[23]\b|\btls\s*1\.[01]\b|\bsweet32\b|\bpoodle\b", "CWE-326", "Inadequate Encryption Strength", "other"),
    (r"\bcleartext|\bplain\s*text\s+(?:transmission|protocol|password)|\bunencrypted\s+(?:http|ftp|telnet|protocol)|\btelnet\b", "CWE-319", "Cleartext Transmission of Sensitive Information", "other"),
    (r"\bmissing\s+(?:http\s+)?security\s+headers?|\b(?:x-frame-options|content-security-policy|strict-transport-security)\b", "CWE-693", "Protection Mechanism Failure", "other"),
    (r"\bverbose\s+error|\bstack\s+trace|\binformation\s+(?:disclosure|leak|exposure)|\bsensitive\s+data\s+exposure", "CWE-200", "Exposure of Sensitive Information", "other"),
    (r"\bdirectory\s+listing|\bdirectory\s+index", "CWE-548", "Exposure of Information Through Directory Listing", "other"),
    (r"\b(?:outdated|unsupported|end[- ]of[- ]life|obsolete|unpatched|old|legacy|vulnerable)\s+(?:[\w.-]+\s+){0,2}(?:software|version|component|library|server|service|system|os|operating\s+system|framework|plugin|package)s?\b", "CWE-1104", "Use of Unmaintained Third Party Components", "other"),
    (r"\bsecurity\s+misconfiguration|\bmisconfigur", "CWE-16", "Configuration", "default_cfg"),
]

_COMPILED = [(re.compile(pattern, re.IGNORECASE), cwe, name, group) for pattern, cwe, name, group in WEAKNESSES]

# CWE IDs given by a report or NVD -> CTID class, for ATT&CK suggestions.
CWE_TO_GROUP: dict[str, str] = {cwe: group for _p, cwe, _n, group in WEAKNESSES}
CWE_TO_GROUP.update(
    {
        "CWE-77": "command_injection",
        "CWE-74": "inject",
        "CWE-917": "code_injection",
        "CWE-95": "code_injection",
        "CWE-23": "dir_traversal",
        "CWE-36": "dir_traversal",
        "CWE-284": "access_ctrl",
        "CWE-862": "access_ctrl",
        "CWE-863": "access_ctrl",
        "CWE-288": "auth_bypass",
        "CWE-290": "auth_bypass",
        "CWE-1188": "default_cfg",
        "CWE-121": "buffer_overflow",
        "CWE-122": "buffer_overflow",
        "CWE-119": "memory_corruption",
        "CWE-787": "oob",
        "CWE-125": "oob",
        "CWE-190": "int_overflow",
        "CWE-476": "pointer_deref",
        "CWE-843": "type_confusion",
        "CWE-362": "race_condition",
        "CWE-20": "input_validation",
        "CWE-264": "priv_mgmt",
        "CWE-250": "priv_mgmt",
    }
)


def classify(title: str | None, description: str | None = None) -> dict | None:
    """
    The weakness a finding describes: {"cwe_id", "name", "group", "matched_in"}.
    The title is checked first because descriptions often mention other
    weaknesses ("unlike XSS, this...").
    """
    for field, text in (("title", title), ("description", description)):
        if not text:
            continue
        for pattern, cwe, name, group in _COMPILED:
            if pattern.search(text):
                return {"cwe_id": cwe, "name": name, "group": group, "matched_in": field}
    return None


def group_for_cwe(cwe_id: str | None) -> str | None:
    return CWE_TO_GROUP.get((cwe_id or "").upper())
