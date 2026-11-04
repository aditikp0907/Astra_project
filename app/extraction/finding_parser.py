"""
Rule-based VAPT finding extraction.

Used when AI extraction is not configured (and as its fallback). It must
work across report styles - consultancy reports with numbered finding
sections, scanner exports with one row per issue, and short single-issue
advisories - without inventing anything:

1. Clean the text: drop the table of contents and running headers/footers.
2. Split it into finding blocks at finding headings ("Finding 3: ...",
   "VAPT-004 ...", "4.2 SQL Injection" followed by finding fields, or
   "Title:" labels). Reports without headings fall back to one finding
   per CVE table row, then to a single finding for the whole document.
3. Read each block's fields from labels ("Severity: High", "CVSS Base
   Score: 9.8", "Affected host: ...") rather than from stray words, so
   "high availability" never becomes a HIGH severity.
4. Keep a block only if it carries finding evidence (a severity rating,
   CVE, CWE or CVSS, or a recognised vulnerability with a description or
   recommendation). Methodology and scope sections are discarded.
5. Merge duplicates (the summary table and the detail section of the same
   finding) and keep the richer copy.

Every value comes from the report text. Findings are always marked for
analyst review.
"""

import ipaddress
import re
from typing import Any

from app.extraction.cvss import base_score, find_vector


CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_PATTERN = re.compile(r"\bCWE[-\s]?(\d{1,4})\b", re.IGNORECASE)
IP_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

SEVERITY_WORDS = {
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "med": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "informative": "INFO",
    "information": "INFO",
    "info": "INFO",
    "none": "INFO",
}
_SEVERITY_ALT = (
    r"critical|high|medium|moderate|low|informational|informative|information|info|none"
)

# "Severity: High", "Risk Rating - Critical", "Overall Risk: Medium"
SEVERITY_LABEL = re.compile(
    rf"\b(?:severity|risk(?:\s+(?:rating|level|score|factor))?|criticality|"
    rf"overall\s+risk|threat\s+level|rating|priority)\s*(?:level)?\s*"
    rf"[:\-=|]?\s*\(?({_SEVERITY_ALT})\b",
    re.IGNORECASE,
)
# "SQL Injection (High)", "[CRITICAL] Remote code execution"
SEVERITY_TAG = re.compile(
    rf"[\[(]\s*({_SEVERITY_ALT})\s*[\])]", re.IGNORECASE
)

# "CVSS v3.1 Base Score: 9.8", "CVSS: 7.5", "CVSS Score 6.1 (Medium)",
# never the "3.1" in "CVSS:3.1/AV:N/...".
CVSS_SCORE = re.compile(
    r"\bCVSS(?:\s*v?\s*[234](?:\.\d)?)?(?:\s+base)?(?:\s+score)?\s*[:=\-]?\s*"
    r"(10(?:\.0)?|\d\.\d|\d)(?![\d./])",
    re.IGNORECASE,
)
BASE_SCORE = re.compile(
    r"\bbase\s+score\s*[:=\-]?\s*(10(?:\.0)?|\d\.\d)(?![\d./])",
    re.IGNORECASE,
)

VULNERABILITY_TERMS = [
    ("sql injection", "SQL Injection"),
    ("sqli", "SQL Injection"),
    ("cross-site scripting", "Cross-Site Scripting (XSS)"),
    ("cross site scripting", "Cross-Site Scripting (XSS)"),
    ("xss", "Cross-Site Scripting (XSS)"),
    ("cross-site request forgery", "Cross-Site Request Forgery (CSRF)"),
    ("csrf", "Cross-Site Request Forgery (CSRF)"),
    ("server-side request forgery", "Server-Side Request Forgery (SSRF)"),
    ("ssrf", "Server-Side Request Forgery (SSRF)"),
    ("xml external entity", "XML External Entity (XXE)"),
    ("xxe", "XML External Entity (XXE)"),
    ("remote code execution", "Remote Code Execution"),
    ("command injection", "Command Injection"),
    ("os command injection", "OS Command Injection"),
    ("code injection", "Code Injection"),
    ("ldap injection", "LDAP Injection"),
    ("template injection", "Server-Side Template Injection"),
    ("insecure deserialization", "Insecure Deserialization"),
    ("path traversal", "Path Traversal"),
    ("directory traversal", "Directory Traversal"),
    ("local file inclusion", "Local File Inclusion"),
    ("remote file inclusion", "Remote File Inclusion"),
    ("file upload", "Unrestricted File Upload"),
    ("open redirect", "Open Redirect"),
    ("authentication bypass", "Authentication Bypass"),
    ("broken authentication", "Broken Authentication"),
    ("broken access control", "Broken Access Control"),
    ("authorization bypass", "Authorization Bypass"),
    ("privilege escalation", "Privilege Escalation"),
    ("insecure direct object reference", "Insecure Direct Object Reference (IDOR)"),
    ("idor", "Insecure Direct Object Reference (IDOR)"),
    ("session fixation", "Session Fixation"),
    ("clickjacking", "Clickjacking"),
    ("security misconfiguration", "Security Misconfiguration"),
    ("sensitive data exposure", "Sensitive Data Exposure"),
    ("information disclosure", "Information Disclosure"),
    ("directory listing", "Directory Listing Enabled"),
    ("missing security headers", "Missing Security Headers"),
    ("weak ssl", "Weak SSL/TLS Configuration"),
    ("weak tls", "Weak SSL/TLS Configuration"),
    ("weak cipher", "Weak SSL/TLS Configuration"),
    ("outdated software", "Outdated Software"),
    ("unsupported software", "Unsupported Software"),
    ("end of life", "Unsupported Software"),
    ("weak password", "Weak Password Policy"),
    ("default credentials", "Default Credentials"),
    ("hardcoded credentials", "Hard-coded Credentials"),
    ("hard-coded credentials", "Hard-coded Credentials"),
    ("brute force", "Brute-Force Attack Possible"),
    ("denial of service", "Denial of Service"),
    ("buffer overflow", "Buffer Overflow"),
    ("open port", "Unnecessary Open Port"),
    ("anonymous ftp", "Anonymous FTP Access"),
    ("smb signing", "SMB Signing Not Required"),
    ("rce", "Remote Code Execution"),
]

# Section titles that are never findings, even when numbered.
BOILERPLATE_TITLES = re.compile(
    r"^(?:table of contents|contents|introduction|executive summary|summary|"
    r"management summary|scope(?: of work)?|methodology|approach|"
    r"testing methodology|tools used|tools|conclusion|conclusions|"
    r"appendix|appendices|annexure|disclaimer|confidentiality|"
    r"document (?:control|history|information)|revision history|"
    r"version history|distribution list|glossary|references|"
    r"risk rating(?: methodology| matrix| definitions?)?|severity (?:ratings?|definitions?)|"
    r"(?:summary|overview|list) of (?:findings|vulnerabilities|observations)|"
    r"findings(?: summary| overview)?|vulnerability summary|detailed findings|"
    r"technical findings|recommendations?|limitations|assumptions|"
    r"detailed (?:assessment |vulnerability )?(?:report|findings?)(?: \w+){0,4}|appendix(?: \w+){0,3}|"
    r"risk guidance|tools used|test cases? (?:executed|performed)|"
    r"risk|impact|exploitability|likelihood|description|recommendation|"
    r"engagement (?:details|overview)|project (?:details|overview)|"
    r"about (?:us|the report)|contact(?: details| information)?|sign[- ]?off|"
    r"cvss|owasp top 10.*|target(?:s| details)?|timeline|team)$",
    re.IGNORECASE,
)

# Identifiers that look like finding IDs but are not.
NON_FINDING_ID_PREFIXES = {
    "CVE", "CWE", "CAPEC", "CVSS", "ISO", "RFC", "TLS", "SSL", "PCI", "NIST",
    "SP", "OWASP", "SOC", "TCP", "UDP", "HTTP", "PAGE", "FIG", "TABLE", "IPV",
    "SHA", "MD", "AES", "RSA", "WIN", "KB", "MS", "SANS", "CIS",
}

FINDING_KEYWORD_HEADING = re.compile(
    r"^(?:finding|vulnerability|vuln|issue|observation|weakness)\s*"
    r"(?:#|no\.?|number|id)?\s*[:\-]?\s*([A-Z]{0,6}[-_]?\d{1,4}(?:[.\-_]\d{1,3})?)"
    r"\s*[:.\-)|]*\s*(.{3,160})?$",
    re.IGNORECASE,
)
ID_HEADING = re.compile(
    r"^\[?([A-Z]{1,8}[-_]\d{1,4}(?:[-_.]\d{1,3})?)\]?\s*[:.\-)|]?\s+(.{4,160})$"
)
NUMBERED_HEADING = re.compile(
    r"^(\d{1,2}(?:\.\d{1,2}){0,3})\.?\s+([A-Za-z][^\n]{3,120})$"
)
PLUGIN_HEADING = re.compile(r"^(\d{4,6})\s+-\s+(.{4,160})$")
TITLE_LABEL = re.compile(
    r"^(?:finding|vulnerability|issue|observation)?\s*"
    r"(?:title|name)\s*[:\-]\s*(.{3,160})$",
    re.IGNORECASE,
)

# Field labels that end a multi-line section such as a description.
FIELD_LABELS = (
    r"description|summary|details|observation|overview|impact|business impact|"
    r"technical impact|risk|severity|risk rating|cvss(?:[^\n:]{0,20})?|cwe|cve|"
    r"affected (?:hosts?|assets?|systems?|urls?|endpoints?|components?|"
    r"software|products?|versions?|parameters?)|hosts?|assets?|targets?|"
    r"urls?|endpoints?|ip address(?:es)?|ports?|protocol|services?|"
    r"recommendations?|remediation|mitigation|solution|fix|"
    r"proof of concept|poc|evidence|steps to reproduce|reproduction steps|"
    r"references?|status|likelihood|ease of exploitation|category|owasp|"
    r"synopsis|risk factor|plugin output|plugin information|see also|"
    r"issue (?:detail|background|remediation)|remediation (?:detail|background)|"
    r"vulnerability classifications?|confidence|threat|results|"
    r"vulnerability detection (?:result|method)|insight|affected software/os|"
    r"solution type|other info|instances"
)
# "Label:" or "Label - value"; never "CVE-2021-..." at the start of a line.
LABEL_SEPARATOR = r"\s*(?::|-\s|–\s)"
LABEL_LINE = re.compile(rf"^(?:{FIELD_LABELS}){LABEL_SEPARATOR}", re.IGNORECASE)
# A label alone on its line, its text below ("Solution" / "Risk Factor").
BARE_LABEL_LINE = re.compile(rf"^(?:{FIELD_LABELS})\s*:?$", re.IGNORECASE)

# Phrases that state the tester actually exploited the issue.
EXPLOITED_PHRASES = re.compile(
    r"\b(?:successfully exploited|was exploited|were exploited|"
    r"exploitation was (?:successful|confirmed)|confirmed (?:to be )?exploitable|"
    r"(?:we|tester|the tester|the team|consultant|ASTRA) (?:was|were) able to "
    r"(?:exploit|execute|extract|dump|retrieve|access|bypass|obtain|read|gain|upload|"
    r"escalate|log ?in|log on|authenticate|compromise|take over|modify|download|"
    r"impersonate|hijack|inject|run)|"
    r"proof[- ]of[- ]concept (?:exploit )?(?:was )?(?:successful|executed|confirmed)|"
    r"shell was obtained|obtained a (?:reverse )?shell|gained (?:remote )?(?:shell|access))\b",
    re.IGNORECASE,
)
NEGATION = re.compile(
    r"\b(?:not|no|never|unable|could not|couldn't|was not|were not|"
    r"without|failed to)\b[^.\n]{0,40}$",
    re.IGNORECASE,
)

TOC_LINE = re.compile(r"^.{3,120}?(?:\.{4,}|\s(?:\.\s){3,}|…{2,})\s*\d{1,4}$")
PAGE_FOOTER = re.compile(
    r"^(?:page\s*\d+(?:\s*(?:of|/)\s*\d+)?|\d+\s*(?:of|/)\s*\d+|- ?\d+ ?-|"
    r"(?:confidential|internal|restricted)\s+ver(?:sion)?\.?\s*[\d.]+\s+\d{1,3})$",
    re.IGNORECASE,
)
# Footer text glued into a paragraph by OCR: "... controls. Confidential Ver 0.1 12".
INLINE_FOOTER = re.compile(
    r"\s*\b(?:confidential|internal|restricted)\s+ver(?:sion)?\.?\s*\d+(?:\.\d+)*\s+\d{1,3}\b",
    re.IGNORECASE,
)


# ============================================================
# Entry point
# ============================================================

def extract_findings(text: str) -> dict[str, Any]:
    if not text or not text.strip():
        return {
            "findings_found": 0,
            "findings": [],
            "document_classification": "no_identifiable_vulnerability_finding",
            "extraction_method": "rules",
            "warnings": [],
        }

    cleaned = _clean_document(text)
    scope_exposure = _scope_exposure(cleaned)

    blocks, strategy = _segment(cleaned)
    findings = []

    for title, body in blocks:
        finding = _parse_block(
            title, body, scope_exposure, row=strategy == "table_rows"
        )
        if finding is not None:
            findings.append(finding)

    findings = _merge_duplicates(findings, per_asset=strategy == "table_rows")

    warnings: list[str] = []
    if strategy == "document" and findings:
        warnings.append(
            "No finding headings were recognised; the report was read as a "
            "single finding. Check that it does not describe several issues."
        )

    for index, finding in enumerate(findings, start=1):
        finding["report_index"] = index

    return {
        "findings_found": len(findings),
        "findings": findings,
        "document_classification": (
            "potential_vulnerability_finding"
            if findings
            else "no_identifiable_vulnerability_finding"
        ),
        "extraction_method": "rules",
        "segmentation": strategy,
        "warnings": warnings,
    }


# ============================================================
# Document cleaning
# ============================================================

def _clean_document(text: str) -> str:
    lines = [line.strip() for line in text.splitlines()]

    # Running headers and footers repeat on many pages ("Confidential -
    # Acme Corp VAPT Report"). A short line seen 3+ times is boilerplate,
    # unless it is a field value such as "Severity: High".
    lines = [INLINE_FOOTER.sub("", line).strip() for line in lines]
    counts: dict[str, int] = {}
    for line in lines:
        if line and len(line) <= 90:
            counts[line] = counts.get(line, 0) + 1

    kept = []
    for line in lines:
        if not line:
            kept.append("")
            continue
        if TOC_LINE.match(line) or PAGE_FOOTER.match(line):
            continue
        # A logo or running header that OCR reads as one capitalised word on
        # every page ("SECURE"); kept when it is a field label.
        if (
            counts.get(line, 0) >= 5
            and re.fullmatch(r"[A-Z][A-Z&.-]{2,20}", line)
            and not BARE_LABEL_LINE.match(line)
        ):
            continue
        if (
            counts.get(line, 0) >= 3
            and not LABEL_LINE.match(line)
            # "Risk Factor", "Plugin Output": a label repeated per finding.
            and not BARE_LABEL_LINE.match(line)
            # "Risk High Impact High", "Test case executed": fields repeated
            # per finding, not running headers.
            and not SEVERITY_LABEL.search(line)
            and not re.search(r"\b(?:risk|impact|exploitability|likelihood|severity|test\s*cases?)\b", line, re.IGNORECASE)
            and not CVE_PATTERN.search(line)
            and ":" not in line
            and len(line.split()) > 1
        ):
            continue
        kept.append(line)

    return re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()


def _scope_exposure(text: str) -> str | None:
    """EXTERNAL/INTERNAL when the report states it is an external/internal test."""
    head = text[:6000].lower()
    test = (
        r"(?:network\s+|infrastructure\s+|black[- ]box\s+)?"
        r"(?:penetration\s+test(?:ing)?|pen[- ]?test|vapt|"
        r"vulnerability\s+assessment|security\s+assessment)"
    )
    external = re.search(rf"\bexternal\s+{test}", head)
    internal = re.search(rf"\binternal\s+{test}", head)
    if external and not internal:
        return "EXTERNAL"
    if internal and not external:
        return "INTERNAL"
    return None


# ============================================================
# Segmentation
# ============================================================

def _segment(text: str) -> tuple[list[tuple[str | None, str]], str]:
    lines = text.splitlines()
    starts: list[tuple[int, str]] = []

    for index, line in enumerate(lines):
        title = _heading_title(line, lines, index)
        if title:
            starts.append((index, title))

    if any(title is not _SECTION_END for _index, title in starts):
        hosts = _host_sections(lines)
        blocks = []
        for position, (start, title) in enumerate(starts):
            if title is _SECTION_END:
                continue
            end = starts[position + 1][0] if position + 1 < len(starts) else len(lines)
            # The next host's header ends this finding.
            end = min([end, *(index for index in hosts if start < index < end)])
            title, body_start = _continued_title(title, lines, start + 1, end)
            body = "\n".join(lines[body_start:end]).strip()
            host = next((hosts[index] for index in sorted(hosts, reverse=True) if index < start), None)
            if host and host not in body:
                body = f"Host: {host}\n{body}"
            blocks.append(_summary_row(title, body))
        return blocks, "headings"

    rows = _cve_rows(lines)
    if len(rows) >= 2:
        return rows, "table_rows"

    return [(None, text)], "document"


_HOST_ONLY = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][\w-]*(?:\.[\w-]+)+)\s*$", re.IGNORECASE)
_SEVERITY_COUNTS = re.compile(r"^\s*critical\s+high\s+medium\s+low\s+info", re.IGNORECASE)


def _host_sections(lines: list[str]) -> dict[int, str]:
    """
    Lines that head a host's section in scanner PDFs: an address alone on
    its line, followed closely by the severity count bar or a plugin
    heading ("153584 - ..."). {line index: host}
    """
    hosts: dict[int, str] = {}
    if not any(PLUGIN_HEADING.match(line.strip()) for line in lines):
        return hosts
    for index, line in enumerate(lines):
        match = _HOST_ONLY.match(line)
        if not match:
            continue
        following = lines[index + 1:index + 5]
        if any(_SEVERITY_COUNTS.match(item) or PLUGIN_HEADING.match(item.strip()) for item in following):
            hosts[index] = match.group(1)
    return hosts


def _continued_title(title: str, lines: list[str], next_index: int, end: int) -> tuple[str, int]:
    """
    A heading the PDF wrapped onto a second line: "Jenkins Console Exposed
    (Jenkins" + "2.150)". An unclosed bracket continues onto the next short
    line. Returns the full title and where the body starts.
    """
    if (
        title.count("(") > title.count(")")
        and next_index < end
        and ")" in lines[next_index]
        and len(lines[next_index].strip()) <= 40
    ):
        joined = f"{title} {lines[next_index].strip()}"
        joined = _Declared(joined) if isinstance(title, _Declared) else joined
        return joined, next_index + 1
    return title, next_index


# A non-finding section heading ("5. Conclusion"): it ends the finding
# before it, so the conclusion is not read as part of the last finding.
_SECTION_END = "\x00section"


class _Declared(str):
    """
    A title the report itself declares to be a finding ("Finding 3: ...",
    "Title: ..."). Such a block is kept even when the report gives it no
    severity, CVE or CVSS: the report says it is a finding, and dropping it
    would hide an issue. Plain numbered sections ("2. Methodology") still
    need finding evidence.
    """


def _summary_row(title: str, body: str) -> tuple[str, str]:
    """
    "SQL Injection in Login Critical" from a summary table: move the
    trailing rating into the body so the row merges with its detail
    section and still carries its severity if there is none.
    """
    if len(body) < 60:
        match = re.match(
            r"^(.{3,}?)\s+(critical|high|medium|moderate|low|informational|info)$",
            title,
            re.IGNORECASE,
        )
        if match and len(match.group(1).split()) >= 2:
            return match.group(1), f"Severity: {match.group(2)}\n{body}".strip()
    return title, body


def _heading_title(line: str, lines: list[str], index: int) -> str | None:
    if not line or len(line) > 170:
        return None

    match = FINDING_KEYWORD_HEADING.match(line)
    if match:
        title = (match.group(2) or "").strip(" :-.|")
        if not title:
            title = _next_title(lines, index)
        return _Declared(title or f"Finding {match.group(1)}")

    match = ID_HEADING.match(line)
    if match:
        prefix = re.split(r"[-_]", match.group(1))[0].upper()
        if prefix not in NON_FINDING_ID_PREFIXES and _looks_like_title(match.group(2)):
            if _block_has_fields(lines, index):
                return match.group(2).strip(" :-.|")

    match = PLUGIN_HEADING.match(line)
    if match and _looks_like_title(match.group(2)) and _block_has_fields(lines, index, window=40):
        return match.group(2).strip(" :-.|")

    match = TITLE_LABEL.match(line)
    if match and _looks_like_title(match.group(1)):
        return _Declared(match.group(1).strip(" :-.|"))

    match = NUMBERED_HEADING.match(line)
    if match:
        title = match.group(2).strip(" :-.|")
        if BOILERPLATE_TITLES.match(_strip_tags(title)):
            return _SECTION_END
        if _in_test_case_list(lines, index) or REQUEST_LINE.match(title):
            return None
        depth = match.group(1).count(".") + 1
        if depth < _finding_depth(tuple(lines)):
            # Findings are numbered 5.1, 5.2 ...: a single-number line is a
            # list item (test cases, request lines) or a chapter, which the
            # boilerplate check above already ends the finding at.
            return None
        if _looks_like_title(title) and _block_has_fields(lines, index):
            return title

    return None


# A numbered line in a request/response screenshot: "1 GET /login.aspx HTTP/1.1".
REQUEST_LINE = re.compile(
    r"^(?:get|post|put|delete|patch|head|options|trace|connect|http/\d|host:|cookie:|content-|user-agent)\b|^/",
    re.IGNORECASE,
)
TEST_CASE_LABEL = re.compile(r"^test\s*cases?\s*(?:executed|performed|run|ids?)?\s*:?$", re.IGNORECASE)


def _in_test_case_list(lines: list[str], index: int) -> bool:
    """A numbered item under "Test case executed" ("28 Test for cookies")."""
    for back in range(index - 1, max(-1, index - 8), -1):
        previous = lines[back].strip()
        if not previous:
            return False
        if TEST_CASE_LABEL.match(previous):
            return True
        if not re.match(r"^\d{1,3}\s*[.)]?\s*\S", previous):
            return False
    return False


_depth_cache: dict[int, int] = {}


def _finding_depth(lines: tuple[str, ...]) -> int:
    """
    Numbering depth of the findings: reports that number findings 5.1,
    5.2 ... use single numbers ("5 Detailed assessment") for chapters and
    numbered lists. 1 when no deeper numbering is used for findings.
    """
    key = hash(lines)
    if key not in _depth_cache:
        deep = 0
        for index, line in enumerate(lines):
            match = NUMBERED_HEADING.match(line)
            if (
                match
                and "." in match.group(1)
                and _looks_like_title(match.group(2))
                and _block_has_fields(list(lines), index, window=8)
            ):
                deep += 1
        _depth_cache.clear()
        _depth_cache[key] = 2 if deep >= 3 else 1
    return _depth_cache[key]


def _next_title(lines: list[str], index: int) -> str | None:
    for line in lines[index + 1:index + 3]:
        line = line.strip()
        if line and not LABEL_LINE.match(line) and _looks_like_title(line):
            return line
    return None


def _looks_like_title(title: str) -> bool:
    title = title.strip()
    if len(title) < 3 or len(title) > 160:
        return False
    # A sentence ("The application was tested using...") is not a heading.
    if title.endswith(".") and len(title.split()) > 8:
        return False
    if len(title.split()) > 16:
        return False
    return bool(re.search(r"[A-Za-z]{3}", title))


def _block_has_fields(lines: list[str], index: int, window: int = 25) -> bool:
    """Does a finding's typical evidence follow this line closely?"""
    following = []
    for line in lines[index + 1:index + 1 + window]:
        if NUMBERED_HEADING.match(line) and following and _strong_evidence("\n".join(following)):
            break
        following.append(line)
    return _strong_evidence("\n".join(following))


def _strong_evidence(text: str) -> bool:
    return bool(
        SEVERITY_LABEL.search(text)
        or _rating_box(text)
        or CVSS_SCORE.search(text)
        or find_vector(text)
        or CVE_PATTERN.search(text)
        or CWE_PATTERN.search(text)
    )


def _cve_rows(lines: list[str]) -> list[tuple[str | None, str]]:
    """
    Scanner-style tables: one finding per line that has a CVE and a rating
    or a host. The row's text before the CVE is the plugin/issue name.
    """
    rows = []
    for line in lines:
        match = CVE_PATTERN.search(line)
        if not match:
            continue
        if (
            re.search(rf"\b(?:{_SEVERITY_ALT})\b", line, re.IGNORECASE)
            or IP_PATTERN.search(line)
            or _ROW_SCORE.search(line)
        ):
            name = line[:match.start()].strip(" |,;:-\t")
            title = name if _looks_like_title(name) and len(name) <= 100 else None
            rows.append((title, line))
    return rows


# A bare CVSS value in a table row, not part of an IP address or version.
_ROW_SCORE = re.compile(r"(?<![\d.])(10\.0|\d\.\d)(?![\d.])")


# ============================================================
# Block parsing
# ============================================================

def _parse_block(
    title: str | None,
    body: str,
    scope_exposure: str | None,
    *,
    row: bool = False,
) -> dict[str, Any] | None:
    # A table row repeats its title inside the row text.
    full = body if row or not title else f"{title}\n{body}"

    cves, ruled_out = _affirmed_cves(full)
    cwes = _unique(f"CWE-{int(number)}" for number in CWE_PATTERN.findall(full))

    severity = _severity(title, body, row=row)
    cvss_vector = find_vector(full)
    cvss_score, cvss_source = _cvss(full, cvss_vector)

    if cvss_score is None and row:
        row_text = IP_PATTERN.sub(" ", CVE_PATTERN.sub(" ", body))
        match = _ROW_SCORE.search(row_text)
        if match:
            cvss_score, cvss_source = float(match.group(1)), "report"

    vulnerability = _vulnerability_term(title or "") or _vulnerability_term(body[:600])

    description = _section(
        body,
        r"description|summary|details|observation|overview|synopsis|"
        r"issue detail|issue background|insight",
    )
    remediation = _section(
        body,
        r"recommendations?|remediation|mitigation|solution|fix|suggested fix|"
        r"issue remediation|remediation detail|remediation background",
    )
    impact_text = _section(body, r"(?:business |technical )?impact")
    proof = _section(
        body,
        r"proof of concept|poc|evidence|steps to reproduce|reproduction steps|"
        r"plugin output|vulnerability detection result|results",
    )

    # Keep only blocks that are findings, not report boilerplate.
    has_rating = severity is not None or cvss_score is not None
    has_identifier = bool(cves or cwes or cvss_vector)
    has_described_issue = bool(vulnerability and (description or remediation))

    declared_with_content = isinstance(title, _Declared) and len(body.strip()) >= 30

    if not (has_rating or has_identifier or has_described_issue or declared_with_content):
        return None

    if title and BOILERPLATE_TITLES.match(_strip_tags(title)) and not has_identifier:
        return None

    clean_title = _clean_title(title) if title else None
    if not clean_title:
        clean_title = vulnerability or (
            f"Vulnerability {cves[0]}" if cves else "Unidentified finding"
        )

    # Hosts the report lists as affected come first; addresses seen only in
    # screenshots (the tester's machine, a proxy) come after them.
    affected = _section(
        body,
        r"affected (?:components?|hosts?|assets?|systems?|servers?|urls?|endpoints?|ip addresses?)",
        limit=1500,
    ) or ""
    ips = _unique([*_ips(affected), *_ips(full)])
    all_urls = _unique(url.rstrip(".,;:") for url in URL_PATTERN.findall(full))
    # Tool banners and references ("Starting Nmap (https://nmap.org)", a
    # DOCTYPE's www.w3.org, an OWASP link) are not the tested system.
    urls = [url for url in all_urls if not _reference_site(url)]
    hostnames = [name for name in _hostnames(body, urls) if not _reference_site(name)]
    ports = _ports(full, urls)

    # The note beside a bare host line ("(internal service: ...)") also
    # states exposure.
    host_line = _bare_host_line(body)
    host_note = host_line[1] if host_line else ""
    finding_exposure = _exposure(full) or (
        "INTERNAL" if re.search(r"\binternal\b", host_note, re.IGNORECASE)
        else "EXTERNAL" if re.search(r"\b(?:external|internet|public)\b", host_note, re.IGNORECASE)
        else None
    )
    exposure = finding_exposure or scope_exposure
    exposure_source = (
        "finding" if finding_exposure else ("report scope" if scope_exposure else None)
    )

    product, version = _product_version(body)

    exploitation_demonstrated = _exploited(full)

    finding = {
        "title": clean_title,
        "vulnerability": vulnerability or clean_title,
        "description": description or impact_text or _first_paragraph(body),
        "cves": cves,
        "cwes": cwes,
        "cvss_scores": [f"{cvss_score:g}"] if cvss_score is not None else [],
        "cvss_vector": cvss_vector,
        "cvss_source": cvss_source,
        "severity": severity,
        "asset_ips": ips,
        "hostnames": hostnames,
        "exposure": exposure,
        "exposure_source": exposure_source,
        "cia_impact": _cia(full) or None,
        "ports": ports,
        "protocol": _protocol(full),
        "urls": urls,
        "product": product,
        "version": version,
        "authentication_required": _authentication(full),
        "exploitation_demonstrated": exploitation_demonstrated,
        "impact": impact_text,
        "remediation": remediation,
        "proof_of_concept": proof,
        "references": all_urls,
        "evidence": full[:2000].strip(),
        "extraction_method": "rules",
        "extraction_confidence": _confidence(
            clean_title != "Unidentified finding",
            severity,
            cvss_score,
            cves,
            ips or hostnames or urls,
            remediation,
        ),
        "requires_review": True,
    }

    if ruled_out:
        # Kept visible for the analyst, never scored.
        finding["ruled_out_cves"] = ruled_out

    return finding


# "not vulnerable to CVE-...", "CVE-... was patched", "false positive"
_CVE_NEGATION_BEFORE = re.compile(
    r"\b(?:not|no longer|isn't|is not|are not|was not|were not)\s+"
    r"(?:\w+\s+){0,2}(?:vulnerable|affected|exploitable|susceptible|impacted)"
    r"(?:\s+\w+){0,3}\s*(?:to|by)?[^.\n]{0,40}$"
    r"|\b(?:false positive|ruled out|patched against|mitigated against)[^.\n]{0,40}$",
    re.IGNORECASE,
)
_CVE_NEGATION_AFTER = re.compile(
    r"^[^.\n]{0,40}?\b(?:(?:has|have|had) been|was|were|is|are)\s+"
    r"(?:already\s+)?(?:patched|remediated|fixed|mitigated|resolved|not exploitable|"
    r"a false positive|ruled out)\b",
    re.IGNORECASE,
)


def _affirmed_cves(text: str) -> tuple[list[str], list[str]]:
    """
    CVEs the finding says the asset is affected by, and CVEs it explicitly
    rules out ("the host is not vulnerable to CVE-2021-44228"). A CVE ruled
    out everywhere it is mentioned is not attached to the finding, so a
    reference to a famous KEV entry cannot raise the priority.
    """
    affirmed: list[str] = []
    ruled_out: list[str] = []

    for match in CVE_PATTERN.finditer(text):
        cve = match.group(0).upper()
        before = text[max(0, match.start() - 120):match.start()]
        sentence_start = max(before.rfind(". "), before.rfind("\n"))
        before = before[sentence_start + 1:]
        after = text[match.end():match.end() + 80]

        if _CVE_NEGATION_BEFORE.search(before) or _CVE_NEGATION_AFTER.search(after):
            ruled_out.append(cve)
        else:
            affirmed.append(cve)

    affirmed = _unique(affirmed)
    ruled_out = [cve for cve in _unique(ruled_out) if cve not in affirmed]
    return affirmed, ruled_out


_RATING_BOX = re.compile(r"\brisk\b", re.IGNORECASE)


def _rating_box(body: str) -> str | None:
    """
    The Risk value of a "Risk / Impact / Exploitability" box near the top
    of a finding, even when OCR reads the box out of order: drop the word
    after "Impact" and after "Exploitability"; the rating left is Risk's.
    """
    head = "\n".join(body.splitlines()[:6])
    if not (_RATING_BOX.search(head) and re.search(r"\bimpact\b", head, re.IGNORECASE)):
        return None
    if not re.search(r"\bexploitability\b|\blikelihood\b", head, re.IGNORECASE):
        return None
    words = re.findall(r"[A-Za-z]+", head)
    keep = []
    skip = False
    for word in words:
        lower = word.lower()
        if skip:
            skip = False
            continue
        if lower in ("impact", "exploitability", "likelihood"):
            skip = True
            continue
        keep.append(lower)
    ratings = [SEVERITY_WORDS[w] for w in keep if w in SEVERITY_WORDS and w != "none"]
    return ratings[0] if len(set(ratings)) == 1 else None


def _severity(title: str | None, body: str, *, row: bool = False) -> str | None:
    boxed = _rating_box(body)
    if boxed:
        return boxed
    for text in (body[:1500], title or ""):
        match = SEVERITY_LABEL.search(text)
        if match:
            return SEVERITY_WORDS[match.group(1).lower()]

    if title:
        match = SEVERITY_TAG.search(title)
        if match:
            return SEVERITY_WORDS[match.group(1).lower()]
        # "SQL Injection - High" / "High: SQL Injection"
        match = re.search(
            rf"(?:^|[-–|:]\s*)({_SEVERITY_ALT})\s*$|^({_SEVERITY_ALT})\s*[-–|:]",
            title,
            re.IGNORECASE,
        )
        if match:
            word = match.group(1) or match.group(2)
            return SEVERITY_WORDS[word.lower()]

    # A table row: "CVE-2021-44228 | Critical | 10.0 | 10.0.0.5"
    if row:
        match = re.search(rf"\b({_SEVERITY_ALT})\b", body, re.IGNORECASE)
        if match and match.group(1).lower() != "none":
            return SEVERITY_WORDS[match.group(1).lower()]

    return None


def _cvss(text: str, vector: str | None) -> tuple[float | None, str | None]:
    for pattern in (CVSS_SCORE, BASE_SCORE):
        for match in pattern.finditer(text):
            try:
                score = float(match.group(1))
            except ValueError:
                continue
            if 0.0 <= score <= 10.0:
                return score, "report"

    computed = base_score(vector)
    if computed is not None:
        return computed, "computed from report vector"

    return None, None


def _section(body: str, labels: str, limit: int = 900) -> str | None:
    """Text under a label ("Recommendation: ..."), up to the next label."""
    match = None
    for candidate in re.finditer(
        rf"(?im)^(?:{labels})(?:{LABEL_SEPARATOR}\s*|\s*\n)(.*)$",
        body,
    ):
        first = candidate.group(1).strip()
        # "Summary" followed by "Severity: High" is a table heading.
        if first and (LABEL_LINE.match(first) or BARE_LABEL_LINE.match(first)):
            continue
        match = candidate
        break
    if not match:
        return None

    collected = [match.group(1).strip()]
    rest = body[match.end():].splitlines()

    for line in rest:
        stripped = line.strip()
        if (
            LABEL_LINE.match(stripped)
            or BARE_LABEL_LINE.match(stripped)
            or FINDING_KEYWORD_HEADING.match(stripped)
            or (NUMBERED_HEADING.match(stripped) and len(stripped) < 90)
        ):
            break
        if not stripped and sum(len(part) for part in collected) > 200:
            break
        collected.append(stripped)
        if sum(len(part) for part in collected) > limit:
            break

    text = re.sub(r"\s+", " ", " ".join(collected)).strip(" :-")
    return text[:limit] or None


def _first_paragraph(body: str) -> str | None:
    """The first run of prose lines that are not "Label: value" fields."""
    prose: list[str] = []
    for line in body.splitlines():
        line = line.strip()
        if line and not LABEL_LINE.match(line) and len(line) > 30:
            prose.append(line)
        elif prose:
            break
    text = " ".join(prose)
    return text[:900] if len(text) > 40 else None


def _clean_title(title: str) -> str:
    title = SEVERITY_TAG.sub("", title)
    title = re.sub(
        rf"\s*[-–|:]\s*(?:{_SEVERITY_ALT})\s*$", "", title, flags=re.IGNORECASE
    )
    title = re.sub(r"\s{2,}", " ", title)
    return title.strip(" :-.|")


def _strip_tags(title: str) -> str:
    """A heading without severity tags or trailing punctuation."""
    return re.sub(r"\s+", " ", _clean_title(title)).strip(" :-.|")


def _vulnerability_term(text: str) -> str | None:
    lower = text.lower()
    for term, label in VULNERABILITY_TERMS:
        if re.search(rf"(?<![a-z]){re.escape(term)}(?![a-z])", lower):
            return label
    return None


def _ips(text: str) -> list[str]:
    found = []
    for match in IP_PATTERN.finditer(text):
        value = match.group(0)
        before = text[max(0, match.start() - 12):match.start()].lower()
        # "version 2.4.49.1", "v1.2.3.4" and OIDs are not addresses.
        if re.search(r"(?:version|ver\.?|v|build|release)\s*$", before):
            continue
        # "Chrome/150.0.0.0" in a user agent, "jquery/1.2.3.4" in a path.
        if before.endswith("/") and not before.endswith("//"):
            continue
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            continue
        found.append(value)
    return _unique(found)


HOST_LABEL = re.compile(
    r"(?im)^(?:affected\s+(?:hosts?|assets?|systems?|servers?|urls?|endpoints?|"
    r"applications?|targets?)|hosts?(?:name)?|targets?|assets?|servers?|"
    r"domains?|applications?|endpoints?|location)\s*[:\-]\s*(.+)$"
)
HOSTNAME = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b",
    re.IGNORECASE,
)
NOT_HOSTNAME_SUFFIXES = (
    ".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".js", ".css", ".json",
    ".xml", ".txt", ".pdf", ".png", ".jpg", ".exe", ".dll", ".py", ".java",
    ".config", ".log", ".zip", ".sh", ".cgi", ".do", ".action",
)


REFERENCE_SITES = (
    "nmap.org", "w3.org", "owasp.org", "mitre.org", "nist.gov", "first.org", "cisa.gov",
    "portswigger.net", "microsoft.com", "apache.org", "openssl.org", "openssh.com",
    "tenable.com", "rapid7.com", "github.com", "mozilla.org", "cve.org", "exploit-db.com",
    "jquery.com", "php.net", "oracle.com", "ietf.org", "rfc-editor.org", "wikipedia.org",
    "google.com", "schemas.microsoft.com",
)


def _reference_site(value: str) -> bool:
    host = re.sub(r"^\w+://", "", value.lower()).split("/")[0].split(":")[0]
    return any(host == site or host.endswith("." + site) for site in REFERENCE_SITES)


def _hostnames(body: str, urls: list[str]) -> list[str]:
    names = []
    for url in urls:
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0]
        host = host.split(":")[0].split("@")[-1]
        if host and not IP_PATTERN.fullmatch(host):
            names.append(host.lower())

    for match in HOST_LABEL.finditer(body):
        for candidate in HOSTNAME.findall(match.group(1)):
            candidate = candidate.lower()
            if candidate.endswith(NOT_HOSTNAME_SUFFIXES) or IP_PATTERN.fullmatch(candidate):
                continue
            if re.fullmatch(r"[\d.]+", candidate):
                continue
            names.append(candidate)

    host_line = _bare_host_line(body)
    if host_line:
        names.append(host_line[0])

    return _unique(names)


# A line that is only a hostname, optionally with a note in brackets:
# "api.globexcorp.com (internal service: order-processing)".
BARE_HOST_LINE = re.compile(
    r"^((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d{1,5})?\s*(?:\(([^)]{0,120})\))?\s*$",
    re.IGNORECASE,
)


def _bare_host_line(body: str) -> tuple[str, str] | None:
    """
    The affected host when a report writes it on its own line without a
    "Host:" label, near the top of the finding. Returns (host, note).
    """
    for line in body.splitlines()[:8]:
        match = BARE_HOST_LINE.match(line.strip())
        if match and not match.group(1).lower().endswith(NOT_HOSTNAME_SUFFIXES):
            return match.group(1).lower(), (match.group(2) or "")
    return None


def _ports(text: str, urls: list[str]) -> list[int]:
    values = set()
    for pattern in (
        r"\bports?\s*(?:number)?\s*[:=#]?\s*(\d{1,5})\b",
        r"\b(\d{1,5})\s*/\s*(?:tcp|udp)\b",
        r"\b(?:tcp|udp)\s*[/:]\s*(\d{1,5})\b",
    ):
        for match in re.finditer(pattern, text, re.IGNORECASE):
            values.add(int(match.group(1)))

    for url in urls:
        match = re.match(r"https?://[^/]+:(\d{1,5})", url, re.IGNORECASE)
        if match:
            values.add(int(match.group(1)))

    return sorted(port for port in values if 1 <= port <= 65535)


def _protocol(text: str) -> str | None:
    match = re.search(r"\b(?:protocol|service)\s*[:\-]\s*([A-Za-z][\w/.-]{1,15})", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()
    if re.search(r"\b\d{1,5}\s*/\s*tcp\b", text, re.IGNORECASE):
        return "TCP"
    if re.search(r"\b\d{1,5}\s*/\s*udp\b", text, re.IGNORECASE):
        return "UDP"
    return None


def _exposure(text: str) -> str | None:
    # Phrases often wrap across lines in PDFs ("reachable from\nthe internet").
    lower = " ".join(text.lower().split())
    external = any(
        term in lower
        for term in (
            "externally exposed", "internet exposed", "internet-exposed",
            "internet-facing", "internet facing", "publicly accessible",
            "publicly exposed", "exposed to the internet",
            "accessible from the internet", "public-facing", "public facing",
            "reachable from the internet", "reachable over the internet",
            "publicly reachable", "public web server", "public web application",
            "public website",
        )
    )
    internal = any(
        term in lower
        for term in (
            "internally exposed", "internal network only", "internal only",
            "internal-only", "not internet-facing", "not internet facing",
            "not exposed to the internet", "only accessible internally",
            "accessible only from the internal network",
        )
    )
    if internal:
        return "INTERNAL"
    if external:
        return "EXTERNAL"
    return None


def _cia(text: str) -> dict[str, str]:
    impact = {}
    for dimension in ("confidentiality", "integrity", "availability"):
        match = re.search(
            rf"{dimension}(?:\s+impact)?\s*[:=\-]\s*(critical|high|medium|moderate|low|none)\b",
            text,
            re.IGNORECASE,
        )
        if match:
            value = match.group(1).upper()
            impact[dimension] = "MEDIUM" if value == "MODERATE" else value
    return impact


def _authentication(text: str) -> bool | None:
    if re.search(
        r"\b(?:no authentication|unauthenticated|without (?:any )?authentication|"
        r"authentication (?:is )?not required|pre-?auth(?:entication)?)\b",
        text,
        re.IGNORECASE,
    ):
        return False
    if re.search(
        r"\b(?:authentication (?:is )?required|requires (?:valid )?authentication|"
        r"authenticated (?:user|attacker|session)|post-?auth(?:entication)?)\b",
        text,
        re.IGNORECASE,
    ):
        return True
    return None


def _product_version(body: str) -> tuple[str | None, str | None]:
    product = None
    version = None

    match = re.search(
        r"(?im)^(?:affected\s+)?(?:product|software|component|application\s+version|"
        r"technology|platform)\s*[:\-]\s*([^\n,;]{2,80})$",
        body,
    )
    if match:
        product = match.group(1).strip()
        inline = re.search(r"\s+v?(\d+(?:\.\d+){1,3}[a-z]?)\b", product)
        if inline:
            version = inline.group(1)
            product = product[:inline.start()].strip() or product

    match = re.search(
        r"(?im)^(?:affected\s+)?(?:version|installed version|current version)\s*[:\-]\s*v?(\d+(?:\.\d+){1,3}[a-z]?)\b",
        body,
    )
    if match:
        version = match.group(1)

    return product, version


def _exploited(text: str) -> bool:
    # Phrases often wrap across lines in PDFs ("the tester\nwas able to").
    text = " ".join(text.split())
    for match in EXPLOITED_PHRASES.finditer(text):
        before = text[max(0, match.start() - 60):match.start()]
        sentence_start = max(before.rfind("."), before.rfind("\n"))
        if not NEGATION.search(before[sentence_start + 1:]):
            return True
    return False


def _confidence(has_title, severity, cvss, cves, location, remediation) -> float:
    score = 0.45
    score += 0.1 if has_title else 0
    score += 0.1 if severity else 0
    score += 0.1 if cvss is not None else 0
    score += 0.1 if cves else 0
    score += 0.1 if location else 0
    score += 0.05 if remediation else 0
    return round(min(score, 0.9), 2)


# ============================================================
# Duplicates
# ============================================================

def _merge_duplicates(
    findings: list[dict[str, Any]],
    *,
    per_asset: bool = False,
) -> list[dict[str, Any]]:
    """
    One entry per finding. Reports list each finding twice - in the
    summary table and in its detail section - so findings with the same
    title are merged, keeping the more complete copy and any value only
    the other copy had. Scanner rows are per asset: the same CVE on two
    hosts is two findings.
    """
    merged: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []
    # The same title on different hosts is a different finding: "Log4Shell"
    # on nine servers is nine findings, not one with eight hosts lost.
    by_title: dict[str, list[tuple]] = {}

    for finding in findings:
        title = re.sub(r"[^a-z0-9]", "", finding["title"].lower())
        key: tuple = (title,)
        if per_asset:
            key += (
                tuple(sorted(finding["cves"])),
                tuple(finding["asset_ips"] or finding["hostnames"]),
            )
        else:
            assets = _asset_set(finding)
            match = next(
                (
                    candidate
                    for candidate in by_title.get(title, [])
                    # A summary row has no host; a detail section repeats
                    # the same host. Either way it is the same finding.
                    if not assets
                    or not _asset_set(merged[candidate])
                    or assets & _asset_set(merged[candidate])
                ),
                None,
            )
            key = match or (title, len(by_title.get(title, [])))
            if match is None:
                by_title.setdefault(title, []).append(key)
        if key not in merged:
            merged[key] = finding
            order.append(key)
            continue

        existing = merged[key]
        richer, poorer = (
            (finding, existing)
            if _richness(finding) > _richness(existing)
            else (existing, finding)
        )
        for field, value in poorer.items():
            if richer.get(field) in (None, [], "", {}) and value not in (None, [], "", {}):
                richer[field] = value
        for field in ("cves", "cwes", "asset_ips", "hostnames", "ports", "urls"):
            richer[field] = _unique([*richer.get(field, []), *poorer.get(field, [])])
        merged[key] = richer

    return [merged[key] for key in order]


def _richness(finding: dict[str, Any]) -> int:
    return sum(
        1 for value in finding.values() if value not in (None, [], "", {}, False)
    ) * 1000 + len(finding.get("evidence") or "")


def _unique(values) -> list:
    return list(dict.fromkeys(values))


def _asset_set(finding: dict[str, Any]) -> set[str]:
    """The hosts a finding names: IPs, host names and URL hosts."""
    hosts = {value.lower() for value in finding.get("asset_ips", []) + finding.get("hostnames", [])}
    for url in finding.get("urls", []):
        match = re.match(r"\w+://([^/:\s]+)", url)
        if match:
            hosts.add(match.group(1).lower())
    return hosts
