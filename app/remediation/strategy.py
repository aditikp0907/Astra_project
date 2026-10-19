"""
From a list of findings to a decision plan.

A VAPT report answers "what is wrong?", one finding at a time. The
questions a team actually has after reading it are different, and no VAPT
report answers them:

    1. What do we do first?      -> actions, in order, with a risk burn-down
    2. How do findings combine?  -> attack chains, and where to break them
    3. What should we check      -> the facts that would change the plan,
       before acting?               and the order to re-test after fixing
    4. What does this add to     -> corrections and evidence ASTRA added to
       the testers' report?         the testers' report

Everything here is deterministic and derived from the findings, their
plans (app/remediation/playbook.py) and the scoring model
(app/reasoning/engine.py); nothing is invented.

Actions. Findings with the same root-cause theme ("session management",
"TLS") are fixed by one piece of work. Each action closes all of its
findings and removes their combined risk (sum of ASTRA scores).

Sequence. Actions are ordered by urgency first (anything that must be fixed
within 48 hours comes first, whatever the effort), then by risk removed per
unit of effort, raised for actions that break an attack chain. The
burn-down is the share of total risk left after each action.

Chains. Fixed templates of how weaknesses on the same system combine
(ATT&CK tactic order: discover -> get in -> keep access). A chain is shown
only when every one of its steps is present among the findings.

Verify first. For each finding, the unknown context (exposure, business
impact) is set to its best and worst case and the finding re-scored. If
the priority changes, the unknown fact is decision-relevant: answering it
changes the plan. Those questions are asked first, the ones that move the
most risk at the top.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.domain.models.canonical_finding import CanonicalFinding
from app.reasoning.engine import calculate_priority
from app.remediation.playbook import EFFORT_POINTS, THEMES

URGENCY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
EFFORT_LABEL = {"S": "hours (configuration)", "M": "days (upgrade or focused change)", "L": "a sprint (code change)"}

# Chain templates: (name, story, [(step label, themes or CWEs that satisfy it)]).
CHAINS = [
    (
        "Account takeover",
        "An attacker finds valid usernames, guesses or captures a password, then keeps the session.",
        [
            ("Find valid accounts", {"CWE-204"}),
            ("Get a password", {"CWE-307", "CWE-521", "CWE-319", "CWE-798", "CWE-1392"}),
            ("Keep or reuse the session", {"CWE-613", "CWE-384", "CWE-1018", "CWE-1004"}),
        ],
    ),
    (
        "Unauthorised administrative access",
        "An attacker reaches protected functions without a valid login and creates their own account to come back later.",
        [
            ("Bypass the login check", {"CWE-287", "CWE-306", "CWE-288"}),
            ("Create or misuse accounts", {"CWE-862", "CWE-285", "CWE-639", "CWE-284"}),
        ],
    ),
    (
        "Credential interception on the network",
        "An attacker on the same network intercepts traffic the server does not protect properly and lifts passwords or session cookies.",
        [
            ("Weak or untrusted encryption", {"CWE-295", "CWE-326", "CWE-327"}),
            ("Secrets sent unprotected", {"CWE-319", "CWE-1004", "CWE-614"}),
        ],
    ),
    (
        "Session hijacking from another site",
        "A malicious page makes the victim's browser act in the application, or reads its cookies.",
        [
            ("No request forgery protection", {"CWE-352", "CWE-79"}),
            ("Cookies without protection", {"CWE-1004", "CWE-614", "CWE-693"}),
        ],
    ),
    (
        "Relay and lateral movement",
        "An attacker maps the network, then relays Windows authentication between servers that do not require signing.",
        [
            ("Map hosts and versions", {"CWE-200"}),
            ("Relay authentication", {"CWE-294"}),
        ],
    ),
    (
        "Exploit known vulnerabilities",
        "Versions disclosed by the systems point an attacker straight at public exploits for that outdated software.",
        [
            ("Learn the software versions", {"CWE-200"}),
            ("Exploit an outdated component", {"CWE-1104", "CWE-1395"}),
        ],
    ),
]


def decision_plan(findings: list[CanonicalFinding], plans: dict[str, dict]) -> dict[str, Any]:
    """The plan for a set of findings; `plans` are their finding_plan() results."""
    open_findings = [f for f in findings if f.is_active and f.finding_id in plans]
    total_risk = sum(plans[f.finding_id]["score"] for f in open_findings) or 1

    chains = _chains(open_findings, plans)
    actions = _actions(open_findings, plans, chains, total_risk)
    verify = _verify_first(open_findings, plans)
    return {
        "summary": {
            "findings": len(open_findings),
            "actions": len(actions),
            "total_risk": total_risk if open_findings else 0,
            "risk_after_first_three": actions[2]["residual_percent"] if len(actions) >= 3 else (actions[-1]["residual_percent"] if actions else 100),
            "chains": len(chains),
            "questions": len(verify["questions"]),
        },
        "actions": actions,
        "chains": chains,
        "verify_first": verify,
        "adds": _what_astra_adds(open_findings),
        "ssvc": ssvc_summary(open_findings, plans),
        "evaluation": evaluate_order(open_findings, plans, actions),
    }


# ============================================================
# Actions and sequence
# ============================================================

def _actions(findings, plans, chains, total_risk) -> list[dict]:
    groups: dict[str, list[CanonicalFinding]] = defaultdict(list)
    for finding in findings:
        plan = plans[finding.finding_id]
        theme = plan["theme"]
        # "Fix individually" findings stay separate actions.
        key = theme if theme != "other" else f"other:{finding.finding_id}"
        groups[key].append(finding)

    chain_breakers: dict[str, list[str]] = defaultdict(list)
    for chain in chains:
        for finding_id in chain["break_ids"]:
            chain_breakers[finding_id].append(chain["name"])

    actions = []
    for key, members in groups.items():
        member_plans = sorted((plans[f.finding_id] for f in members), key=lambda p: (URGENCY_ORDER[p["urgency"]], -p["score"]))
        theme = member_plans[0]["theme"]
        title = THEMES[theme][0] if theme != "other" else member_plans[0]["title"]
        effort = max((p["effort"] for p in member_plans), key=lambda e: EFFORT_POINTS[e])
        risk = sum(p["score"] for p in member_plans)
        urgency = member_plans[0]["urgency"]
        breaks = sorted({name for p in member_plans for name in chain_breakers.get(p["finding_id"], [])})
        hosts = list(dict.fromkeys(h for p in member_plans for h in p["hosts"]))
        # Risk removed per unit of effort, plus a share for each chain broken.
        value = risk / EFFORT_POINTS[effort] * (1 + 0.25 * len(breaks))
        actions.append({
            "key": key,
            "title": title,
            "theme": theme,
            "urgency": urgency,
            "deadline": min(p["deadline"] for p in member_plans),
            "effort": effort,
            "effort_label": EFFORT_LABEL[effort],
            "risk": risk,
            "risk_percent": round(100 * risk / total_risk),
            "breaks_chains": breaks,
            "hosts": hosts[:8],
            "more_hosts": max(0, len(hosts) - 8),
            "findings": [{"finding_id": p["finding_id"], "title": p["title"], "urgency": p["urgency"], "score": p["score"]} for p in member_plans],
            "steps": _merge_steps(member_plans),
            "verify": list(dict.fromkeys(p["verify"][0] for p in member_plans if p["verify"]))[:4],
            "owner": member_plans[0]["owner"],
            "_value": value,
        })

    actions.sort(key=lambda a: (URGENCY_ORDER[a["urgency"]], -a["_value"]))
    remaining = total_risk
    for order, action in enumerate(actions, start=1):
        action["order"] = order
        remaining -= action["risk"]
        action["residual_percent"] = max(0, round(100 * remaining / total_risk))
        action["why_now"] = _why_now(action)
        del action["_value"]
    return actions


def _merge_steps(member_plans: list[dict]) -> list[str]:
    """The distinct fix steps of an action's findings, most urgent first."""
    steps = []
    for plan in member_plans:
        for step in plan["fix"][:3]:
            if step.startswith("Testers' recommendation"):
                continue
            if step not in steps:
                steps.append(step)
    return steps[:6]


def _why_now(action: dict) -> str:
    parts = []
    if action["urgency"] == "CRITICAL":
        parts.append("known exploited or exploited in the test")
    elif action["urgency"] == "HIGH":
        parts.append("high-priority findings")
    parts.append(f"removes {action['risk_percent']}% of the total risk")
    if len(action["findings"]) > 1:
        parts.append(f"closes {len(action['findings'])} findings at once")
    if action["breaks_chains"]:
        parts.append("breaks " + ", ".join(action["breaks_chains"]))
    if action["effort"] == "S":
        parts.append("a configuration change")
    return "; ".join(parts).capitalize() + "."


# ============================================================
# Attack chains
# ============================================================

def _chains(findings, plans) -> list[dict]:
    by_host: dict[str, list[CanonicalFinding]] = defaultdict(list)
    for finding in findings:
        for host in plans[finding.finding_id]["hosts"][:1] or ["unknown"]:
            by_host[host].append(finding)

    found = []
    for name, story, steps in CHAINS:
        # Network chains span hosts; application chains stay on one system.
        scopes = [("the network", findings)] if name in ("Relay and lateral movement", "Exploit known vulnerabilities") else list(by_host.items())
        for scope, members in scopes:
            filled = []
            for label, cwes in steps:
                matching = [f for f in members if (f.vulnerability.cwe_id or "") in cwes]
                if not matching:
                    break
                matching.sort(key=lambda f: -plans[f.finding_id]["score"])
                filled.append((label, matching))
            if len(filled) != len(steps):
                continue
            # Break the chain at the step that is cheapest to close
            # completely: every finding in it must be fixed, because any one
            # left open still gives the attacker that step.
            def effort_of(group):
                return sum(EFFORT_POINTS[plans[f.finding_id]["effort"]] for f in group[1])
            cut = min(filled, key=lambda group: (effort_of(group), len(group[1])))
            names = [plans[f.finding_id]["title"] for f in cut[1]]
            found.append({
                "name": name,
                "where": scope,
                "story": story,
                "steps": [
                    {"label": label, "findings": [{"finding_id": f.finding_id, "title": plans[f.finding_id]["title"]} for f in group]}
                    for label, group in filled
                ],
                "break_at": cut[0],
                "break_ids": [f.finding_id for f in cut[1]],
                "break_advice": (
                    f"Fix “{names[0]}” to break this chain"
                    if len(names) == 1
                    else "Fix " + ", ".join(f"“{n}”" for n in names[:-1]) + f" and “{names[-1]}” together to break this chain"
                ) + (" (configuration changes only)." if all(plans[f.finding_id]["effort"] == "S" for f in cut[1]) else "."),
            })
    return found


# ============================================================
# Verify first
# ============================================================

def _verify_first(findings, plans) -> dict:
    """
    Facts whose answer changes priorities. For each host, ask whether it is
    internet-facing and how critical it is, if not known, and count how
    many findings would change priority either way.
    """
    host_unknowns: dict[str, dict[str, list]] = defaultdict(lambda: {"exposure": [], "impact": []})
    for finding in findings:
        current = finding.assessment.priority.value if finding.assessment.priority else "LOW"
        host = plans[finding.finding_id]["hosts"][0] if plans[finding.finding_id]["hosts"] else "the affected system"
        if finding.asset.internet_facing is None:
            outcomes = _rescore(finding, internet_facing=True), _rescore(finding, internet_facing=False)
            if len(set(outcomes)) > 1 or outcomes[0] != current:
                host_unknowns[host]["exposure"].append((finding, current, outcomes))
        if finding.asset.criticality is None and not finding.asset.data_sensitivity:
            outcomes = _rescore(finding, criticality="CRITICAL"), _rescore(finding, criticality="LOW")
            if len(set(outcomes)) > 1 or outcomes[0] != current:
                host_unknowns[host]["impact"].append((finding, current, outcomes))

    questions = []
    for host, unknowns in host_unknowns.items():
        if unknowns["exposure"]:
            rows = unknowns["exposure"]
            questions.append({
                "question": f"Is {host} reachable from the internet?",
                "host": host,
                "fact": "exposure",
                "if_yes": _shift(rows, 0),
                "if_no": _shift(rows, 1),
                "affects": len(rows),
                "risk": sum(plans[f.finding_id]["score"] for f, _c, _o in rows),
                "how": "Record it in Asset Inventory (Internet-facing yes/no). Check the firewall/NAT rules or scan the address from outside the network.",
            })
        if unknowns["impact"]:
            rows = unknowns["impact"]
            questions.append({
                "question": f"How critical is {host} to the business, and does it hold sensitive data?",
                "host": host,
                "fact": "impact",
                "if_yes": _shift(rows, 0),
                "if_no": _shift(rows, 1),
                "affects": len(rows),
                "risk": sum(plans[f.finding_id]["score"] for f, _c, _o in rows),
                "how": "Record criticality and data sensitivity in Asset Inventory; the system owner knows.",
            })
    questions.sort(key=lambda q: (-q["affects"], -q["risk"]))

    # Low-confidence high scorers: confirm the finding itself before a big fix.
    confirm = [
        {
            "finding_id": f.finding_id,
            "title": plans[f.finding_id]["title"],
            "why": f"Priority {f.assessment.priority.value if f.assessment.priority else 'LOW'} rests on {f.assessment.confidence or 0}% observed evidence.",
            "how": plans[f.finding_id]["verify"][0] if plans[f.finding_id]["verify"] else "Reproduce it from the report's evidence.",
        }
        for f in sorted(findings, key=lambda f: -(plans[f.finding_id]["score"]))
        if (f.assessment.confidence or 0) < 50 and plans[f.finding_id]["urgency"] in ("CRITICAL", "HIGH")
    ][:5]
    return {"questions": questions[:6], "confirm": confirm}


def _rescore(finding: CanonicalFinding, **asset) -> str:
    copy = finding.model_copy(deep=True)
    for key, value in asset.items():
        setattr(copy.asset, key, value)
    result = calculate_priority(copy)
    return result.priority.value if result.priority else "LOW"


def _shift(rows, which: int) -> str:
    """'3 findings become HIGH' for one answer."""
    changes = defaultdict(int)
    for _finding, current, outcomes in rows:
        if outcomes[which] != current:
            changes[outcomes[which]] += 1
    if not changes:
        return "No priority changes."
    return "; ".join(f"{count} finding{'s' if count != 1 else ''} become{'s' if count == 1 else ''} {level}" for level, count in sorted(changes.items(), key=lambda kv: URGENCY_ORDER.get(kv[0], 9))) + "."


# ============================================================
# What ASTRA adds to the testers' report
# ============================================================

def _what_astra_adds(findings) -> dict:
    moved = []
    added = {"cwe": 0, "cve": 0, "epss": 0, "kev": 0, "attack": 0, "fixed_version": 0}
    for f in findings:
        raw = f.raw_fields or {}
        reported = str(f.vulnerability.reported_severity or "").upper()
        astra = f.analyst_review.priority.value if f.analyst_review.priority else (f.assessment.priority.value if f.assessment.priority else None)
        tier = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "LOW"}.get(reported)
        if tier and astra and tier != astra:
            reason = next((r for r in f.assessment.reasons if any(k in r for k in ("KEV", "EPSS", "Internet", "internal", "criticality", "exploited", "Policy"))), f.assessment.reasons[0] if f.assessment.reasons else "")
            moved.append({"finding_id": f.finding_id, "title": f.title, "report": reported.title(), "astra": astra, "reason": reason})
        if str(raw.get("cwe_source") or "").startswith("inferred") or (f.vulnerability.cwe_id and not raw.get("cwes")):
            added["cwe"] += 1
        if f.vulnerability.cve_id and not raw.get("cves"):
            added["cve"] += 1
        if f.threat.epss_score is not None:
            added["epss"] += 1
        if f.threat.kev_listed:
            added["kev"] += 1
        if raw.get("attack_mappings"):
            added["attack"] += 1
        if raw.get("fixed_versions"):
            added["fixed_version"] += 1
    return {"moved": moved, "added": added}


# ============================================================
# SSVC and evaluation of the fix order
# ============================================================

SSVC_WEIGHT = {"Act": 4, "Attend": 3, "Track*": 2, "Track": 1}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def ssvc_summary(findings, plans) -> dict:
    """Counts of SSVC decisions, decisions resting on assumptions, and disagreements with ASTRA's priority."""
    counts = {"Act": 0, "Attend": 0, "Track*": 0, "Track": 0}
    unstable, disagree = [], []
    for f in findings:
        ssvc = plans[f.finding_id]["ssvc"]
        counts[ssvc["decision"]] += 1
        if not ssvc["stable"]:
            unstable.append({"finding_id": f.finding_id, "title": plans[f.finding_id]["title"], "decision": ssvc["decision"],
                             "range": ssvc["range"], "flip": ssvc["flips"][0]["text"] if ssvc["flips"] else ""})
        priority = f.assessment.priority.value if f.assessment.priority else "LOW"
        if (priority == "HIGH" and ssvc["decision"] == "Track") or (priority == "LOW" and ssvc["decision"] in ("Act", "Attend")):
            disagree.append({"finding_id": f.finding_id, "title": plans[f.finding_id]["title"], "astra": priority, "ssvc": ssvc["decision"]})
    return {
        "counts": counts,
        "unstable": _group(unstable)[:8],
        "unstable_count": len(unstable),
        "disagree": _group(disagree)[:8],
        "disagree_count": len(disagree),
    }


def _group(rows: list[dict]) -> list[dict]:
    """One row per title, with how many hosts it covers."""
    grouped: dict[str, dict] = {}
    for row in rows:
        entry = grouped.setdefault(row["title"], {**row, "count": 0})
        entry["count"] += 1
    return list(grouped.values())


def evaluate_order(findings, plans, actions) -> dict | None:
    """
    How fast each fix order reduces risk, per unit of effort.

    Risk is measured with SSVC decisions (Act 4, Attend 3, Track* 2,
    Track 1), not with ASTRA's own score, so the comparison does not favour
    ASTRA by construction. Both orders fix the same actions (one fix closes
    every finding of its root cause); only the order differs. The metric is
    the average share of risk still open while the work is being done
    (area under the burn-down over effort): lower is better.
    """
    if len(actions) < 2:
        return None
    action_of = {item["finding_id"]: action["key"] for action in actions for item in action["findings"]}
    effort = {action["key"]: EFFORT_POINTS[action["effort"]] for action in actions}
    weight = {f.finding_id: SSVC_WEIGHT[plans[f.finding_id]["ssvc"]["decision"]] for f in findings if f.finding_id in action_of}
    total_weight = sum(weight.values()) or 1
    total_effort = sum(effort.values()) or 1

    def curve(action_order: list[str]) -> tuple[float, float]:
        remaining, area, spent, early = total_weight, 0.0, 0, None
        for key in action_order:
            area += remaining * effort[key]
            spent += effort[key]
            remaining -= sum(w for fid, w in weight.items() if action_of[fid] == key)
            if early is None and spent >= total_effort / 4:
                early = 1 - remaining / total_weight
        return area / (total_weight * total_effort), early or 0.0

    def order_by(key_fn) -> list[str]:
        seen: list[str] = []
        for f in sorted((f for f in findings if f.finding_id in action_of), key=key_fn):
            key = action_of[f.finding_id]
            if key not in seen:
                seen.append(key)
        return seen

    astra = [action["key"] for action in actions]
    by_severity = order_by(lambda f: (_SEVERITY_ORDER.get(plans[f.finding_id]["reported"] or "", 5), -(plans[f.finding_id]["cvss"] or 0)))
    by_cvss = order_by(lambda f: (-(plans[f.finding_id]["cvss"] if plans[f.finding_id]["cvss"] is not None else -1), _SEVERITY_ORDER.get(plans[f.finding_id]["reported"] or "", 5)))
    results = []
    for name, order in (("ASTRA's order", astra), ("By the report's severity", by_severity), ("By CVSS score", by_cvss)):
        open_share, early = curve(order)
        results.append({"name": name, "open_risk_percent": round(100 * open_share), "removed_in_first_quarter": round(100 * early)})
    best_baseline = min(results[1:], key=lambda r: r["open_risk_percent"])
    return {
        "orders": results,
        "astra_vs_best_baseline": best_baseline["open_risk_percent"] - results[0]["open_risk_percent"],
        "baseline": best_baseline["name"],
        "note": "Risk measured with CISA SSVC decisions (Act 4, Attend 3, Track* 2, Track 1), independent of ASTRA's score; effort from each action's type (hours 1, days 3, sprint 5).",
    }
