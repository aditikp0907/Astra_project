/**
 * Ask ASTRA: answers questions about the current risk picture.
 *
 * Deterministic on purpose. Every answer is computed from findings and risk
 * decisions ASTRA already holds and links to them, so it can never state a
 * fact the evidence does not contain. Questions are matched to intents by
 * keywords, CVE IDs and asset names; anything else falls back to a search.
 */
import type { Finding, Priority } from "../api/findings";
import { effectivePriority, isActive } from "../api/findings";
import { FACTOR_LABELS, epssLabel, exposureLabel } from "./format";
import type { Page } from "./routes";

export interface Decision {
  finding_id: string;
  title: string | null;
  cve_id: string | null;
  decision: string;
  decided_at: string;
  status: "stale" | "valid";
  explanation: string[];
}

export interface AskContext {
  findings: Finding[];
  decisions: Decision[];
}

export interface AskAnswer {
  text: string;
  findings?: Finding[];
  bullets?: string[];
  actions?: { label: string; page: Page; view?: string; findingId?: string }[];
  followUps?: string[];
}

export const STARTER_QUESTIONS = [
  "What should I fix first?",
  "Which accepted risks are no longer safe?",
  "What is exposed to the internet?",
  "Which findings are known-exploited?",
  "What can safely wait?",
  "Give me a summary",
];

const RANK: Record<Priority, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

const byUrgency = (a: Finding, b: Finding) =>
  RANK[effectivePriority(a)] - RANK[effectivePriority(b)] || b.astra_score - a.astra_score;

const label = (f: Finding) => f.cve_id ?? f.title ?? f.finding_id;

const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;

function has(question: string, ...words: string[]) {
  return words.some((word) => question.includes(word));
}

function explain(finding: Finding): AskAnswer {
  const top = [...finding.factors].sort((a, b) => b.contribution - a.contribution);
  const defaults = finding.factors.filter((f) => f.source === "default").map((f) => FACTOR_LABELS[f.name] ?? f.name);
  const priority = effectivePriority(finding);
  return {
    text:
      `${label(finding)} on ${finding.asset_name} scores ${finding.astra_score}/100, which makes it ${priority}` +
      (finding.analyst_priority && finding.analyst_priority !== finding.priority
        ? ` (the analyst changed it from ASTRA's ${finding.priority})`
        : "") +
      `. Confidence is ${finding.confidence}%: ` +
      (defaults.length
        ? `${defaults.join(" and ").toLowerCase()} ${defaults.length === 1 ? "is" : "are"} unknown, so a default was used.`
        : "every factor rests on observed evidence."),
    bullets: [
      ...top.map(
        (f) => `${FACTOR_LABELS[f.name] ?? f.name}: ${f.contribution.toFixed(1)} of ${(f.weight * 100).toFixed(0)} points (${f.detail})`,
      ),
      ...(finding.kev_listed ? ["Listed in CISA KEV, so it is at least HIGH (CISA BOD 22-01)."] : []),
    ],
    findings: [finding],
    actions: [{ label: "Open investigation", page: "findings", findingId: finding.finding_id }],
    followUps: [`What else is on ${finding.asset_name}?`, "What should I fix first?"],
  };
}

export function answer(rawQuestion: string, context: AskContext): AskAnswer {
  const question = rawQuestion.toLowerCase().trim();
  const active = context.findings.filter(isActive);

  if (!context.findings.length) {
    return {
      text: "There are no findings yet. Upload a VAPT report, audit a risk register, or load the demo environment to start.",
      actions: [
        { label: "Add findings", page: "add-finding" },
        { label: "Command Center", page: "dashboard" },
      ],
    };
  }

  // A specific CVE or finding: explain it.
  const cve = question.match(/cve-\d{4}-\d{4,}/)?.[0]?.toUpperCase();
  const named =
    (cve && context.findings.find((f) => f.cve_id === cve)) ||
    context.findings.find((f) => question.includes(f.finding_id.toLowerCase()));
  if (named) return explain(named);
  if (cve) {
    return {
      text: `${cve} is not among ASTRA's findings. Add it from Add Findings to have it enriched and scored.`,
      actions: [{ label: "Add findings", page: "add-finding" }],
    };
  }

  // A named asset.
  const assets = [...new Set(context.findings.map((f) => f.asset_name))].sort((a, b) => b.length - a.length);
  const asset = assets.find((name) => name && question.includes(name.toLowerCase()));
  if (asset) {
    const onAsset = active.filter((f) => f.asset_name === asset).sort(byUrgency);
    const sample = onAsset[0] ?? context.findings.find((f) => f.asset_name === asset);
    return {
      text: onAsset.length
        ? `${asset} has ${plural(onAsset.length, "open finding")}, ${onAsset.filter((f) => effectivePriority(f) === "HIGH").length} HIGH. ` +
          `Exposure: ${exposureLabel(sample?.internet_facing).toLowerCase()}, criticality: ${sample?.asset_criticality ?? "unknown"}.`
        : `${asset} has no open findings.`,
      findings: onAsset.slice(0, 6),
      actions: [{ label: "Asset Inventory", page: "assets" }],
      followUps: onAsset[0] ? [`Why is ${label(onAsset[0])} ${effectivePriority(onAsset[0])}?`] : [],
    };
  }

  if (has(question, "stale", "accepted", "accept", "deferred", "defer", "exception", "decision", "no longer safe", "invalid")) {
    const stale = context.decisions.filter((d) => d.status === "stale");
    return {
      text: stale.length
        ? `${plural(stale.length, "risk decision")} no longer match${stale.length === 1 ? "es" : ""} the evidence they were made on, out of ${context.decisions.length} accepted or deferred. ASTRA has flagged them for re-review; it never overturns them.`
        : context.decisions.length
          ? `All ${context.decisions.length} accepted or deferred risks still match their evidence.`
          : "No risks have been accepted or deferred yet. Record decisions in Decision Lab; ASTRA then re-checks them after every refresh.",
      bullets: stale.map(
        (d) =>
          `${d.cve_id ?? d.title ?? d.finding_id}: ${d.decision} ${new Date(d.decided_at).toLocaleDateString()}; ${d.explanation.join("; ")}`,
      ),
      actions: [{ label: "Open Decision Center", page: "decision-center" }],
      followUps: ["What should I fix first?"],
    };
  }

  if (has(question, "kev", "exploited", "exploit", "in the wild", "attack")) {
    const kev = active.filter((f) => f.kev_listed).sort(byUrgency);
    return {
      text: kev.length
        ? `${plural(kev.length, "open finding")} ${kev.length === 1 ? "is" : "are"} listed in CISA's Known Exploited Vulnerabilities catalogue: attackers are using ${kev.length === 1 ? "it" : "them"}. CISA requires federal agencies to fix these first.`
        : "No open finding is listed in CISA KEV.",
      findings: kev.slice(0, 6),
      actions: [{ label: "Show high priority", page: "findings", view: "high" }],
    };
  }

  if (has(question, "internet", "exposed", "external", "public", "perimeter")) {
    const exposed = active.filter((f) => f.internet_facing === true).sort(byUrgency);
    const unknown = new Set(active.filter((f) => f.internet_facing === null).map((f) => f.asset_name));
    return {
      text:
        `${plural(exposed.length, "open finding")} sit${exposed.length === 1 ? "s" : ""} on internet-facing assets.` +
        (unknown.size ? ` Exposure is unknown for ${plural(unknown.size, "asset")}; record it in Asset Inventory.` : ""),
      findings: exposed.slice(0, 6),
      actions: [{ label: "Asset Inventory", page: "assets" }],
    };
  }

  if (has(question, "wait", "later", "deprioriti", "ignore", "low risk", "safe to", "noise")) {
    const wait = active
      .filter((f) => (f.cvss_score ?? 0) >= 7 && effectivePriority(f) === "LOW")
      .sort((a, b) => (b.cvss_score ?? 0) - (a.cvss_score ?? 0));
    return {
      text: wait.length
        ? `${plural(wait.length, "finding")} rated 7 or above by CVSS ${wait.length === 1 ? "is" : "are"} LOW in ASTRA: little evidence of exploitation and limited exposure. A "fix every CVSS ≥ 7" policy would spend effort here first.`
        : "No high-CVSS finding is rated LOW right now.",
      bullets: wait.map((f) => `${label(f)}: CVSS ${f.cvss_score}, EPSS ${epssLabel(f.epss_score)}, ${exposureLabel(f.internet_facing).toLowerCase()}`),
      findings: wait.slice(0, 6),
    };
  }

  if (has(question, "review", "pending", "unreviewed", "check", "verify")) {
    const pending = active.filter((f) => f.review_status !== "reviewed" || f.requires_review).sort(byUrgency);
    return {
      text: `${plural(pending.length, "finding")} ${pending.length === 1 ? "is" : "are"} awaiting your review. Agree with ASTRA, change the priority, or mark one as not real.`,
      findings: pending.slice(0, 6),
      actions: [{ label: "Open review queue", page: "findings", view: "review" }],
    };
  }

  if (has(question, "context", "unknown", "missing", "inventory", "criticality")) {
    const missing = [...new Set(active.filter((f) => f.internet_facing === null || !f.asset_criticality).map((f) => f.asset_name))];
    return {
      text: missing.length
        ? `${plural(missing.length, "asset")} lack${missing.length === 1 ? "s" : ""} exposure or criticality, so their findings rely on defaults: ${missing.join(", ")}.`
        : "Every asset with open findings has exposure and criticality recorded.",
      actions: [{ label: "Add asset context", page: "assets" }],
    };
  }

  if (has(question, "fix", "first", "priorit", "urgent", "top", "worst", "most important", "critical", "start")) {
    const top = [...active].sort(byUrgency).slice(0, 5);
    return {
      text: `Start with these ${top.length}. They combine the highest exploitation evidence with the most exposed and important assets.`,
      bullets: top.map((f) => `${label(f)} on ${f.asset_name}: ${effectivePriority(f)} ${f.astra_score}${f.kev_listed ? ", in CISA KEV" : ""}`),
      findings: top,
      followUps: top[0] ? [`Why is ${label(top[0])} ${effectivePriority(top[0])}?`, "Which accepted risks are no longer safe?"] : [],
    };
  }

  if (has(question, "summary", "overview", "posture", "status", "how are we", "how is", "report")) {
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 } as Record<Priority, number>;
    active.forEach((f) => (counts[effectivePriority(f)] += 1));
    const stale = context.decisions.filter((d) => d.status === "stale").length;
    return {
      text:
        `${plural(active.length, "open finding")}: ${counts.HIGH} HIGH, ${counts.MEDIUM} MEDIUM, ${counts.LOW} LOW. ` +
        `${active.filter((f) => f.kev_listed).length} are known-exploited, ` +
        `${active.filter((f) => f.review_status !== "reviewed").length} await review, ` +
        `and ${plural(stale, "accepted risk")} need${stale === 1 ? "s" : ""} re-review. ` +
        `${context.findings.length - active.length} findings are closed.`,
      actions: [{ label: "Export a report", page: "reports" }],
      followUps: ["What should I fix first?", "Which accepted risks are no longer safe?"],
    };
  }

  // Fallback: search.
  const words = question.split(/\s+/).filter((w) => w.length > 2);
  const hits = context.findings
    .filter((f) => {
      const text = [f.cve_id, f.title, f.asset_name, f.cwe_id].filter(Boolean).join(" ").toLowerCase();
      return words.some((w) => text.includes(w));
    })
    .sort(byUrgency);
  return hits.length
    ? {
        text: `I found ${plural(hits.length, "finding")} matching your question.`,
        findings: hits.slice(0, 6),
        followUps: STARTER_QUESTIONS.slice(0, 3),
      }
    : {
        text: "I can answer questions about priorities, exploited vulnerabilities, exposure, accepted risks, reviews and specific CVEs or assets. Try one of these:",
        followUps: STARTER_QUESTIONS,
      };
}
