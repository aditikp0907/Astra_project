import { useEffect } from "react";
import { ArrowLeft, ArrowRight, BookOpen, Check, MousePointerClick, X, Zap } from "lucide-react";

export type GuidePage =
  | "dashboard"
  | "risk-audit"
  | "findings"
  | "assets"
  | "add-finding"
  | "threat-intelligence"
  | "analysis"
  | "decision-center"
  | "decision-lab"
  | "risk-operations"
  | "fix-tracker"
  | "evidence"
  | "reports"
  | "engine-health";

interface Step {
  page: GuidePage;
  title: string;
  what: string;
  you: string;
  auto?: string;
}

/** One step per page, in the order an analyst would use them. */
const GUIDE_STEPS: Step[] = [
  {
    page: "dashboard",
    title: "Welcome to ASTRA",
    what: "ASTRA tells you which vulnerabilities to fix first, keeps that list current as attackers move, and warns you when a risk you accepted is no longer safe. This guide opens each page as it explains it.",
    you: "Use Next to walk through the pages, or Skip to start working. Reopen the guide any time from the Guide button in the top bar.",
  },
  {
    page: "dashboard",
    title: "Command Center",
    what: "The overview: open risk, the workflow from finding to closure, what to fix first, accepted risks that have gone stale, and where ASTRA disagrees with a CVSS-only policy.",
    you: "Start here each day. Click any number or stage to see those findings. Press Ctrl K anywhere to jump to a page, finding or action.",
    auto: "Updates by itself whenever findings are added or re-scored.",
  },
  {
    page: "add-finding",
    title: "1 · Bring in: Add Findings",
    what: "Brings findings into ASTRA: upload a VAPT / penetration-test PDF (typed or scanned), or type a single finding in. The upload register below the form shows who uploaded which report, for which organisation.",
    you: "Enter the organisation and your name, drop in the PDF and click Assess report. For a manual finding, fill in what you know and leave the rest as Unknown.",
    auto: "ASTRA reads the PDF (OCR for scanned pages), separates the individual findings, ignores anything the report does not state, pulls CVSS from NVD, EPSS from FIRST and KEV status from CISA, and scores each finding. Uploading the same report again updates its findings instead of duplicating them.",
  },
  {
    page: "risk-audit",
    title: "1 · Bring in: Risk Register Audit",
    what: "Checks the list of vulnerabilities your organisation accepted or deferred against the live CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS. It shows which ones attackers are already using, which are linked to ransomware, and for how long.",
    you: "Upload a CSV with a CVE column (a decision date makes it sharper), or click Try the sample register. Then click Track in ASTRA so they are watched from now on.",
    auto: "Every check is live against the official feeds; nothing is stored unless you track it.",
  },
  {
    page: "findings",
    title: "2 · Understand: Findings",
    what: "Every finding with its priority, how the score is built, and where it is in its lifecycle (open, in remediation, remediated, false positive). Opening one shows the score breakdown, evidence and sources.",
    you: "Work the Awaiting review view: agree with ASTRA, change the priority (pick yours and say why), or mark it not a real vulnerability. Move it to In remediation and Remediated as the fix progresses.",
    auto: "Findings resting on missing data are flagged for review automatically.",
  },
  {
    page: "assets",
    title: "2 · Understand: Asset Inventory",
    what: "Exposure, business criticality and data sensitivity for each asset. They are 35% of every ASTRA score, and no scanner or CVE feed knows them; only you do.",
    you: "Click Add context on any asset with Unknown values. Enter it once; it applies to every finding on that asset.",
    auto: "Saving re-scores the asset's findings, records the change, and re-checks accepted risks whose priority rose.",
  },
  {
    page: "threat-intelligence",
    title: "2 · Understand: Threat Intelligence",
    what: "Which findings have exploitation evidence (EPSS, CISA KEV, CTI, ATT&CK) and the Intelligence Refresh panel.",
    you: "Click Refresh now to re-check every CVE immediately instead of waiting for the daily run.",
    auto: "Every 24 hours ASTRA re-checks all CVEs, re-scores findings and records each change.",
  },
  {
    page: "analysis",
    title: "2 · Understand: Analysis",
    what: "Compares technical severity (CVSS) with ASTRA's contextual priority, and draws a mind map of how assets, findings and shared weaknesses connect. CVSS itself is never changed.",
    you: "Click a finding in the chart or the map to investigate it. Hover the map to trace a finding's links.",
  },
  {
    page: "decision-center",
    title: "3 · Decide: Decision Center",
    what: "The global priority queue, plus Decision integrity: every accepted or deferred risk, and whether the evidence it was decided on still holds.",
    you: "Work the queue from the top. Re-review any decision marked stale (amber).",
    auto: "A decision turns stale on its own when its CVE enters CISA KEV, its priority rises to HIGH, or its acceptance expires.",
  },
  {
    page: "decision-lab",
    title: "3 · Decide: Decision Lab",
    what: "What-if analysis and formal risk decisions with their full history.",
    you: "Try changing exposure or criticality to see the effect on the score. Record a decision (accept, defer, clear) with a reason and expiry date.",
    auto: "ASTRA saves the evidence each decision was made on, so it can tell you when it stops being valid.",
  },
  {
    page: "risk-operations",
    title: "4 · Act: Risk Operations",
    what: "Remediation tracking for a finding: attack paths, remediation actions with owners, and SLA due dates.",
    you: "Add actions, assign owners, set SLAs and mark them done.",
    auto: "Overdue SLAs are highlighted.",
  },
  {
    page: "fix-tracker",
    title: "4 · Act: Fix Tracker",
    what: "The plan as work for each team: who owns which fix, by when, and how to check it worked. When the re-test arrives, ASTRA compares it with the original report for you.",
    you: "Download the tasks for Jira, Azure DevOps or ServiceNow and the deadlines for your calendar. Mark actions started or fixed. After uploading a re-test, compare it here and close what was fixed in one click.",
    auto: "Findings the re-test reports again are re-opened, and every change is written to the finding's history.",
  },
  {
    page: "evidence",
    title: "4 · Act: Audit Evidence",
    what: "Everything an auditor asks for after a VAPT, in one ZIP file: every finding with its deadline and closure date, re-test proof, accepted risks and the reports they came from, mapped to ISO 27001, PCI DSS, SEBI CSCRF, RBI and CERT-In.",
    you: "Choose the organisation and download the evidence pack. Fix anything listed as overdue before the audit.",
    auto: "A fingerprint of every file is included, so anyone can check nothing was changed afterwards.",
  },
  {
    page: "reports",
    title: "4 · Act: Reports",
    what: "A complete, client-ready assessment report: cover, executive summary, relationship mind map, findings overview, detailed findings with evidence and recommendations, and the method.",
    you: "Fill in the title and who it is for, choose the scope (all findings, one organisation or one report), then click Print / Save PDF. CSV and HTML downloads are there too.",
  },
  {
    page: "engine-health",
    title: "Engine Health",
    what: "The operational status of the ASTRA backend and its assessment pipeline.",
    you: "Check here first if something is not working; if it shows offline, run .\\astra.ps1 start.",
  },
  {
    page: "dashboard",
    title: "Alerts: ASTRA tells you",
    what: "The bell in the top bar shows what changed while you were away: CVEs that became known-exploited, raised priorities, and risk decisions that need re-review.",
    you: "Click an alert to jump straight to the finding or to Decision Center. That's it: you're ready.",
    auto: "Alerts appear by themselves after each automatic refresh.",
  },
];

interface GuideTourProps {
  step: number;
  onStep: (step: number) => void;
  onNavigate: (page: GuidePage) => void;
  onClose: () => void;
}

export default function GuideTour({ step, onStep, onNavigate, onClose }: GuideTourProps) {
  const current = GUIDE_STEPS[step];
  const last = step === GUIDE_STEPS.length - 1;

  // Show the page this step describes.
  useEffect(() => {
    onNavigate(current.page);
  }, [current.page, onNavigate]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
      if (event.key === "ArrowRight" && !last) onStep(step + 1);
      if (event.key === "ArrowLeft" && step > 0) onStep(step - 1);
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [step, last, onStep, onClose]);

  return (
    <div
      role="dialog"
      aria-label="ASTRA user guide"
      className="fixed bottom-4 right-4 z-[60] w-[min(440px,calc(100vw-2rem))] overflow-hidden rounded-2xl border border-cyan-400/25 bg-surface shadow-2xl shadow-black/50"
    >
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3">
        <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400">
          <BookOpen size={13} /> User guide · {step + 1} / {GUIDE_STEPS.length}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close guide"
          className="rounded-md p-1 text-slate-500 hover:bg-white/[0.04] hover:text-slate-200"
        >
          <X size={15} />
        </button>
      </div>

      <div className="px-5 py-4">
        <h2 className="text-lg font-semibold text-white">{current.title}</h2>
        <p className="mt-2 text-[13px] leading-6 text-slate-400">{current.what}</p>

        <div className="mt-4 space-y-2">
          <div className="flex gap-2.5 rounded-lg border border-slate-800 bg-inset px-3 py-2.5">
            <MousePointerClick size={14} className="mt-0.5 shrink-0 text-cyan-400" />
            <p className="text-xs leading-5 text-slate-300">
              <span className="font-semibold text-white">You: </span>
              {current.you}
            </p>
          </div>
          {current.auto && (
            <div className="flex gap-2.5 rounded-lg border border-slate-800 bg-inset px-3 py-2.5">
              <Zap size={14} className="mt-0.5 shrink-0 text-emerald-400" />
              <p className="text-xs leading-5 text-slate-300">
                <span className="font-semibold text-white">Automatic: </span>
                {current.auto}
              </p>
            </div>
          )}
        </div>

        <div className="mt-4 flex flex-wrap gap-1.5" aria-hidden>
          {GUIDE_STEPS.map((item, index) => (
            <button
              key={`${item.title}-${index}`}
              type="button"
              tabIndex={-1}
              onClick={() => onStep(index)}
              title={item.title}
              className={`h-1.5 rounded-full transition-all ${
                index === step ? "w-6 bg-cyan-400" : index < step ? "w-1.5 bg-cyan-400/40" : "w-1.5 bg-slate-700"
              }`}
            />
          ))}
        </div>
      </div>

      <div className="flex items-center justify-between gap-2 border-t border-slate-800 px-5 py-3">
        <button
          type="button"
          onClick={onClose}
          className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-500 hover:text-slate-300"
        >
          {last ? "Close" : "Skip guide"}
        </button>
        <div className="flex gap-2">
          {step > 0 && (
            <button
              type="button"
              onClick={() => onStep(step - 1)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 px-3 py-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-400 hover:text-slate-200"
            >
              <ArrowLeft size={12} /> Back
            </button>
          )}
          <button
            type="button"
            onClick={() => (last ? onClose() : onStep(step + 1))}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-cyan-300 hover:bg-cyan-400/20"
          >
            {last ? (
              <>
                <Check size={12} /> Start using ASTRA
              </>
            ) : (
              <>
                Next <ArrowRight size={12} />
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
