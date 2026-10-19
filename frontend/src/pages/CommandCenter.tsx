import { useMemo, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ClipboardCheck,
  Command,
  FileUp,
  PlayCircle,
} from "lucide-react";

import type { Finding, Priority } from "../api/findings";
import { effectivePriority, isActive } from "../api/findings";
import type { Page } from "../lib/routes";
import { epssLabel } from "../lib/format";
import { AstraMark, Constellation } from "../components/AstraMark";
import CountUp from "../components/CountUp";
import { FindingPriority, KevBadge } from "../components/Badges";
import { PRIORITY_DOT } from "../lib/labels";
import FactorBar from "../components/FactorBar";
import ActionPlan from "../components/ActionPlan";

interface Props {
  findings: Finding[];
  loading: boolean;
  error: string | null;
  governance: GovernanceSummary | null;
  onNavigate: (page: Page, options?: { findingId?: string | null; view?: string | null }) => void;
  onOpenPalette: () => void;
  onAsk: (question: string) => void;
  onLoadDemo: () => void;
  demoLoading: boolean;
}

interface GovernanceDecision {
  finding_id: string;
  title: string | null;
  cve_id: string | null;
  decision: string;
  decided_at: string;
  status: "stale" | "valid";
  explanation: string[];
}

interface GovernanceSummary {
  count: number;
  stale: number;
  decisions?: GovernanceDecision[];
}

const PRIORITY_ORDER: Record<Priority, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

/* --------------------------------------------------------------- pipeline */

function Pipeline({
  stages,
}: {
  stages: { label: string; value: number; tone: string; onClick: () => void }[];
}) {
  return (
    <section className="rounded-xl border border-slate-800 bg-surface px-5 py-4">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">Workflow · finding to closure</h2>
        <span className="text-[11px] text-slate-500">Click a step to see its findings</span>
      </div>
      <ol className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        {stages.map((stage, index) => (
          <li key={stage.label}>
            <button
              type="button"
              onClick={stage.onClick}
              className="group flex w-full items-center gap-3 rounded-lg border border-slate-800 bg-inset px-3 py-2.5 text-left transition hover:border-slate-700"
            >
              <span className={`font-mono text-xl font-semibold ${stage.value ? stage.tone : "text-slate-600"}`}>
                <CountUp value={stage.value} />
              </span>
              <span className="min-w-0 text-[11.5px] leading-4 text-slate-400 group-hover:text-slate-200">
                <span className="block font-mono text-[9.5px] text-slate-600">0{index + 1}</span>
                {stage.label}
              </span>
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* ---------------------------------------------------------- context chart */

/** The common baseline policy: remediate everything with CVSS >= 7. */
const CVSS_POLICY = 7;
const HIGH_SCORE = 70;
const MEDIUM_SCORE = 57;

/**
 * The thesis in one picture. Each dot is a finding, placed by CVSS (x) and
 * ASTRA score (y). The shaded corners are where ASTRA disagrees with a
 * "fix everything with CVSS >= 7" policy: top-left, findings that policy
 * would miss although ASTRA rates them HIGH; bottom-right, findings that
 * policy would fix first although the evidence says they can wait.
 */
function ContextScatter({
  findings,
  onOpen,
}: {
  findings: Finding[];
  onOpen: (finding: Finding) => void;
}) {
  const [hover, setHover] = useState<Finding | null>(null);
  const [open, setOpen] = useState(false);
  const points = findings.filter((finding) => finding.cvss_score !== null);
  const W = 760;
  const H = 300;
  const pad = { left: 40, right: 16, top: 14, bottom: 34 };
  const x = (cvss: number) => pad.left + (cvss / 10) * (W - pad.left - pad.right);
  const y = (score: number) => H - pad.bottom - (score / 100) * (H - pad.top - pad.bottom);

  const escalated = points.filter((f) => (f.cvss_score ?? 0) < CVSS_POLICY && f.astra_score >= HIGH_SCORE);
  const canWait = points.filter((f) => (f.cvss_score ?? 0) >= CVSS_POLICY && f.astra_score < MEDIUM_SCORE);

  return (
    <section className="rounded-xl border border-slate-800 bg-surface">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex w-full flex-wrap items-center justify-between gap-3 px-6 py-4 text-left transition hover:bg-white/[0.02]"
      >
        <span>
          <span className="block text-[10.5px] font-semibold uppercase tracking-[0.2em] text-violet-300/80">Why context matters</span>
          <span className="mt-1 block text-sm font-medium text-white">Where ASTRA disagrees with “fix every CVSS ≥ 7”</span>
        </span>
        <span className="flex items-center gap-4 text-xs">
          <span><b className="font-mono text-base text-red-300">{escalated.length}</b> <span className="text-slate-500">escalated</span></span>
          <span><b className="font-mono text-base text-emerald-300">{canWait.length}</b> <span className="text-slate-500">can wait</span></span>
          <span className="flex items-center gap-1 text-slate-400">
            {open ? "Hide chart" : "Show chart"}
            <ChevronDown size={14} className={`transition ${open ? "rotate-180" : ""}`} />
          </span>
        </span>
      </button>
      {open && (
      <>
      <div className="flex flex-wrap items-end justify-between gap-3 border-y border-slate-800 px-6 py-4">
        <div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">
            Each dot is an open finding. The shaded corners are the disagreements: findings that policy would miss
            although exploitation evidence makes them urgent, and findings it would fix first although the evidence says
            they can wait.
          </p>
        </div>
        <div className="flex flex-wrap gap-4 text-[10.5px] text-slate-500">
          <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-red-400 ring-2 ring-white/60" />In CISA KEV</span>
          <span className="flex items-center gap-1.5"><span className="h-px w-4 border-t border-dashed border-red-400/60" />HIGH ≥ {HIGH_SCORE}</span>
          <span className="flex items-center gap-1.5"><span className="h-px w-4 border-t border-dashed border-amber-400/60" />MEDIUM ≥ {MEDIUM_SCORE}</span>
        </div>
      </div>

      {points.length === 0 ? (
        <div className="p-10 text-center text-xs text-slate-500">No open findings with a CVSS score yet.</div>
      ) : (
        <div className="grid gap-5 p-5 lg:grid-cols-[1fr_220px]">
          <div className="relative">
            <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="CVSS against ASTRA score for each open finding">
              {/* Disagreement zones */}
              <rect x={x(0)} y={y(100)} width={x(CVSS_POLICY) - x(0)} height={y(HIGH_SCORE) - y(100)} className="fill-red-400/[0.06]" />
              <rect x={x(CVSS_POLICY)} y={y(MEDIUM_SCORE)} width={x(10) - x(CVSS_POLICY)} height={y(0) - y(MEDIUM_SCORE)} className="fill-emerald-400/[0.06]" />
              <text x={x(0) + 8} y={y(100) + 14} className="fill-red-300/70 text-[10px] font-semibold">ESCALATED</text>
              <text x={x(10) - 8} y={y(0) - 8} textAnchor="end" className="fill-emerald-300/70 text-[10px] font-semibold">CAN WAIT</text>

              {[0, 25, 50, 75, 100].map((tick) => (
                <g key={tick}>
                  <line x1={pad.left} x2={W - pad.right} y1={y(tick)} y2={y(tick)} className="stroke-slate-800" strokeWidth="1" />
                  <text x={pad.left - 8} y={y(tick) + 3} textAnchor="end" className="fill-slate-600 text-[10px]">{tick}</text>
                </g>
              ))}
              {[0, 2, 4, 6, 8, 10].map((tick) => (
                <text key={tick} x={x(tick)} y={H - 16} textAnchor="middle" className="fill-slate-600 text-[10px]">{tick}</text>
              ))}
              <text x={(pad.left + W - pad.right) / 2} y={H - 2} textAnchor="middle" className="fill-slate-500 text-[10px] uppercase tracking-wider">CVSS base score</text>
              <text x={12} y={(pad.top + H - pad.bottom) / 2} textAnchor="middle" transform={`rotate(-90 12 ${(pad.top + H - pad.bottom) / 2})`} className="fill-slate-500 text-[10px] uppercase tracking-wider">ASTRA score</text>

              <line x1={pad.left} x2={W - pad.right} y1={y(HIGH_SCORE)} y2={y(HIGH_SCORE)} className="stroke-red-400/40" strokeDasharray="4 5" />
              <line x1={pad.left} x2={W - pad.right} y1={y(MEDIUM_SCORE)} y2={y(MEDIUM_SCORE)} className="stroke-amber-400/40" strokeDasharray="4 5" />
              <line x1={x(CVSS_POLICY)} x2={x(CVSS_POLICY)} y1={y(100)} y2={y(0)} className="stroke-slate-500" strokeDasharray="2 4" />
              <text x={x(CVSS_POLICY) + 6} y={y(0) - 8} className="fill-slate-500 text-[10px]">CVSS ≥ 7 policy →</text>

              {points.map((finding, index) => {
                const priority = effectivePriority(finding);
                const cx = x(finding.cvss_score ?? 0);
                const cy = y(finding.astra_score);
                const fill = { HIGH: "fill-red-400", MEDIUM: "fill-amber-400", LOW: "fill-emerald-400" }[priority];
                const active = hover?.finding_id === finding.finding_id;
                return (
                  <g
                    key={finding.finding_id}
                    className="cursor-pointer"
                    style={{ animation: `astra-fade-in 0.4s ease-out ${index * 30}ms both` }}
                    onMouseEnter={() => setHover(finding)}
                    onMouseLeave={() => setHover(null)}
                    onClick={() => onOpen(finding)}
                  >
                    <circle cx={cx} cy={cy} r={active ? 12 : 0} className={`${fill} opacity-20 transition-all duration-200`} />
                    <circle
                      cx={cx}
                      cy={cy}
                      r={active ? 7 : 5.5}
                      className={`${fill} ${finding.kev_listed ? "stroke-white/70" : "stroke-surface"} transition-all duration-200`}
                      strokeWidth={finding.kev_listed ? 2 : 1.5}
                    />
                  </g>
                );
              })}
            </svg>

            {hover && (
              <div
                className="animate-pop pointer-events-none absolute z-10 w-60 rounded-lg border border-slate-700 bg-surface/95 p-3 shadow-xl backdrop-blur"
                style={{
                  left: `min(calc(${(x(hover.cvss_score ?? 0) / W) * 100}% + 14px), calc(100% - 15rem))`,
                  top: `calc(${(y(hover.astra_score) / H) * 100}% - 20px)`,
                }}
              >
                <div className="truncate text-xs font-semibold text-white">{hover.cve_id ?? hover.title}</div>
                <div className="mt-0.5 truncate text-[11px] text-slate-500">
                  {hover.asset_name}
                  {hover.cve_id && hover.title ? ` · ${hover.title}` : ""}
                </div>
                <div className="mt-2 grid grid-cols-3 gap-2 font-mono text-[10.5px]">
                  <div><div className="text-slate-600">CVSS</div><div className="text-slate-200">{hover.cvss_score}</div></div>
                  <div><div className="text-slate-600">ASTRA</div><div className="text-cyan-300">{hover.astra_score}</div></div>
                  <div><div className="text-slate-600">EPSS</div><div className="text-slate-200">{epssLabel(hover.epss_score)}</div></div>
                </div>
                <div className="mt-2 text-[10.5px] text-slate-500">Click to investigate</div>
              </div>
            )}
          </div>

          <div className="flex flex-col justify-center gap-3">
            <div className="rounded-lg border border-red-400/15 bg-red-400/[0.04] p-4">
              <div className="text-3xl font-semibold text-red-300"><CountUp value={escalated.length} /></div>
              <div className="mt-1 text-xs font-medium text-slate-300">Escalated</div>
              <div className="mt-1 text-[11px] leading-4 text-slate-500">CVSS below 7, yet HIGH on exploitation evidence and context. A CVSS policy would miss them.</div>
            </div>
            <div className="rounded-lg border border-emerald-400/15 bg-emerald-400/[0.04] p-4">
              <div className="text-3xl font-semibold text-emerald-300"><CountUp value={canWait.length} /></div>
              <div className="mt-1 text-xs font-medium text-slate-300">Can wait</div>
              <div className="mt-1 text-[11px] leading-4 text-slate-500">CVSS 7 or above, yet LOW: little evidence of exploitation in this context. Effort saved.</div>
            </div>
          </div>
        </div>
      )}
      </>
      )}
    </section>
  );
}

/* ---------------------------------------------------- stale decisions */

function StaleDecisions({
  decisions,
  onOpen,
}: {
  decisions: GovernanceDecision[];
  onOpen: () => void;
}) {
  const stale = decisions.filter((decision) => decision.status === "stale");
  return (
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-surface">
      <div className="flex items-end justify-between gap-3 border-b border-slate-800 px-6 py-5">
        <div>
          <div className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-violet-300/80">Decision integrity</div>
          <h2 className="mt-1.5 text-lg font-medium text-white">Accepted risks to re-review</h2>
        </div>
        <button type="button" onClick={onOpen} className="flex items-center gap-1 text-xs text-slate-500 transition hover:text-cyan-300">
          Decision Center <ArrowRight size={13} />
        </button>
      </div>
      {stale.length === 0 ? (
        <div className="flex items-center gap-3 px-6 py-6 text-xs text-slate-400">
          <CheckCircle2 size={16} className="text-emerald-300" />
          {decisions.length
            ? `All ${decisions.length} accepted or deferred risks still match the evidence.`
            : "No accepted or deferred risks yet."}
        </div>
      ) : (
        <div className="stagger divide-y divide-slate-800">
          {stale.slice(0, 3).map((decision) => (
            <button
              key={decision.finding_id}
              type="button"
              onClick={onOpen}
              className="flex w-full items-start gap-3 px-6 py-4 text-left transition hover:bg-white/[0.02]"
            >
              <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-amber-400" />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm text-slate-200">
                  {decision.cve_id ?? decision.title ?? decision.finding_id}
                </span>
                <span className="mt-0.5 block text-[11px] capitalize text-slate-500">
                  {decision.decision} {new Date(decision.decided_at).toLocaleDateString([], { month: "short", year: "numeric" })}
                </span>
                <span className="mt-1 block text-xs text-amber-300">
                  {decision.explanation.map((text) => text[0].toUpperCase() + text.slice(1)).join("; ")}
                </span>
              </span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

/* -------------------------------------------------------------- queue */

function AttentionQueue({ findings, onOpen, onAll }: { findings: Finding[]; onOpen: (f: Finding) => void; onAll: () => void }) {
  return (
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-surface">
      <div className="flex items-end justify-between gap-3 border-b border-slate-800 px-6 py-5">
        <div>
          <div className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-red-300/80">Fix first</div>
          <h2 className="mt-1.5 text-lg font-medium text-white">Attention queue</h2>
          <p className="mt-0.5 text-[11px] text-slate-500">The bar shows what makes up each score; open a finding for details.</p>
        </div>
        <button type="button" onClick={onAll} className="flex items-center gap-1 text-xs text-slate-500 transition hover:text-cyan-300">
          All findings <ArrowRight size={13} />
        </button>
      </div>

      <div className="stagger divide-y divide-slate-800">
        {findings.map((finding, index) => (
          <button
            key={finding.finding_id}
            type="button"
            onClick={() => onOpen(finding)}
            className="group flex w-full items-center gap-4 px-6 py-4 text-left transition hover:bg-white/[0.02]"
          >
            <span className="w-5 shrink-0 font-mono text-xs text-slate-600">{String(index + 1).padStart(2, "0")}</span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="truncate text-sm font-medium text-slate-200">
                  {finding.cve_id ?? finding.title ?? "Unidentified finding"}
                </span>
                {finding.kev_listed && <KevBadge />}
              </div>
              <div className="mt-1 truncate text-[11px] text-slate-500">
                {finding.asset_name}
                {finding.cve_id && finding.title ? ` · ${finding.title}` : ""}
              </div>
              <div className="mt-2.5 max-w-sm">
                <FactorBar finding={finding} />
              </div>
            </div>
            <div className="hidden text-right sm:block">
              <div className="font-mono text-xl font-semibold text-white">{finding.astra_score}</div>
              <div className="text-[10px] uppercase tracking-wider text-slate-600">score</div>
            </div>
            <FindingPriority finding={finding} />
            <ArrowRight size={14} className="shrink-0 text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-cyan-300" />
          </button>
        ))}
      </div>
    </section>
  );
}

/* -------------------------------------------------------------- onboarding */

function Onboarding({ onNavigate, onLoadDemo, demoLoading }: Pick<Props, "onNavigate" | "onLoadDemo" | "demoLoading">) {
  const options = [
    {
      icon: <PlayCircle size={18} />,
      title: "Load the demo environment",
      text: "A fictional company with real CVEs, an asset inventory and risk decisions. Threat intelligence is fetched live from NVD, EPSS and CISA KEV.",
      action: demoLoading ? "Loading…" : "Load demo",
      onClick: onLoadDemo,
      primary: true,
    },
    {
      icon: <FileUp size={18} />,
      title: "Upload a VAPT report",
      text: "Drop a penetration-test PDF. ASTRA extracts each finding, checks it against the report text and enriches it from official sources.",
      action: "Upload report",
      onClick: () => onNavigate("add-finding"),
    },
    {
      icon: <ClipboardCheck size={18} />,
      title: "Audit your risk register",
      text: "Upload the CSV of risks you accepted. ASTRA shows which are now exploited in the wild.",
      action: "Audit register",
      onClick: () => onNavigate("risk-audit"),
    },
  ];

  return (
    <div className="stagger grid gap-4 lg:grid-cols-3">
      {options.map((option) => (
        <button
          key={option.title}
          type="button"
          onClick={option.onClick}
          disabled={option.primary && demoLoading}
          className={`lift group flex flex-col rounded-xl border p-6 text-left ${
            option.primary
              ? "border-cyan-400/25 bg-gradient-to-br from-cyan-400/[0.08] to-indigo-400/[0.04]"
              : "border-slate-800 bg-surface hover:border-slate-700"
          }`}
        >
          <span className={`flex h-10 w-10 items-center justify-center rounded-xl border ${option.primary ? "border-cyan-400/30 text-cyan-300" : "border-slate-800 text-slate-400"}`}>
            {option.icon}
          </span>
          <div className="mt-5 text-base font-medium text-white">{option.title}</div>
          <p className="mt-2 flex-1 text-xs leading-5 text-slate-500">{option.text}</p>
          <span className={`mt-5 flex items-center gap-1.5 text-xs font-semibold ${option.primary ? "text-cyan-300" : "text-slate-400 group-hover:text-cyan-300"}`}>
            {option.action} <ArrowRight size={13} className="transition group-hover:translate-x-0.5" />
          </span>
        </button>
      ))}
    </div>
  );
}

function Skeleton() {
  return (
    <div className="mx-auto max-w-[1680px] space-y-6 p-6 lg:p-8">
      <div className="skeleton h-10 w-72" />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((i) => <div key={i} className="skeleton h-36" />)}
      </div>
      <div className="skeleton h-48" />
      <div className="grid gap-6 xl:grid-cols-2">
        <div className="skeleton h-80" />
        <div className="skeleton h-80" />
      </div>
    </div>
  );
}

export default function CommandCenter({ findings, loading, error, governance, onNavigate, onOpenPalette, onAsk, onLoadDemo, demoLoading }: Props) {
  const stats = useMemo(() => {
    const active = findings.filter(isActive);
    const counts: Record<Priority, number> = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const finding of active) counts[effectivePriority(finding)] += 1;
    const queue = [...active]
      .sort(
        (a, b) =>
          PRIORITY_ORDER[effectivePriority(a)] - PRIORITY_ORDER[effectivePriority(b)] ||
          b.astra_score - a.astra_score,
      )
      .slice(0, 5);
    return {
      active,
      counts,
      queue,
      kev: active.filter((f) => f.kev_listed).length,
      awaitingReview: active.filter((f) => f.review_status !== "reviewed" || f.requires_review).length,
      reviewed: active.filter((f) => f.review_status === "reviewed").length,
      inProgress: findings.filter((f) => f.status === "in_progress").length,
      closed: findings.filter((f) => !isActive(f)).length,
    };
  }, [findings]);

  if (loading) return <Skeleton />;

  const open = (finding: Finding) => onNavigate("findings", { findingId: finding.finding_id });
  const stale = governance?.stale ?? 0;

  const headline =
    stats.active.length === 0
      ? findings.length
        ? "Every finding is closed. Nothing needs you right now."
        : "Bring in your first findings to start prioritising."
      : [
          stats.kev ? `${stats.kev} known-exploited` : null,
          stats.awaitingReview ? `${stats.awaitingReview} awaiting review` : null,
          stale ? `${stale} risk decision${stale === 1 ? "" : "s"} gone stale` : null,
        ]
          .filter(Boolean)
          .join(" · ") || "Your findings are reviewed and your decisions hold.";

  const title =
    stats.active.length === 0
      ? findings.length
        ? "All clear."
        : "Welcome to ASTRA."
      : stats.counts.HIGH
        ? `${stats.counts.HIGH} finding${stats.counts.HIGH === 1 ? " needs" : "s need"} action now.`
        : "No HIGH priority findings open.";

  return (
    <div className="mx-auto max-w-[1680px] p-6 lg:p-8">
      <header className="relative mb-6 overflow-hidden rounded-2xl border border-slate-800 bg-sidebar shadow-[var(--shadow-card)]">
        <Constellation className="pointer-events-none absolute inset-0 h-full w-full text-cyan-300 [mask-image:linear-gradient(to_left,black_25%,transparent_70%)]" />
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_85%_0%,color-mix(in_srgb,var(--color-cyan-400)_22%,transparent),transparent_55%)]" />

        <div className="relative grid gap-8 px-6 py-8 lg:grid-cols-[1.35fr_1fr] lg:px-10 lg:py-10">
          <div className="min-w-0">
            <div className="animate-enter flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] font-semibold uppercase tracking-[0.16em]">
              <span className="flex items-center gap-2 text-cyan-300">
                <span className="live-dot h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Risk briefing
              </span>
              <span className="text-slate-500">
                {new Date().toLocaleDateString([], { weekday: "long", day: "numeric", month: "long", year: "numeric" })}
              </span>
            </div>
            <h1 className="animate-enter mt-4 text-3xl font-bold text-white lg:text-[2.6rem] lg:leading-[1.12]">
              {title}
            </h1>
            <p className="animate-enter mt-3 max-w-xl text-[14.5px] leading-6 text-slate-400">{headline}</p>

            <div className="animate-enter mt-6 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onNavigate("add-finding")}
                className="flex h-10 items-center gap-2 rounded-lg bg-cyan-400 px-4 text-[13px] font-semibold text-[var(--on-brand)] transition hover:bg-cyan-300"
              >
                <FileUp size={15} /> Add findings
              </button>
              <button
                type="button"
                onClick={() => onAsk("What should I fix first?")}
                className="flex h-10 items-center gap-2 rounded-lg border border-slate-700 px-4 text-[13px] font-medium text-slate-300 transition hover:border-cyan-400/50 hover:text-white"
              >
                <AstraMark size={14} /> What should I fix first?
              </button>
              <button
                type="button"
                onClick={onOpenPalette}
                className="hidden h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 text-[13px] font-medium text-slate-400 transition hover:border-cyan-400/50 hover:text-white sm:flex"
              >
                <Command size={14} /> Jump <kbd>Ctrl K</kbd>
              </button>
            </div>
          </div>

          <div className="animate-enter flex flex-col justify-center rounded-xl border border-slate-800 bg-slate-950/60 p-5 backdrop-blur">
            <div>
              <div className="flex items-baseline justify-between">
                <span className="text-[10.5px] font-semibold uppercase tracking-[0.16em] text-slate-500">Open findings by priority</span>
                <span className="font-mono text-[11px] text-slate-500">{stats.active.length} open</span>
              </div>
              <div className="mt-4 space-y-3">
                {(["HIGH", "MEDIUM", "LOW"] as Priority[]).map((priority) => {
                  const value = stats.counts[priority];
                  const share = stats.active.length ? (value / stats.active.length) * 100 : 0;
                  return (
                    <button
                      key={priority}
                      type="button"
                      onClick={() => onNavigate("findings", { view: priority === "HIGH" ? "high" : "all" })}
                      className="group block w-full text-left"
                    >
                      <div className="flex items-baseline justify-between text-[12px]">
                        <span className="font-semibold tracking-wide text-slate-300 group-hover:text-white">{priority}</span>
                        <span className="font-mono text-lg font-semibold text-white">
                          <CountUp value={value} />
                        </span>
                      </div>
                      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-[width] duration-700 ${PRIORITY_DOT[priority]}`}
                          style={{ width: `${Math.max(share, value ? 3 : 0)}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </header>

      {error && (
        <div className="mb-6 rounded-xl border border-red-400/20 bg-red-400/[0.04] p-4 text-sm text-red-300">{error}</div>
      )}

      {findings.length === 0 && !error ? (
        <Onboarding onNavigate={onNavigate} onLoadDemo={onLoadDemo} demoLoading={demoLoading} />
      ) : (
        <div className="space-y-6">
          <Pipeline
            stages={[
              { label: "Brought in", value: findings.length, tone: "text-cyan-300", onClick: () => onNavigate("findings", { view: "all" }) },
              { label: "Awaiting review", value: stats.awaitingReview, tone: "text-amber-300", onClick: () => onNavigate("findings", { view: "review" }) },
              { label: "Reviewed", value: stats.reviewed, tone: "text-sky-300", onClick: () => onNavigate("findings", { view: "reviewed" }) },
              { label: "Accepted / deferred", value: governance?.count ?? 0, tone: "text-violet-300", onClick: () => onNavigate("decision-center") },
              { label: "Being fixed", value: stats.inProgress, tone: "text-sky-300", onClick: () => onNavigate("findings", { view: "in_progress" }) },
              { label: "Closed", value: stats.closed, tone: "text-emerald-300", onClick: () => onNavigate("findings", { view: "closed" }) },
            ]}
          />

          <ActionPlan
            findingIds={stats.active.map((finding) => finding.finding_id)}
            onOpenReports={() => onNavigate("reports")}
          />

          <div className="grid gap-6 xl:grid-cols-[1.6fr_1fr]">
            <AttentionQueue findings={stats.queue} onOpen={open} onAll={() => onNavigate("findings")} />
            <StaleDecisions decisions={governance?.decisions ?? []} onOpen={() => onNavigate("decision-center")} />
          </div>

          <ContextScatter findings={stats.active} onOpen={open} />
        </div>
      )}
    </div>
  );
}
