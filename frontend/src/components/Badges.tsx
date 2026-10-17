import { UserCheck } from "lucide-react";

import type { Finding, FindingStatus, Priority } from "../api/findings";
import { PRIORITY_DOT, STATUS_LABELS } from "../lib/labels";

const PRIORITY_STYLES: Record<Priority, string> = {
  HIGH: "border-red-400/25 bg-red-400/[0.08] text-red-300",
  MEDIUM: "border-amber-400/25 bg-amber-400/[0.08] text-amber-300",
  LOW: "border-emerald-400/25 bg-emerald-400/[0.08] text-emerald-300",
};

export function PriorityBadge({
  priority,
  size = "md",
}: {
  priority: Priority;
  size?: "sm" | "md";
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-bold tracking-[0.12em] ${
        size === "sm" ? "px-1.5 py-0.5 text-[9.5px]" : "px-2 py-1 text-[10.5px]"
      } ${PRIORITY_STYLES[priority]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${PRIORITY_DOT[priority]}`} />
      {priority}
    </span>
  );
}

/**
 * ASTRA's priority, plus the analyst's when they changed it. Both are shown:
 * the analyst's decision never hides what the model recommended.
 */
export function FindingPriority({ finding }: { finding: Finding }) {
  if (!finding.analyst_priority || finding.analyst_priority === finding.priority) {
    return <PriorityBadge priority={finding.priority} />;
  }

  return (
    <span className="inline-flex items-center gap-1.5" title="Changed by the analyst">
      <PriorityBadge priority={finding.analyst_priority} />
      <span className="inline-flex items-center gap-1 text-[10px] text-slate-500">
        <UserCheck size={11} />
        <span className="line-through decoration-slate-600">{finding.priority}</span>
      </span>
    </span>
  );
}

const STATUS_STYLES: Record<FindingStatus, string> = {
  open: "border-slate-700 text-slate-400",
  in_progress: "border-sky-400/25 bg-sky-400/[0.06] text-sky-300",
  remediated: "border-emerald-400/25 bg-emerald-400/[0.06] text-emerald-300",
  false_positive: "border-slate-700 bg-slate-900/40 text-slate-500",
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.12em] ${STATUS_STYLES[status]}`}
    >
      {STATUS_LABELS[status]}
    </span>
  );
}

export function KevBadge() {
  return (
    <span
      className="rounded-md border border-red-400/25 bg-red-400/[0.08] px-1.5 py-0.5 text-[9.5px] font-bold tracking-[0.1em] text-red-300"
      title="Listed in CISA Known Exploited Vulnerabilities"
    >
      KEV
    </span>
  );
}

/** Small count bubble for navigation and tabs. */
export function CountBubble({
  value,
  tone = "neutral",
}: {
  value: number;
  tone?: "neutral" | "alert" | "warn";
}) {
  if (!value) return null;
  const tones = {
    neutral: "bg-slate-800 text-slate-300",
    alert: "bg-red-400/15 text-red-300",
    warn: "bg-amber-400/15 text-amber-300",
  };
  return (
    <span
      className={`inline-flex min-w-[20px] items-center justify-center rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold ${tones[tone]}`}
    >
      {value > 99 ? "99+" : value}
    </span>
  );
}
