import { ArrowRight, GitMerge, HelpCircle, ListOrdered, Route } from "lucide-react";

import { useAsyncData } from "../hooks/useAsyncData";
import { getRemediation } from "../api/remediation";
import type { DecisionStrategy } from "../api/remediation";
import { ui } from "./ui";

const URGENCY_TONE: Record<string, string> = {
  CRITICAL: "bg-red-400",
  HIGH: "bg-red-400",
  MEDIUM: "bg-amber-400",
  LOW: "bg-emerald-400",
};
const WHEN: Record<string, string> = { CRITICAL: "Immediately", HIGH: "This week", MEDIUM: "This month", LOW: "This quarter" };

/**
 * The decision plan for all open findings: actions in order with the risk
 * left after each, attack chains, and the questions that change the plan.
 */
export default function ActionPlan({ findingIds, onOpenReports }: { findingIds: string[]; onOpenReports: () => void }) {
  const key = findingIds.join(",");
  const { data, error } = useAsyncData<DecisionStrategy | null>(
    (signal) => (key ? getRemediation(key.split(","), signal).then((r) => r.strategy) : Promise.resolve(null)),
    [key],
    "Unable to build the action plan.",
  );
  if (error) return <div className={ui.error}>{error}</div>;
  if (!data || data.actions.length === 0) return null;

  const removed = 100 - data.summary.risk_after_first_three;
  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
        <div>
          <div className={ui.eyebrow}>
            <ListOrdered size={12} />
            Action plan
          </div>
          <h2 className={ui.sectionTitle}>
            {data.summary.findings} findings → {data.summary.actions} actions
          </h2>
          <p className={ui.sectionDescription}>
            Findings with one root cause are fixed together. The first three actions remove{" "}
            <b className="text-slate-200">{removed}%</b> of the risk.
            {data.evaluation && data.evaluation.astra_vs_best_baseline > 0 && (
              <>
                {" "}
                Checked against CISA SSVC: this order leaves{" "}
                <b className="text-emerald-300">{data.evaluation.astra_vs_best_baseline} points less risk open</b> than
                fixing {data.evaluation.baseline.toLowerCase().replace("by ", "by ")}.
              </>
            )}
          </p>
        </div>
        <button onClick={onOpenReports} className={ui.buttonSecondary}>
          Full plan in Reports <ArrowRight size={13} />
        </button>
      </div>

      <ol className="divide-y divide-slate-800">
        {data.actions.slice(0, 5).map((action) => (
          <li key={action.key} className="grid grid-cols-[28px_minmax(0,1fr)_120px] items-center gap-3 px-6 py-3">
            <span className="flex h-6 w-6 items-center justify-center rounded-full border border-slate-700 text-[11px] font-semibold text-slate-300">
              {action.order}
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className={`h-2 w-2 shrink-0 rounded-full ${URGENCY_TONE[action.urgency]}`} />
                <span className="truncate text-sm font-medium text-slate-200">{action.title}</span>
              </div>
              <div className="mt-0.5 truncate text-[11px] text-slate-500" title={action.why_now}>
                {WHEN[action.urgency]} · closes {action.findings.length} finding{action.findings.length === 1 ? "" : "s"} ·{" "}
                {action.effort_label}
              </div>
            </div>
            <div className="text-right">
              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div className="h-1.5 rounded-full bg-cyan-400/80" style={{ width: `${action.residual_percent}%` }} />
              </div>
              <div className="mt-1 text-[10.5px] text-slate-500">{action.residual_percent}% risk left</div>
            </div>
          </li>
        ))}
      </ol>

      <div className="grid gap-px border-t border-slate-800 bg-slate-800 md:grid-cols-2">
        <div className="bg-surface px-6 py-4">
          <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.16em] text-red-300/80">
            <Route size={12} />
            {data.chains.length} attack chain{data.chains.length === 1 ? "" : "s"}
          </div>
          <ul className="mt-2 space-y-1.5 text-xs text-slate-400">
            {data.chains.slice(0, 3).map((chain) => (
              <li key={`${chain.name}-${chain.where}`}>
                <span className="text-slate-200">{chain.name}</span> · {chain.where}
                <div className="flex items-center gap-1 text-[11px] text-slate-500">
                  <GitMerge size={11} /> {chain.break_advice}
                </div>
              </li>
            ))}
            {data.chains.length === 0 && <li>None found among the open findings.</li>}
          </ul>
        </div>
        <div className="bg-surface px-6 py-4">
          <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.16em] text-amber-300/80">
            <HelpCircle size={12} />
            Answer first
          </div>
          <ul className="mt-2 space-y-1.5 text-xs text-slate-400">
            {data.verify_first.questions.slice(0, 3).map((q) => (
              <li key={q.question}>
                <span className="text-slate-200">{q.question}</span>
                <div className="text-[11px] text-slate-500">If not: {q.if_no}</div>
              </li>
            ))}
            {data.verify_first.questions.length === 0 && <li>No unknown facts change the priorities.</li>}
          </ul>
        </div>
      </div>
    </section>
  );
}
