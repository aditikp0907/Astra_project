import { CalendarClock, ListChecks } from "lucide-react";

import { useAsyncData } from "../hooks/useAsyncData";
import { getFindingRemediation } from "../api/remediation";
import { ui } from "./ui";

const URGENCY_TONE: Record<string, string> = {
  CRITICAL: "border-red-400/30 bg-red-400/[0.06] text-red-300",
  HIGH: "border-red-400/20 bg-red-400/[0.04] text-red-300",
  MEDIUM: "border-amber-400/20 bg-amber-400/[0.04] text-amber-300",
  LOW: "border-emerald-400/20 bg-emerald-400/[0.04] text-emerald-300",
};

/** Text with `code` spans for commands and configuration lines. */
function Rich({ text }: { text: string }) {
  return (
    <>
      {text.split(/(`[^`]+`)/g).map((part, index) =>
        part.startsWith("`") && part.endsWith("`") && part.length > 2 ? (
          <code key={index} className="rounded bg-slate-800/70 px-1 py-0.5 font-mono text-[11px] text-cyan-200">
            {part.slice(1, -1)}
          </code>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

/** The finding's specific remediation plan: fix, stop-gap, verification, signs, deadline and owner. */
export default function RemediationPanel({ findingId, refreshKey }: { findingId: string; refreshKey?: string }) {
  const { data: plan, error } = useAsyncData(
    (signal) => getFindingRemediation(findingId, signal),
    [findingId, refreshKey ?? ""],
    "Unable to build the remediation plan.",
  );
  if (error) return <div className={ui.error}>{error}</div>;
  if (!plan) return null;

  const steps: [string, string[]][] = [
    ["Fix", plan.fix],
    ["Until it is fixed", plan.until_fixed],
    ["Check the fix worked", plan.verify],
    ["Watch for", plan.watch_for.filter((item) => item !== "—")],
  ];

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <ListChecks size={12} />
          Remediation plan
        </div>
        <h2 className={ui.sectionTitle}>What to do, where, by when</h2>
        <div className={`mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border px-3 py-2 text-xs ${URGENCY_TONE[plan.urgency]}`}>
          <span className="flex items-center gap-1.5 font-semibold">
            <CalendarClock size={13} />
            Fix by {new Date(`${plan.deadline}T00:00:00`).toLocaleDateString()}
          </span>
          <span className="text-slate-400">{plan.deadline_reason}</span>
          <span className="text-slate-500">Owner: {plan.owner}</span>
        </div>
      </div>
      <div className="space-y-4 p-6">
        {steps.map(([title, items], index) =>
          items.length ? (
            <div key={title}>
              <div className="text-xs font-semibold text-slate-200">
                {index + 1}. {title}
              </div>
              <ol className="mt-1.5 list-decimal space-y-1.5 pl-5 text-xs leading-5 text-slate-400">
                {items.map((item, itemIndex) => (
                  <li key={itemIndex}>
                    <Rich text={item} />
                  </li>
                ))}
              </ol>
            </div>
          ) : null,
        )}
        {plan.basis.length > 0 && <p className="text-[11px] text-slate-600">Based on: {plan.basis.join(" · ")}</p>}
      </div>
    </section>
  );
}
