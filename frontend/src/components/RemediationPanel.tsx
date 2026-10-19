import { CalendarClock, ListChecks } from "lucide-react";

import { useAsyncData } from "../hooks/useAsyncData";
import { getFindingRemediation } from "../api/remediation";
import type { RemediationPlan } from "../api/remediation";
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

const SSVC_TONE: Record<string, string> = {
  Act: "border-red-400/40 bg-red-400/10 text-red-300",
  Attend: "border-amber-400/40 bg-amber-400/10 text-amber-300",
  "Track*": "border-sky-400/40 bg-sky-400/10 text-sky-300",
  Track: "border-slate-600 bg-slate-800/40 text-slate-300",
};

/** CISA SSVC decision: a second, independent check on the priority, with its assumptions shown. */
function SsvcBlock({ ssvc }: { ssvc: RemediationPlan["ssvc"] }) {
  return (
    <div className="border-t border-slate-800 px-6 py-5">
      <div className="flex flex-wrap items-center gap-3">
        <span className={ui.label}>CISA SSVC decision</span>
        <span className={`rounded-md border px-2.5 py-1 text-xs font-semibold ${SSVC_TONE[ssvc.decision]}`}>{ssvc.decision}</span>
        <span className="text-xs text-slate-400">{ssvc.meaning}</span>
      </div>
      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        {ssvc.inputs.map((input) => (
          <div key={input.key} className={`rounded-lg border px-3 py-2 ${input.assumed ? "border-dashed border-amber-400/30" : "border-slate-800"}`}>
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="text-slate-500">{input.label}</span>
              <span className="font-semibold text-slate-200">
                {input.value}
                {input.assumed && <span className="ml-1.5 font-normal text-amber-300">assumed</span>}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] leading-4 text-slate-500">{input.why}</div>
          </div>
        ))}
      </div>
      {ssvc.flips.length > 0 ? (
        <ul className="mt-3 space-y-1 text-[11.5px] text-amber-200/90">
          {ssvc.flips.slice(0, 3).map((flip) => (
            <li key={`${flip.input}-${flip.if_value}`}>• {flip.text}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-[11.5px] text-slate-500">No unknown fact would change this decision.</p>
      )}
    </div>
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
      <SsvcBlock ssvc={plan.ssvc} />
    </section>
  );
}
