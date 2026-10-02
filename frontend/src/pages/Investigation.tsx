import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  CircleDot,
  Clock3,
  FileText,
  Globe2,
  LockKeyhole,
  Network,
  Shield,
  Target,
  TrendingUp,
  XCircle,
  Zap,
} from "lucide-react";
import type { Finding } from "../api/findings";

interface InvestigationProps {
  finding: Finding;
  onBack: () => void;
}

function Signal({
  label,
  value,
  active = true,
}: {
  label: string;
  value: string;
  active?: boolean;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#080e17] p-4">
      <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
        {label}
      </div>
      <div
        className={`mt-2 text-sm font-semibold ${
          active ? "text-slate-200" : "text-slate-600"
        }`}
      >
        {value}
      </div>
    </div>
  );
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-400/20 bg-red-400/[0.06] text-red-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/[0.06] text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300",
  };

  return (
    <span
      className={`rounded-md border px-2.5 py-1 text-[9px] font-bold tracking-wider ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

export default function Investigation({
  finding,
  onBack,
}: InvestigationProps) {
  return (
    <main className="min-h-full bg-[#070b11] text-slate-200">
      <div className="mx-auto max-w-[1500px] px-6 py-7 lg:px-8">
        <button
          onClick={onBack}
          className="mb-6 flex items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-slate-600 transition hover:text-cyan-300"
        >
          <ArrowLeft size={14} />
          Back to findings
        </button>

        <header className="flex flex-col justify-between gap-5 border-b border-slate-800 pb-7 lg:flex-row lg:items-end">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
              <Target size={13} />
              Finding investigation
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-3xl font-semibold tracking-tight text-white">
                {finding.cve_id ?? finding.title ?? "Unidentified finding"}
              </h1>

              <PriorityBadge priority={finding.priority} />
            </div>

            <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-500">
              {finding.title ?? "Vulnerability finding requiring analyst review."}
            </p>
          </div>

          <div className="rounded-xl border border-cyan-400/10 bg-cyan-400/[0.025] px-5 py-4">
            <div className="text-[8px] uppercase tracking-[0.18em] text-cyan-400/50">
              ASTRA decision
            </div>
            <div className="mt-1 text-2xl font-semibold text-white">
              {finding.astra_score}
              <span className="ml-1 text-xs font-normal text-slate-600">
                / 100
              </span>
            </div>
            <div className="mt-1 text-[9px] text-slate-600">
              {finding.confidence}% confidence
            </div>
          </div>
        </header>

        <div className="mt-6 grid gap-5 xl:grid-cols-[1fr_380px]">
          <div className="space-y-5">
            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Shield size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Vulnerability intelligence
                  </h2>
                </div>
              </div>

              <div className="grid gap-px bg-slate-800 sm:grid-cols-2 lg:grid-cols-4">
                <Signal label="CVE" value={finding.cve_id ?? "Unknown"} />
                <Signal label="CWE" value={finding.cwe_id ?? "Unknown"} />
                <Signal
                  label="CVSS"
                  value={
                    finding.cvss_score === null
                      ? "Unknown"
                      : String(finding.cvss_score)
                  }
                />
                <Signal
                  label="EPSS"
                  value={
                    finding.epss_score === null
                      ? "Unknown"
                      : `${(finding.epss_score * 100).toFixed(1)}%`
                  }
                />
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Network size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Environment & exposure
                  </h2>
                </div>
              </div>

              <div className="grid gap-3 p-5 sm:grid-cols-2 lg:grid-cols-4">
                <Signal
                  label="Asset"
                  value={finding.asset_name}
                />
                <Signal
                  label="IP address"
                  value={finding.asset_ip ?? "Unknown"}
                />
                <Signal
                  label="Internet facing"
                  value={finding.internet_facing ? "Yes" : "No"}
                  active={finding.internet_facing}
                />
                <Signal
                  label="Criticality"
                  value={finding.asset_criticality}
                />
              </div>

              <div className="grid gap-3 border-t border-slate-800 p-5 sm:grid-cols-2">
                <Signal
                  label="Data sensitivity"
                  value={finding.data_sensitivity}
                />
                <Signal
                  label="Threat intelligence"
                  value={finding.cti_available ? "Available" : "Unavailable"}
                  active={finding.cti_available}
                />
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Zap size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Threat signals
                  </h2>
                </div>
              </div>

              <div className="grid gap-3 p-5 sm:grid-cols-3">
                <Signal
                  label="EPSS"
                  value={
                    finding.epss_score === null
                      ? "Unknown"
                      : `${(finding.epss_score * 100).toFixed(2)}%`
                  }
                />
                <Signal
                  label="CISA KEV"
                  value={finding.kev_listed ? "Listed" : "Not listed"}
                  active={finding.kev_listed}
                />
                <Signal
                  label="CTI"
                  value={finding.cti_available ? "Signal available" : "No signal"}
                  active={finding.cti_available}
                />
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <FileText size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    ASTRA reasoning
                  </h2>
                </div>
              </div>

              <div className="p-5">
                {finding.reasons.length > 0 ? (
                  <div className="space-y-2">
                    {finding.reasons.map((reason, index) => (
                      <div
                        key={`${reason}-${index}`}
                        className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#080e17] p-3"
                      >
                        <CircleDot
                          size={13}
                          className="mt-0.5 shrink-0 text-cyan-400/50"
                        />
                        <span className="text-xs leading-5 text-slate-400">
                          {reason}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="flex items-center gap-3 text-xs text-slate-600">
                    <AlertTriangle size={14} />
                    No reasoning factors were recorded.
                  </div>
                )}
              </div>
            </section>
          </div>

          <aside className="space-y-5">
            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <TrendingUp size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Assessment
                  </h2>
                </div>
              </div>

              <div className="p-5">
                <div className="flex items-center justify-between">
                  <span className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                    Priority
                  </span>
                  <PriorityBadge priority={finding.priority} />
                </div>

                <div className="mt-5">
                  <div className="flex items-end justify-between">
                    <span className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      ASTRA score
                    </span>
                    <span className="text-xl font-semibold text-cyan-300">
                      {finding.astra_score}
                    </span>
                  </div>

                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-cyan-400/70"
                      style={{
                        width: `${Math.min(100, Math.max(0, finding.astra_score))}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="mt-5 flex items-center justify-between border-t border-slate-800 pt-4">
                  <span className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                    Confidence
                  </span>
                  <span className="text-xs font-semibold text-slate-300">
                    {finding.confidence}%
                  </span>
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Clock3 size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Analyst review
                  </h2>
                </div>
              </div>

              <div className="p-5">
                <div className="mb-4 rounded-lg border border-slate-800 bg-[#080e17] p-3">
                  <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
                    Current state
                  </div>
                  <div className="mt-2 text-xs text-slate-400">
                    Awaiting analyst decision
                  </div>
                </div>

                <div className="space-y-2">
                  <button className="flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-400/15 bg-emerald-400/[0.04] px-4 py-2.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-300 transition hover:bg-emerald-400/[0.08]">
                    <CheckCircle2 size={13} />
                    Accept assessment
                  </button>

                  <button className="flex w-full items-center justify-center gap-2 rounded-lg border border-red-400/15 bg-red-400/[0.03] px-4 py-2.5 text-[10px] font-semibold uppercase tracking-wider text-red-300 transition hover:bg-red-400/[0.07]">
                    <XCircle size={13} />
                    Override assessment
                  </button>
                </div>

                <div className="mt-4 flex items-start gap-2 text-[9px] leading-4 text-slate-700">
                  <LockKeyhole size={12} className="mt-0.5 shrink-0" />
                  Analyst review remains separate from the automated ASTRA
                  assessment.
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
              <div className="flex items-start gap-3">
                <Globe2 size={14} className="mt-0.5 text-slate-600" />
                <div>
                  <div className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                    Decision context
                  </div>
                  <p className="mt-2 text-[10px] leading-5 text-slate-700">
                    ASTRA contextualises technical severity with threat,
                    exposure and asset context. It does not modify the
                    underlying CVSS score.
                  </p>
                </div>
              </div>
            </section>
          </aside>
        </div>
      </div>
    </main>
  );
}
