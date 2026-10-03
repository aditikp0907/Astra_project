import { useMemo, useState } from "react";
import { ArrowUpRight, AlertTriangle,
  ChevronRight,
  Filter,
  Search,
  Shield,
  SlidersHorizontal,
  Target,
  X,
  Zap, } from "lucide-react";

import type { Finding } from "../api/findings";

interface FindingsProps {
  findings: Finding[];
  onInvestigate: (finding: Finding) => void;
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-400/20 bg-red-400/[0.08] text-red-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/[0.08] text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/[0.08] text-emerald-300",
  };

  return (
    <span
      className={`inline-flex rounded-md border px-2 py-1 text-[9px] font-bold tracking-[0.12em] ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function SignalBadge({
  label,
  active,
}: {
  label: string;
  active: boolean;
}) {
  return (
    <span
      className={`inline-flex min-w-[46px] items-center justify-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[9px] font-semibold uppercase tracking-[0.12em] ${
        active
          ? "border-cyan-400/15 bg-cyan-400/[0.05] text-cyan-300"
          : "border-slate-800 bg-[#080e17] text-slate-700"
      }`}
    >
      <span
        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
          active ? "bg-cyan-400" : "bg-slate-700"
        }`}
      />
      <span>{label}</span>
    </span>
  );
}
function ReviewBadge({
  status,
  decision,
}: {
  status: Finding["review_status"];
  decision: Finding["analyst_decision"];
}) {
  if (status !== "reviewed") {
    return (
      <span className="inline-flex rounded-md border border-slate-700 bg-slate-900/40 px-2 py-1 text-[8px] font-semibold uppercase tracking-[0.12em] text-slate-500">
        Pending
      </span>
    );
  }

  const styles = {
    accept:
      "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300",
    modify:
      "border-amber-400/20 bg-amber-400/[0.06] text-amber-300",
    reject:
      "border-red-400/20 bg-red-400/[0.06] text-red-300",
  };

  const labels = {
    accept: "Accepted",
    modify: "Modified",
    reject: "Analyst: Rejected",
  };

  if (!decision) {
    return (
      <span className="inline-flex rounded-md border border-slate-700 bg-slate-900/40 px-2 py-1 text-[8px] font-semibold uppercase tracking-[0.12em] text-slate-500">
        Reviewed
      </span>
    );
  }

  return (
    <span
      className={`inline-flex rounded-md border px-2 py-1 text-[8px] font-semibold uppercase tracking-[0.12em] ${styles[decision]}`}
    >
      {labels[decision]}
    </span>
  );
}
function ScoreBar({ score }: { score: number }) {
  const width = Math.min(Math.max(score, 0), 100);

  return (
    <div className="w-24">
      <div className="mb-1.5 flex items-center justify-between">
        <span className="text-[8px] uppercase tracking-[0.12em] text-slate-600">
          ASTRA
        </span>
        <span className="text-[11px] font-semibold text-cyan-300">
          {score}
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
        <div
          className="h-full rounded-full bg-cyan-400"
          style={{ width: `${width}%` }}
        />
      </div>
    </div>
  );
}
export default function Findings({
  findings,
  onInvestigate,
}: FindingsProps) {
  const hasFindings = findings.length > 0;
  const hasUnknownData = findings.some(
    (finding) =>
      finding.cvss_score === null ||
      finding.epss_score === null ||
      finding.asset_name === "Unknown asset"
  );
  
  const [query, setQuery] = useState("");
  const [priority, setPriority] = useState<
    "ALL" | Finding["priority"]
  >("ALL");
  const [showFilters, setShowFilters] = useState(false);

  const filteredFindings = useMemo(() => {
    const normalized = query.trim().toLowerCase();

    return findings.filter((finding) => {
      const matchesPriority =
        priority === "ALL" || finding.priority === priority;

      if (!normalized) {
        return matchesPriority;
      }

      return (
        matchesPriority &&
        [
          finding.cve_id,
          finding.cwe_id,
          finding.title,
          finding.asset_name,
          finding.asset_ip,
        ]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(normalized))
      );
    });
  }, [findings, priority, query]);

  const highCount = findings.filter((f) => f.priority === "HIGH").length;
  const mediumCount = findings.filter((f) => f.priority === "MEDIUM").length;
  const lowCount = findings.filter((f) => f.priority === "LOW").length;
  const kevCount = findings.filter((f) => f.kev_listed).length;

  return (
    <main className="relative flex-1 overflow-auto">
      <div className="pointer-events-none absolute inset-0 opacity-[0.02] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:48px_48px]" />

      <div className="relative mx-auto max-w-[1680px] p-6 lg:p-8">
        <header className="mb-7 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
              <Shield size={13} />
              Vulnerability intelligence
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white">
              Findings
            </h1>

            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              Review vulnerability findings, contextual risk signals and ASTRA
              prioritisation decisions.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3">
              <div className="text-[8px] uppercase tracking-[0.18em] text-slate-600">
                Findings
              </div>
              <div className="mt-1 text-sm font-semibold text-white">
                {findings.length}
              </div>
            </div>

            <div className="rounded-lg border border-red-400/10 bg-red-400/[0.025] px-4 py-3">
              <div className="text-[8px] uppercase tracking-[0.18em] text-red-300/50">
                KEV
              </div>
              <div className="mt-1 text-sm font-semibold text-red-300">
                {kevCount}
              </div>
            </div>
          </div>
        </header>

        {!hasFindings && (
          <section className="mb-5 rounded-xl border border-amber-400/10 bg-amber-400/[0.025] p-4">
            <div className="flex items-center gap-3">
              <AlertTriangle size={16} className="text-amber-300/70" />
              <div>
                <div className="text-xs font-semibold text-slate-300">
                  No findings available
                </div>
                <div className="mt-1 text-[10px] text-slate-600">
                  ASTRA returned no persisted findings. Check the assessment
                  pipeline or API connection.
                </div>
              </div>
            </div>
          </section>
        )}

        {hasFindings && hasUnknownData && (
          <section className="mb-5 rounded-xl border border-slate-800 bg-[#080e17] p-3">
            <div className="flex items-center gap-2">
              <AlertTriangle size={13} className="text-amber-300/60" />
              <span className="text-[9px] uppercase tracking-[0.14em] text-slate-500">
                Some context is unavailable
              </span>
              <span className="text-[9px] text-slate-700">
                ASTRA preserves unknown values instead of fabricating context.
              </span>
            </div>
          </section>
        )}

        <section className="grid gap-3 sm:grid-cols-4">
          {[
            ["ALL", findings.length, "All findings"],
            ["HIGH", highCount, "High priority"],
            ["MEDIUM", mediumCount, "Medium priority"],
            ["LOW", lowCount, "Low priority"],
          ].map(([key, count, label]) => {
            const active = priority === key;

            return (
              <button
                key={String(key)}
                onClick={() =>
                  setPriority(key as "ALL" | Finding["priority"])
                }
                className={`rounded-lg border p-4 text-left transition ${
                  active
                    ? "border-cyan-400/20 bg-cyan-400/[0.045]"
                    : "border-slate-800 bg-[#0a1019] hover:border-slate-700"
                }`}
              >
                <div className="text-[8px] uppercase tracking-[0.18em] text-slate-600">
                  {label}
                </div>
                <div className="mt-2 text-2xl font-semibold text-white">
                  {count}
                </div>
              </button>
            );
          })}
        </section>

        <section className="mt-5 overflow-hidden rounded-xl border border-slate-800 bg-[#0a1019]">
          <div className="flex flex-col gap-3 border-b border-slate-800 p-4 lg:flex-row lg:items-center">
            <div className="relative flex-1">
              <Search
                size={15}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-700"
              />

              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search CVE, CWE, asset, IP or finding..."
                className="h-10 w-full rounded-lg border border-slate-800 bg-[#070c13] pl-9 pr-9 text-xs text-slate-300 outline-none transition placeholder:text-slate-700 focus:border-cyan-400/20"
              />

              {query && (
                <button
                  onClick={() => setQuery("")}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-700 hover:text-slate-400"
                >
                  <X size={14} />
                </button>
              )}
            </div>

            <button
              onClick={() => setShowFilters(!showFilters)}
              className={`flex h-10 items-center justify-center gap-2 rounded-lg border px-4 text-xs transition ${
                showFilters
                  ? "border-cyan-400/20 bg-cyan-400/[0.05] text-cyan-300"
                  : "border-slate-800 bg-[#070c13] text-slate-500 hover:text-slate-300"
              }`}
            >
              <SlidersHorizontal size={14} />
              Filters
            </button>
          </div>

          {showFilters && (
            <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 bg-[#080e17] px-4 py-3">
              <Filter size={13} className="mr-1 text-slate-700" />

              {(["ALL", "HIGH", "MEDIUM", "LOW"] as const).map((item) => (
                <button
                  key={item}
                  onClick={() => setPriority(item)}
                  className={`rounded-md border px-3 py-1.5 text-[9px] font-semibold tracking-wider transition ${
                    priority === item
                      ? "border-cyan-400/20 bg-cyan-400/[0.06] text-cyan-300"
                      : "border-slate-800 text-slate-600 hover:text-slate-300"
                  }`}
                >
                  {item}
                </button>
              ))}
            </div>
          )}

          <div className="hidden overflow-x-auto lg:block">
            <table className="w-full min-w-[1000px] border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#080e17]">
                  {[
                    "Finding",
                    "Asset",
                    "Technical",
                    "Threat",
                    "ASTRA",
                    "Priority",
                    "Review",
                    "",
                  ].map((heading) => (
                    <th
                      key={heading}
                      className="px-5 py-3 text-left text-[8px] font-semibold uppercase tracking-[0.16em] text-slate-700"
                    >
                      {heading}
                    </th>
                  ))}
                </tr>
              </thead>

              <tbody className="divide-y divide-slate-800">
                {filteredFindings.map((finding) => (
                  <tr
                    key={
                      finding.finding_id ??
                      `${finding.cve_id}-${finding.asset_name}`
                    }
                    className="group transition hover:bg-white/[0.018]"
                  >
                    <td className="px-5 py-4">
                      <button
                        onClick={() => onInvestigate(finding)}
                        className="text-left"
                      >
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-slate-200">
                            {finding.cve_id ??
                              finding.title ??
                              "Unidentified"}
                          </span>

                          {finding.kev_listed && (
                            <span className="rounded-md border border-red-400/20 bg-red-400/[0.06] px-1.5 py-0.5 text-[7px] font-bold text-red-300">
                              KEV
                            </span>
                          )}
                        </div>

                        <div className="mt-1 max-w-[250px] truncate text-[9px] text-slate-500">
                          {finding.title ?? "Vulnerability finding"}
                        </div>

                        <div className="mt-1 font-mono text-[8px] text-cyan-500/50">
                          ID: {finding.finding_id ?? "unassigned"}
                        </div>
                      </button>
                    </td>

                    <td className="px-5 py-4">
                      <div className="text-[11px] text-slate-300">
                        {finding.asset_name}
                      </div>
                      <div className="mt-1 text-[9px] text-slate-600">
                        {finding.asset_ip ?? "IP unavailable"}
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <div className="flex flex-col gap-1">
                        <span className="text-[8px] uppercase tracking-wider text-slate-600">
                          CVSS
                        </span>
                        <span className="text-sm font-semibold text-white">
                          {finding.cvss_score ?? "?"}
                        </span>
                      </div>

                      <div className="mt-2 text-[8px] text-slate-600">
                        {finding.cwe_id ?? "CWE unavailable"}
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <div className="flex flex-wrap gap-2">
                        <SignalBadge
                          label="EPSS"
                          active={finding.epss_score !== null}
                        />
                        <SignalBadge
                          label="KEV"
                          active={finding.kev_listed}
                        />
                        <SignalBadge
                          label="CTI"
                          active={finding.cti_available}
                        />
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <div className="min-w-[90px]">
                        <div className="mb-1 text-[8px] uppercase tracking-wider text-slate-600">
                          Score
                        </div>
                        <ScoreBar score={finding.astra_score} />
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <PriorityBadge priority={finding.priority} />
                    </td>

                    <td className="px-5 py-4">
                      <ReviewBadge
                        status={finding.review_status}
                        decision={finding.analyst_decision}
                      />
                    </td>

                    <td className="px-5 py-4 text-right">
                      <button
                        onClick={() => onInvestigate(finding)}
                        className="rounded-md p-2 text-slate-700 transition hover:bg-white/[0.04] hover:text-cyan-300"
                        title="Investigate finding"
                      >
                        <ArrowUpRight size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="divide-y divide-slate-800 lg:hidden">
            {filteredFindings.map((finding) => (
              <button
                key={
                  finding.finding_id ??
                  `${finding.cve_id}-${finding.asset_name}`
                }
                onClick={() => onInvestigate(finding)}
                className="w-full p-4 text-left transition hover:bg-white/[0.02]"
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-200">
                        {finding.cve_id ?? finding.title ?? "Unidentified"}
                      </span>
                      <PriorityBadge priority={finding.priority} />
                    </div>

                    <div className="mt-1 text-[9px] text-slate-600">
                      {finding.asset_name}
                    </div>
                  </div>

                  <ChevronRight size={15} className="text-slate-700" />
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2">
                  <div className="rounded-md border border-slate-800 bg-[#080e17] p-2">
                    <div className="text-[7px] uppercase text-slate-700">
                      CVSS
                    </div>
                    <div className="mt-1 text-xs text-white">
                      {finding.cvss_score ?? "?"}
                    </div>
                  </div>

                  <div className="rounded-md border border-slate-800 bg-[#080e17] p-2">
                    <div className="text-[7px] uppercase text-slate-700">
                      ASTRA
                    </div>
                    <div className="mt-1 text-xs text-cyan-300">
                      {finding.astra_score}
                    </div>
                  </div>

                  <div className="rounded-md border border-slate-800 bg-[#080e17] p-2">
                    <div className="text-[7px] uppercase text-slate-700">
                      Confidence
                    </div>
                    <div className="mt-1 text-xs text-slate-300">
                      {finding.confidence}%
                    </div>
                  </div>
                </div>
              </button>
            ))}
          </div>

          {filteredFindings.length === 0 && (
            <div className="p-14 text-center">
              <AlertTriangle
                size={24}
                className="mx-auto mb-3 text-slate-700"
              />
              <div className="text-sm text-slate-400">
                No findings match the current filters.
              </div>
              <div className="mt-1 text-[10px] text-slate-700">
                Adjust the search or priority filter and try again.
              </div>
            </div>
          )}

          <div className="flex items-center justify-between border-t border-slate-800 px-5 py-3">
            <div className="text-[9px] uppercase tracking-wider text-slate-700">
              Showing {filteredFindings.length} of {findings.length} findings
            </div>

            <div className="flex items-center gap-2 text-[9px] text-slate-700">
              <Target size={12} />
              Contextual prioritisation
              <Zap size={12} />
              Threat intelligence
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}









