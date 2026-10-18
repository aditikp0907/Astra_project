import { useMemo, useRef, useState } from "react";
import { ArrowDownWideNarrow, ArrowUpRight, Building2, FileSearch, Search, Shield, X } from "lucide-react";

import type { Finding, Priority } from "../api/findings";
import { effectivePriority, isActive } from "../api/findings";
import PageContainer from "../components/PageContainer";
import { CountBubble, FindingPriority, KevBadge, StatusBadge } from "../components/Badges";
import FactorBar from "../components/FactorBar";
import { epssLabel } from "../lib/format";

interface FindingsProps {
  findings: Finding[];
  view: string | null;
  onViewChange: (view: string | null) => void;
  onInvestigate: (finding: Finding) => void;
}

type View = "open" | "review" | "high" | "reviewed" | "in_progress" | "closed" | "all";

const needsReview = (f: Finding) => isActive(f) && (f.review_status !== "reviewed" || f.requires_review);

const VIEWS: { view: View; label: string; test: (f: Finding) => boolean; tone?: "warn" | "alert" }[] = [
  { view: "open", label: "Open", test: isActive },
  { view: "review", label: "Awaiting review", test: needsReview, tone: "warn" },
  { view: "high", label: "High priority", test: (f) => isActive(f) && effectivePriority(f) === "HIGH", tone: "alert" },
  { view: "reviewed", label: "Reviewed", test: (f) => isActive(f) && f.review_status === "reviewed" },
  { view: "in_progress", label: "In remediation", test: (f) => f.status === "in_progress" },
  { view: "closed", label: "Closed", test: (f) => !isActive(f) },
  { view: "all", label: "All", test: () => true },
];

type Sort = "priority" | "score" | "cvss" | "epss" | "recent";

const SORTS: { sort: Sort; label: string }[] = [
  { sort: "priority", label: "Priority" },
  { sort: "score", label: "ASTRA score" },
  { sort: "cvss", label: "CVSS" },
  { sort: "epss", label: "EPSS" },
  { sort: "recent", label: "Recently updated" },
];

const RANK: Record<Priority, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

function compare(sort: Sort) {
  return (a: Finding, b: Finding) => {
    switch (sort) {
      case "score":
        return b.astra_score - a.astra_score;
      case "cvss":
        return (b.cvss_score ?? -1) - (a.cvss_score ?? -1);
      case "epss":
        return (b.epss_score ?? -1) - (a.epss_score ?? -1);
      case "recent":
        return (b.updated_at ?? "").localeCompare(a.updated_at ?? "");
      default:
        return RANK[effectivePriority(a)] - RANK[effectivePriority(b)] || b.astra_score - a.astra_score;
    }
  };
}

export default function Findings({ findings, view, onViewChange, onInvestigate }: FindingsProps) {
  const current = (VIEWS.find((item) => item.view === view)?.view ?? "open") as View;
  const [query, setQuery] = useState("");
  const [priority, setPriority] = useState<"ALL" | Priority>("ALL");
  const [sort, setSort] = useState<Sort>("priority");
  const [organisation, setOrganisation] = useState("");
  const organisations = useMemo(
    () => [...new Set(findings.map((finding) => finding.report.organisation).filter(Boolean))].sort() as string[],
    [findings],
  );
  const searchRef = useRef<HTMLInputElement>(null);

  const counts = useMemo(
    () => Object.fromEntries(VIEWS.map((item) => [item.view, findings.filter(item.test).length])) as Record<View, number>,
    [findings],
  );

  const inView = useMemo(() => {
    const test = VIEWS.find((item) => item.view === current)!.test;
    return findings.filter(test);
  }, [current, findings]);

  const visible = useMemo(() => {
    const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return inView
      .filter((finding) => priority === "ALL" || effectivePriority(finding) === priority)
      .filter((finding) => !organisation || finding.report.organisation === organisation)
      .filter((finding) => {
        if (!words.length) return true;
        const text = [
          finding.cve_id,
          finding.cwe_id,
          finding.title,
          finding.asset_name,
          finding.asset_ip,
          finding.finding_id,
          finding.report.organisation,
          finding.report.engagement,
          finding.report.uploaded_by,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        return words.every((word) => text.includes(word));
      })
      .sort(compare(sort));
  }, [inView, priority, query, sort, organisation]);

  const priorityCounts = useMemo(() => {
    const result: Record<Priority, number> = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const finding of inView) result[effectivePriority(finding)] += 1;
    return result;
  }, [inView]);

  return (
    <PageContainer
      eyebrow="Understand"
      icon={<Shield size={13} />}
      title="Findings"
      description="Every finding with its ASTRA priority, the evidence behind it and where it is in remediation."
    >
      {/* Lifecycle views */}
      <div className="-mx-1 mb-5 flex gap-1 overflow-x-auto px-1 pb-1">
        {VIEWS.map((item) => {
          const active = current === item.view;
          return (
            <button
              key={item.view}
              type="button"
              onClick={() => onViewChange(item.view === "open" ? null : item.view)}
              className={`flex shrink-0 items-center gap-2 rounded-lg border px-3.5 py-2 text-xs transition ${
                active
                  ? "border-cyan-400/25 bg-cyan-400/[0.08] text-cyan-200"
                  : "border-transparent text-slate-500 hover:bg-white/[0.03] hover:text-slate-200"
              }`}
            >
              {item.label}
              {item.tone ? (
                <CountBubble value={counts[item.view]} tone={item.tone} />
              ) : (
                <span className="font-mono text-[10.5px] text-slate-500">{counts[item.view]}</span>
              )}
            </button>
          );
        })}
      </div>

      <section className="overflow-hidden rounded-xl border border-slate-800 bg-surface">
        <div className="flex flex-col gap-3 border-b border-slate-800 p-4 xl:flex-row xl:items-center">
          <div className="relative flex-1">
            <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              ref={searchRef}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              onKeyDown={(event) => event.key === "Escape" && setQuery("")}
              placeholder="Filter by CVE, CWE, asset, IP, title, organisation or uploader..."
              className="h-10 w-full rounded-lg border border-slate-800 bg-field pl-9 pr-9 text-xs text-slate-300 outline-none transition placeholder:text-slate-600 focus:border-cyan-400/30"
            />
            {query && (
              <button
                type="button"
                onClick={() => {
                  setQuery("");
                  searchRef.current?.focus();
                }}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                aria-label="Clear filter"
              >
                <X size={14} />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-slate-800 bg-field p-0.5">
              {(["ALL", "HIGH", "MEDIUM", "LOW"] as const).map((item) => (
                <button
                  key={item}
                  type="button"
                  onClick={() => setPriority(item)}
                  className={`rounded-md px-3 py-1.5 text-[10.5px] font-semibold tracking-wider transition ${
                    priority === item ? "bg-surface text-slate-100 shadow-sm" : "text-slate-500 hover:text-slate-300"
                  }`}
                >
                  {item === "ALL" ? "All" : item}
                  {item !== "ALL" && <span className="ml-1.5 font-mono text-slate-500">{priorityCounts[item]}</span>}
                </button>
              ))}
            </div>

            {organisations.length > 0 && (
              <label className="flex h-10 items-center gap-2 rounded-lg border border-slate-800 bg-field px-3 text-xs text-slate-500">
                <Building2 size={14} />
                <select
                  value={organisation}
                  onChange={(event) => setOrganisation(event.target.value)}
                  className="max-w-[180px] bg-transparent text-slate-300 outline-none"
                  aria-label="Filter by organisation"
                >
                  <option value="">All organisations</option>
                  {organisations.map((name) => (
                    <option key={name} value={name}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <label className="flex h-10 items-center gap-2 rounded-lg border border-slate-800 bg-field px-3 text-xs text-slate-500">
              <ArrowDownWideNarrow size={14} />
              <select
                value={sort}
                onChange={(event) => setSort(event.target.value as Sort)}
                className="bg-transparent text-slate-300 outline-none"
                aria-label="Sort findings"
              >
                {SORTS.map((item) => (
                  <option key={item.sort} value={item.sort}>
                    {item.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </div>

        {/* Desktop table */}
        <div className="hidden overflow-x-auto lg:block">
          <table className="w-full min-w-[1040px] border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-inset">
                {["Finding", "Asset", "CVSS", "EPSS", "How the score is built", "Priority", "Status", ""].map((heading) => (
                  <th key={heading} className="px-5 py-3 text-left text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="stagger divide-y divide-slate-800">
              {visible.map((finding) => (
                <tr
                  key={finding.finding_id}
                  onClick={() => onInvestigate(finding)}
                  className="group cursor-pointer transition hover:bg-white/[0.02]"
                >
                  <td className="max-w-[320px] px-5 py-4">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-xs font-semibold text-slate-200">
                        {finding.cve_id ?? finding.title ?? "Unidentified"}
                      </span>
                      {finding.kev_listed && <KevBadge />}
                      {needsReview(finding) && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400" title="Awaiting review" />}
                    </div>
                    <div className="mt-1 truncate text-[11px] text-slate-500">
                      {finding.cve_id
                        ? finding.title ?? "Vulnerability finding"
                        : [finding.report.organisation, finding.report.engagement].filter(Boolean).join(" · ") ||
                          (finding.source_name === "VAPT_REPORT" ? "From a VAPT report" : finding.source_name) ||
                          "Report finding"}
                    </div>
                  </td>
                  <td className="px-5 py-4">
                    <div className="text-xs text-slate-300">{finding.asset_name}</div>
                    <div className="mt-1 font-mono text-[10.5px] text-slate-600">{finding.asset_ip ?? "—"}</div>
                  </td>
                  <td className="px-5 py-4 font-mono text-sm text-slate-200">{finding.cvss_score ?? <span className="text-slate-600">—</span>}</td>
                  <td className="px-5 py-4 font-mono text-xs text-slate-300">{epssLabel(finding.epss_score)}</td>
                  <td className="w-56 px-5 py-4">
                    <div className="mb-1.5 flex items-baseline justify-between">
                      <span className="font-mono text-sm font-semibold text-white">{finding.astra_score}</span>
                      <span className="text-[10px] text-slate-600">{finding.confidence}% evidence</span>
                    </div>
                    <FactorBar finding={finding} />
                  </td>
                  <td className="px-5 py-4">
                    <FindingPriority finding={finding} />
                  </td>
                  <td className="px-5 py-4">
                    <StatusBadge status={finding.status} />
                  </td>
                  <td className="px-5 py-4 text-right">
                    <ArrowUpRight size={14} className="text-slate-600 transition group-hover:text-cyan-300" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile cards */}
        <div className="stagger divide-y divide-slate-800 lg:hidden">
          {visible.map((finding) => (
            <button
              key={finding.finding_id}
              type="button"
              onClick={() => onInvestigate(finding)}
              className="w-full p-4 text-left transition hover:bg-white/[0.02]"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-semibold text-slate-200">
                      {finding.cve_id ?? finding.title ?? "Unidentified"}
                    </span>
                    {finding.kev_listed && <KevBadge />}
                  </div>
                  <div className="mt-1 truncate text-[11px] text-slate-500">{finding.asset_name}</div>
                </div>
                <FindingPriority finding={finding} />
              </div>
              <div className="mt-3 flex items-center gap-3">
                <span className="font-mono text-sm font-semibold text-white">{finding.astra_score}</span>
                <div className="flex-1">
                  <FactorBar finding={finding} />
                </div>
                <StatusBadge status={finding.status} />
              </div>
            </button>
          ))}
        </div>

        {visible.length === 0 && (
          <div className="flex flex-col items-center gap-2 p-14 text-center">
            <FileSearch size={24} className="text-slate-600" />
            <div className="text-sm text-slate-400">
              {findings.length === 0 ? "No findings yet." : "No findings match this view."}
            </div>
            <div className="text-xs text-slate-500">
              {findings.length === 0
                ? "Upload a VAPT report or load the demo from the Command Center."
                : "Try another view, priority or filter."}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-5 py-3 text-[10.5px] text-slate-500">
          <span className="uppercase tracking-wider">
            Showing {visible.length} of {inView.length}
          </span>
          <span>
            Click a row to investigate · <kbd>Ctrl K</kbd> to jump to any finding
          </span>
        </div>
      </section>
    </PageContainer>
  );
}
