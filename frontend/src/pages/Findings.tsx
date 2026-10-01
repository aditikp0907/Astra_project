import { useEffect, useMemo, useState } from "react"
import {
  AlertTriangle,
  ChevronRight,
  Filter,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Target,
  X,
} from "lucide-react"

import { getFindings } from "../api/findings"
import type { Finding } from "../api/findings"

interface FindingsProps {
  onInvestigate: (finding: Finding) => void
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-400/20 bg-red-400/[0.08] text-red-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/[0.08] text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/[0.08] text-emerald-300",
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] font-bold tracking-wider ${styles[priority]}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {priority}
    </span>
  )
}

function ThreatIndicator({ finding }: { finding: Finding }) {
  if (finding.kev_listed) {
    return (
      <span className="border-red-400/15 bg-red-400/[0.06] text-red-300">
        Known exploitation
      </span>
    )
  }

  if (finding.cti_available) {
    return (
      <span className="border-amber-400/15 bg-amber-400/[0.06] text-amber-300">
        Threat intelligence
      </span>
    )
  }

  return (
    <span className="border-slate-800 bg-slate-900/60 text-slate-500">
      No active threat signal
    </span>
  )
}

export default function Findings({ onInvestigate }: FindingsProps) {
  const [findings, setFindings] = useState<Finding[]>([])
  const [search, setSearch] = useState("")
  const [priority, setPriority] = useState("ALL")
  const [threatOnly, setThreatOnly] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState("")

  useEffect(() => {
    getFindings()
      .then((data) => {
        setFindings(data.findings)
        setLoading(false)
      })
      .catch((err) => {
        setError(
          err instanceof Error ? err.message : "Unable to load findings",
        )
        setLoading(false)
      })
  }, [])

  const filteredFindings = useMemo(() => {
    const query = search.toLowerCase().trim()

    return findings.filter((finding) => {
      const matchesSearch =
        !query ||
        finding.cve_id?.toLowerCase().includes(query) ||
        finding.cwe_id?.toLowerCase().includes(query) ||
        finding.asset_name.toLowerCase().includes(query) ||
        finding.asset_ip?.toLowerCase().includes(query)

      const matchesPriority =
        priority === "ALL" || finding.priority === priority

      const matchesThreat =
        !threatOnly || finding.kev_listed || finding.cti_available

      return matchesSearch && matchesPriority && matchesThreat
    })
  }, [findings, search, priority, threatOnly])

  const highCount = findings.filter((f) => f.priority === "HIGH").length
  const threatCount = findings.filter(
    (f) => f.kev_listed || f.cti_available,
  ).length
  const exposedCount = findings.filter((f) => f.internet_facing).length

  if (loading) {
    return (
      <div className="p-6 lg:p-8">
        <div className="rounded-2xl border border-slate-800 bg-[#0B1118] p-12 text-center text-sm text-slate-500">
          Loading vulnerability findings...
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="p-6 lg:p-8">
        <div className="rounded-2xl border border-red-400/15 bg-red-400/[0.03] p-10 text-center">
          <AlertTriangle className="mx-auto mb-3 text-red-300" size={25} />
          <p className="text-sm text-red-300">{error}</p>
        </div>
      </div>
    )
  }

  return (
    <div className="relative min-h-full bg-[#060A0F]">
      <div className="pointer-events-none absolute inset-0 opacity-[0.025] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:40px_40px]" />

      <div className="relative mx-auto max-w-[1600px] p-6 lg:p-8">
        <div className="mb-8 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600">
              <ShieldCheck size={13} />
              Vulnerability Management
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white">
              Vulnerability Findings
            </h1>

            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              Review vulnerabilities identified through authorised security
              assessments and prioritised by ASTRA.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="rounded-xl border border-slate-800 bg-[#0B1118] px-4 py-3">
              <div className="text-[9px] uppercase tracking-[0.18em] text-slate-600">
                Total findings
              </div>
              <div className="mt-1 text-sm font-medium text-white">
                {findings.length}
              </div>
            </div>

            <div className="rounded-xl border border-red-400/10 bg-red-400/[0.025] px-4 py-3">
              <div className="text-[9px] uppercase tracking-[0.18em] text-red-300/50">
                High priority
              </div>
              <div className="mt-1 text-sm font-medium text-red-300">
                {highCount}
              </div>
            </div>
          </div>
        </div>

        <div className="mb-6 grid gap-3 md:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-4">
            <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-slate-600">
              <Target size={13} />
              Threat signals
            </div>
            <div className="mt-3 text-xl font-semibold text-white">
              {threatCount}
            </div>
            <div className="mt-1 text-[11px] text-slate-600">
              Findings with exploitation or threat intelligence evidence
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-4">
            <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-slate-600">
              <Target size={13} />
              Internet exposure
            </div>
            <div className="mt-3 text-xl font-semibold text-white">
              {exposedCount}
            </div>
            <div className="mt-1 text-[11px] text-slate-600">
              Findings affecting internet-facing assets
            </div>
          </div>

          <div className="rounded-xl border border-cyan-400/10 bg-cyan-400/[0.02] p-4">
            <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-cyan-300/60">
              <SlidersHorizontal size={13} />
              ASTRA assessment
            </div>
            <div className="mt-3 text-xl font-semibold text-cyan-300">
              Context-aware
            </div>
            <div className="mt-1 text-[11px] text-slate-600">
              Technical severity + threat evidence + asset context
            </div>
          </div>
        </div>

        <div className="mb-5 rounded-2xl border border-slate-800 bg-[#0B1118]">
          <div className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center">
            <div className="relative flex-1">
              <Search
                size={16}
                className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-600"
              />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search vulnerabilities, assets or identifiers"
                className="w-full rounded-xl border border-slate-800 bg-[#080E15] py-3 pl-10 pr-4 text-xs text-slate-200 outline-none transition placeholder:text-slate-700 focus:border-cyan-400/30"
              />

              {search && (
                <button
                  onClick={() => setSearch("")}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-600 hover:text-slate-300"
                >
                  <X size={14} />
                </button>
              )}
            </div>

            <div className="flex gap-2">
              <select
                value={priority}
                onChange={(event) => setPriority(event.target.value)}
                className="rounded-xl border border-slate-800 bg-[#080E15] px-4 py-3 text-xs text-slate-400 outline-none focus:border-cyan-400/30"
              >
                <option value="ALL">All priorities</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>

              <button
                onClick={() => setThreatOnly(!threatOnly)}
                className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-xs transition ${
                  threatOnly
                    ? "border-amber-400/20 bg-amber-400/[0.07] text-amber-300"
                    : "border-slate-800 bg-[#080E15] text-slate-500 hover:text-slate-300"
                }`}
              >
                <Filter size={14} />
                Threat signals
              </button>
            </div>
          </div>

          {(search || priority !== "ALL" || threatOnly) && (
            <div className="flex items-center gap-2 border-t border-slate-800 px-4 py-2.5 text-[10px] text-slate-600">
              <span>
                Showing {filteredFindings.length} of {findings.length} findings
              </span>
            </div>
          )}
        </div>

        <div className="overflow-hidden rounded-2xl border border-slate-800 bg-[#0B1118]">
          <div className="hidden border-b border-slate-800 bg-[#080E15] px-5 py-3 lg:grid lg:grid-cols-[2fr_1.5fr_0.65fr_0.65fr_1.25fr_0.95fr_0.8fr_0.45fr] lg:gap-4">
            {[
              "Vulnerability",
              "Asset",
              "CVSS",
              "EPSS",
              "Threat signals",
              "ASTRA priority",
              "Confidence",
              "",
            ].map((label) => (
              <div
                key={label}
                className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-700"
              >
                {label}
              </div>
            ))}
          </div>

          <div className="divide-y divide-slate-800">
            {filteredFindings.map((finding) => (
              <button
                key={`${finding.asset_name}-${finding.cve_id}`}
                onClick={() => onInvestigate(finding)}
                className="group grid w-full gap-4 px-5 py-5 text-left transition hover:bg-white/[0.018] lg:grid-cols-[2fr_1.5fr_0.65fr_0.65fr_1.25fr_0.95fr_0.8fr_0.45fr] lg:items-center"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-slate-200">
                      {finding.cve_id ?? "No CVE"}
                    </span>

                    {finding.cwe_id && (
                      <span className="hidden rounded border border-slate-800 bg-slate-900/50 px-1.5 py-0.5 text-[9px] text-slate-600 sm:inline">
                        {finding.cwe_id}
                      </span>
                    )}
                  </div>

                  <div className="mt-1 text-[11px] text-slate-600">
                    Vulnerability finding
                  </div>
                </div>

                <div>
                  <div className="text-xs text-slate-300">
                    {finding.asset_name}
                  </div>
                  <div className="mt-1 text-[10px] text-slate-600">
                    {finding.asset_ip ?? "No IP recorded"}
                  </div>
                </div>

                <div>
                  <div className="text-xs font-medium text-slate-300">
                    {finding.cvss_score ?? "—"}
                  </div>
                  <div className="mt-1 text-[9px] text-slate-700">
                    Technical severity
                  </div>
                </div>

                <div>
                  <div className="text-xs font-medium text-slate-300">
                    {finding.epss_score !== null
                      ? `${Math.round(finding.epss_score * 100)}%`
                      : "—"}
                  </div>
                  <div className="mt-1 text-[9px] text-slate-700">
                    Likelihood
                  </div>
                </div>

                <div>
                  <span className="inline-flex rounded-md border px-2 py-1 text-[9px] font-medium">
                    <ThreatIndicator finding={finding} />
                  </span>
                </div>

                <div>
                  <PriorityBadge priority={finding.priority} />
                  <div className="mt-1 text-[9px] text-slate-700">
                    Score {finding.astra_score}
                  </div>
                </div>

                <div>
                  <div className="text-xs font-medium text-slate-300">
                    {finding.confidence}%
                  </div>
                  <div className="mt-1 text-[9px] text-slate-700">
                    Evidence
                  </div>
                </div>

                <div className="flex justify-end">
                  <ChevronRight
                    size={15}
                    className="text-slate-700 transition group-hover:translate-x-0.5 group-hover:text-cyan-400"
                  />
                </div>
              </button>
            ))}
          </div>

          {filteredFindings.length === 0 && (
            <div className="p-14 text-center">
              <Search className="mx-auto mb-3 text-slate-700" size={25} />
              <div className="text-sm text-slate-400">
                No findings match the current filters.
              </div>
              <button
                onClick={() => {
                  setSearch("")
                  setPriority("ALL")
                  setThreatOnly(false)
                }}
                className="mt-3 text-xs text-cyan-400 hover:text-cyan-300"
              >
                Clear filters
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
