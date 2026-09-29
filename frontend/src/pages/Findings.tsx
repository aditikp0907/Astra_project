import { useEffect, useMemo, useState } from "react"
import { Search, ShieldAlert } from "lucide-react"
import { getFindings } from "../api/findings"
import type { Finding } from "../api/findings"

interface FindingsProps {
  onInvestigate: (finding: Finding) => void
}

export default function Findings({ onInvestigate }: FindingsProps) {
  const [findings, setFindings] = useState<Finding[]>([])
  const [search, setSearch] = useState("")
  const [priority, setPriority] = useState("ALL")
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState("")

  useEffect(() => {
    getFindings()
      .then((data) => {
        setFindings(data.findings)
        setLoading(false)
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load findings")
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
        finding.asset_name.toLowerCase().includes(query)

      const matchesPriority =
        priority === "ALL" || finding.priority === priority

      return matchesSearch && matchesPriority
    })
  }, [findings, search, priority])

  return (
    <div className="min-h-screen bg-[#070b12] p-6 text-slate-200 lg:p-8">
      <div className="mb-8">
        <div className="flex items-center gap-3">
          <ShieldAlert className="text-cyan-400" size={28} />

          <h1 className="text-2xl font-semibold">
            Vulnerability Findings
          </h1>
        </div>

        <p className="mt-2 text-sm text-slate-500">
          Review and investigate vulnerabilities prioritized by ASTRA.
        </p>
      </div>

      <div className="mb-6 flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#0b111b] p-4 md:flex-row">
        <div className="relative flex-1">
          <Search
            size={17}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
          />

          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search CVE, CWE, or asset..."
            className="w-full rounded-lg border border-slate-800 bg-[#080d15] py-2.5 pl-10 pr-4 text-sm text-slate-200 outline-none focus:border-cyan-500/50"
          />
        </div>

        <select
          value={priority}
          onChange={(event) => setPriority(event.target.value)}
          className="rounded-lg border border-slate-800 bg-[#080d15] px-4 py-2.5 text-sm text-slate-300 outline-none"
        >
          <option value="ALL">All priorities</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-8 text-center text-sm text-slate-500">
          Loading findings...
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/20 bg-red-500/10 p-5 text-sm text-red-400">
          {error}
        </div>
      )}

      {!loading && !error && (
        <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0b111b]">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[950px] text-left">
              <thead className="border-b border-slate-800 bg-[#080d15]">
                <tr className="text-xs uppercase tracking-wider text-slate-500">
                  <th className="px-5 py-4">Vulnerability</th>
                  <th className="px-5 py-4">Asset</th>
                  <th className="px-5 py-4">CVSS</th>
                  <th className="px-5 py-4">EPSS</th>
                  <th className="px-5 py-4">Threat</th>
                  <th className="px-5 py-4">ASTRA</th>
                  <th className="px-5 py-4">Confidence</th>
                  <th className="px-5 py-4">Action</th>
                </tr>
              </thead>

              <tbody className="divide-y divide-slate-800">
                {filteredFindings.map((finding) => (
                  <tr
                    key={`${finding.asset_name}-${finding.cve_id}`}
                    className="transition hover:bg-white/[0.02]"
                  >
                    <td className="px-5 py-4">
                      <div className="font-medium text-slate-200">
                        {finding.cve_id ?? "No CVE"}
                      </div>

                      <div className="mt-1 text-xs text-slate-500">
                        {finding.cwe_id ?? "No CWE"}
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <div className="text-sm text-slate-200">
                        {finding.asset_name}
                      </div>

                      <div className="mt-1 text-xs text-slate-500">
                        {finding.asset_ip ?? "No IP"}
                      </div>
                    </td>

                    <td className="px-5 py-4 text-sm">
                      {finding.cvss_score ?? "-"}
                    </td>

                    <td className="px-5 py-4 text-sm">
                      {finding.epss_score ?? "-"}
                    </td>

                    <td className="px-5 py-4">
                      <div className="flex flex-wrap gap-1">
                        {finding.kev_listed && (
                          <span className="rounded bg-red-500/10 px-2 py-1 text-xs text-red-400">
                            KEV
                          </span>
                        )}

                        {finding.cti_available && (
                          <span className="rounded bg-cyan-500/10 px-2 py-1 text-xs text-cyan-400">
                            CTI
                          </span>
                        )}

                        {!finding.kev_listed && !finding.cti_available && (
                          <span className="text-xs text-slate-600">
                            None
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="px-5 py-4">
                      <span
                        className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${
                          finding.priority === "HIGH"
                            ? "border-red-500/20 bg-red-500/10 text-red-400"
                            : finding.priority === "MEDIUM"
                              ? "border-yellow-500/20 bg-yellow-500/10 text-yellow-400"
                              : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                        }`}
                      >
                        {finding.priority} {finding.astra_score}
                      </span>
                    </td>

                    <td className="px-5 py-4 text-sm text-slate-300">
                      {finding.confidence}%
                    </td>

                    <td className="px-5 py-4">
                      <button
                        onClick={() => onInvestigate(finding)}
                        className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-400 transition hover:bg-cyan-500/20"
                      >
                        Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {filteredFindings.length === 0 && (
            <div className="p-10 text-center text-sm text-slate-500">
              No findings match your filters.
            </div>
          )}
        </div>
      )}
    </div>
  )
}