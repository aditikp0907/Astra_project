import { useEffect, useMemo, useState } from "react";
import { Search, ShieldAlert, ExternalLink } from "lucide-react";
import { getFindings } from "../api/findings";
import type { Finding } from "../api/findings";

export default function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [search, setSearch] = useState("");
  const [priority, setPriority] = useState("ALL");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getFindings()
      .then((data) => setFindings(data.findings))
      .finally(() => setLoading(false));
  }, []);

  const filteredFindings = useMemo(() => {
    const query = search.toLowerCase().trim();

    return findings.filter((finding) => {
      const matchesSearch =
        !query ||
        finding.cve_id?.toLowerCase().includes(query) ||
        finding.cwe_id?.toLowerCase().includes(query) ||
        finding.asset_name.toLowerCase().includes(query);

      const matchesPriority =
        priority === "ALL" || finding.priority === priority;

      return matchesSearch && matchesPriority;
    });
  }, [findings, search, priority]);

  return (
    <div className="min-h-screen bg-[#070b12] text-slate-200 p-8">
      <div className="mb-8">
        <div className="flex items-center gap-3">
          <ShieldAlert className="text-cyan-400" size={28} />
          <div>
            <h1 className="text-2xl font-semibold text-white">
              Vulnerability Findings
            </h1>
            <p className="text-sm text-slate-500">
              Investigate and prioritize security findings using ASTRA.
            </p>
          </div>
        </div>
      </div>

      <div className="mb-6 flex flex-col gap-3 md:flex-row">
        <div className="relative flex-1">
          <Search
            size={18}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
          />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search CVE, CWE, or asset..."
            className="w-full rounded-lg border border-slate-800 bg-[#0c111b] py-3 pl-10 pr-4 text-sm outline-none transition focus:border-cyan-500"
          />
        </div>

        <select
          value={priority}
          onChange={(event) => setPriority(event.target.value)}
          className="rounded-lg border border-slate-800 bg-[#0c111b] px-4 py-3 text-sm outline-none focus:border-cyan-500"
        >
          <option value="ALL">All priorities</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0c111b]">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1100px] text-left">
            <thead className="border-b border-slate-800 bg-[#0a0f18]">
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
              {loading ? (
                <tr>
                  <td
                    colSpan={8}
                    className="px-5 py-10 text-center text-slate-500"
                  >
                    Loading findings...
                  </td>
                </tr>
              ) : filteredFindings.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="px-5 py-10 text-center text-slate-500"
                  >
                    No findings match your filters.
                  </td>
                </tr>
              ) : (
                filteredFindings.map((finding) => (
                  <tr
                    key={`${finding.cve_id}-${finding.asset_name}`}
                    className="transition hover:bg-slate-900/50"
                  >
                    <td className="px-5 py-5">
                      <div className="font-medium text-white">
                        {finding.cve_id ?? "No CVE"}
                      </div>
                      <div className="mt-1 text-xs text-slate-500">
                        {finding.cwe_id ?? "No CWE"}
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <div className="text-sm text-slate-200">
                        {finding.asset_name}
                      </div>
                      <div className="mt-1 text-xs text-slate-500">
                        {finding.asset_ip ?? "IP unavailable"}
                      </div>
                    </td>

                    <td className="px-5 py-5 font-medium">
                      {finding.cvss_score ?? " | "}
                    </td>

                    <td className="px-5 py-5">
                      {finding.epss_score !== null
                        ? `${(finding.epss_score * 100).toFixed(1)}%`
                        : " | "}
                    </td>

                    <td className="px-5 py-5">
                      {finding.kev_listed ? (
                        <span className="rounded-full border border-red-500/30 bg-red-500/10 px-3 py-1 text-xs font-medium text-red-400">
                          KEV
                        </span>
                      ) : finding.cti_available ? (
                        <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-400">
                          CTI
                        </span>
                      ) : (
                        <span className="text-xs text-slate-500">
                          No active signal
                        </span>
                      )}
                    </td>

                    <td className="px-5 py-5">
                      <span
                        className={`rounded-full px-3 py-1 text-xs font-semibold ${
                          finding.priority === "HIGH"
                            ? "bg-red-500/10 text-red-400"
                            : finding.priority === "MEDIUM"
                              ? "bg-amber-500/10 text-amber-400"
                              : "bg-emerald-500/10 text-emerald-400"
                        }`}
                      >
                        {finding.priority}
                      </span>
                      <div className="mt-1 text-xs text-slate-500">
                        Score {finding.astra_score}
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <div className="text-sm font-medium text-white">
                        {finding.confidence}%
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <button className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 transition hover:border-cyan-500 hover:text-cyan-400">
                        Investigate
                        <ExternalLink size={14} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="mt-4 text-xs text-slate-500">
        Showing {filteredFindings.length} of {findings.length} findings
      </div>
    </div>
  );
}


