import { AlertTriangle, Database, Globe2, Search, Server, ShieldCheck } from "lucide-react"
import { useState } from "react"
import type { Finding } from "../api/findings"
import PageContainer from "../components/PageContainer"
import { ui } from "../components/ui"

interface AssetsProps {
  findings: Finding[]
}

function LevelBadge({ value }: { value: string | null | undefined }) {
  const normalized = (value ?? "unknown").toLowerCase()

  const styles =
    normalized === "high"
      ? "border-red-400/20 bg-red-400/10 text-red-300"
      : normalized === "medium"
        ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
        : normalized === "low"
          ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
          : "border-slate-800 bg-[#080e17] text-slate-400"

  return (
    <span className={`inline-flex rounded-md border px-2.5 py-1 text-xs font-semibold capitalize ${styles}`}>
      {normalized}
    </span>
  )
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-400/20 bg-red-400/10 text-red-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/10 text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",
  }

  return (
    <span className={`inline-flex rounded-md border px-2.5 py-1 text-xs font-semibold ${styles[priority]}`}>
      {priority}
    </span>
  )
}

export default function Assets({ findings }: AssetsProps) {
  const [query, setQuery] = useState("")
  const assetMap = new Map<string, Finding[]>()

  findings.forEach((finding) => {
    const existing = assetMap.get(finding.asset_name) ?? []
    assetMap.set(finding.asset_name, [...existing, finding])
  })

  const assets = Array.from(assetMap.entries()).map(([assetName, assetFindings]) => {
    const highestPriority = assetFindings.some((item) => item.priority === "HIGH")
      ? "HIGH"
      : assetFindings.some((item) => item.priority === "MEDIUM")
        ? "MEDIUM"
        : "LOW"

    const validScores = assetFindings
      .map((item) => Number(item.astra_score))
      .filter((score) => Number.isFinite(score) && score >= 0 && score <= 100)

    const highestScore =
      validScores.length > 0 ? Math.max(...validScores) : null

    const averageRisk =
      validScores.length > 0
        ? Math.round(
            validScores.reduce((sum, score) => sum + score, 0) /
              validScores.length
          )
        : null

    const riskScore = highestScore ?? averageRisk

    const riskLevel =
      riskScore === null
        ? "UNKNOWN"
        : riskScore >= 70
          ? "HIGH"
          : riskScore >= 40
            ? "MEDIUM"
            : "LOW"

    return {
      assetName,
      assetFindings,
      highestPriority,
      highestScore,
      averageRisk,
      riskScore,
      riskLevel,
      first: assetFindings[0],
    }
  })

  const search = query.trim().toLowerCase()

  const visibleAssets = search
    ? assets.filter((asset) =>
        [
          asset.assetName,
          ...asset.assetFindings.flatMap((item) => [
            item.asset_ip,
            item.cve_id,
            item.title,
          ]),
        ].some((value) => value?.toLowerCase().includes(search))
      )
    : assets

  const internetFacing = assets.filter((asset) => asset.first.internet_facing).length
  const criticalAssets = assets.filter((asset) => asset.first.asset_criticality === "high").length
  const sensitiveAssets = assets.filter((asset) => asset.first.data_sensitivity === "high").length

  return (
    <PageContainer
      eyebrow="Environmental context"
      icon={<Server size={13} />}
      title="Asset Intelligence"
      description="Understand the systems behind your findings and the environmental factors that influence ASTRA prioritisation."
      actions={
        <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3 text-[10px] font-medium text-slate-400">
          <ShieldCheck size={13} className="text-emerald-400" />
          Context engine active
        </div>
      }
    >
      <div className="space-y-6">
        <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[
            ["Assets", assets.length, "Assets represented in current findings", <Server size={16} className="text-cyan-300" />],
            ["Internet-facing", internetFacing, "Assets with direct external exposure", <Globe2 size={16} className="text-red-300" />],
            ["High criticality", criticalAssets, "Assets marked highly critical", <AlertTriangle size={16} className="text-amber-300" />],
            ["Sensitive data", sensitiveAssets, "Assets containing highly sensitive data", <Database size={16} className="text-violet-300" />],
          ].map(([label, value, detail, icon]) => (
            <div
              key={String(label)}
              className="rounded-xl border border-slate-800 bg-[#0a1019] p-5"
            >
              <div className="flex items-center justify-between">
                <span className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                  {label}
                </span>
                <span className="opacity-70">{icon}</span>
              </div>

              <div className="mt-4 text-3xl font-semibold tracking-tight text-white">
                {value}
              </div>

              <div className="mt-2 text-[11px] text-slate-600">
                {detail}
              </div>
            </div>
          ))}
        </section>

        <section className="flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-[#0a1019] p-4 md:flex-row md:items-center">
          <div className="relative max-w-md flex-1">
            <Search
              size={15}
              className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-700"
            />

            <input
              type="text"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search assets, IPs or CVEs..."
              className={`${ui.input} h-10 pl-9`}
            />
          </div>

          <p className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
            {visibleAssets.length} of {assets.length} asset{assets.length === 1 ? "" : "s"}
          </p>
        </section>

        <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#0a1019] shadow-none shadow-none">
          <div className="border-b border-slate-800 px-5 py-4">
            <p className="text-xs font-medium uppercase tracking-[0.12em] text-slate-400">
              Asset inventory
            </p>

            <h2 className="mt-1 text-lg font-semibold text-slate-100">
              Security context by asset
            </h2>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-left">
                  {[
                    "Asset",
                    "Criticality",
                    "Data sensitivity",
                    "Exposure",
                    "Findings",
                    "Highest priority",
                    "ASTRA score",
                    "Asset risk",
                  ].map((heading) => (
                    <th
                      key={heading}
                      className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-400"
                    >
                      {heading}
                    </th>
                  ))}
                </tr>
              </thead>

              <tbody>
                {visibleAssets.map((asset) => (
                  <tr
                    key={asset.assetName}
                    className="border-b border-slate-800/70 transition hover:bg-slate-800/50"
                  >
                    <td className="px-5 py-5">
                      <div className="flex items-center gap-3">
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-[#080e17]">
                          <Server size={16} className="text-sky-400" />
                        </div>

                        <div>
                          <p className="text-sm font-medium text-slate-200">
                            {asset.assetName}
                          </p>

                          <p className="mt-1 text-xs text-slate-400">
                            {asset.first.asset_ip ?? "IP unavailable"}
                          </p>
                        </div>
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <LevelBadge value={asset.first.asset_criticality} />
                    </td>

                    <td className="px-5 py-5">
                      <LevelBadge value={asset.first.data_sensitivity} />
                    </td>

                    <td className="px-5 py-5">
                      <div className="flex items-center gap-2">
                        <Globe2
                          size={15}
                          className={
                            asset.first.internet_facing
                              ? "text-rose-300"
                              : "text-slate-600"
                          }
                        />

                        <span className="text-sm text-slate-300">
                          {asset.first.internet_facing ? "External" : "Internal"}
                        </span>
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <span className="text-sm font-medium text-slate-200">
                        {asset.assetFindings.length}
                      </span>
                    </td>

                    <td className="px-5 py-5">
                      <PriorityBadge
                        priority={asset.highestPriority as Finding["priority"]}
                      />
                    </td>

                    <td className="px-5 py-5">
                      <span className="text-sm font-semibold text-slate-200">
                        {asset.highestScore ?? "—"}
                      </span>
                    </td>

                    <td className="px-5 py-5">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-200">
                          {asset.riskScore ?? "—"}
                        </span>

                        <LevelBadge
                          value={asset.riskLevel}
                        />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {visibleAssets.length === 0 && (
            <div className="px-6 py-16 text-center">
              <Server size={28} className="mx-auto text-slate-700" />

              <p className="mt-3 text-sm font-medium text-slate-400">
                {assets.length === 0
                  ? "No asset context available"
                  : "No assets match your search"}
              </p>

              <p className="mt-1 text-xs text-slate-600">
                {assets.length === 0
                  ? "Assets will appear when vulnerability findings are loaded."
                  : "Try an asset name, IP address or CVE."}
              </p>
            </div>
          )}
        </section>
      </div>
    </PageContainer>
  )
}









