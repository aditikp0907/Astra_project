import {
  AlertTriangle,
  Database,
  Globe2,
  Search,
  Server,
  ShieldCheck,
} from "lucide-react"

import type { Finding } from "../api/findings"

interface AssetsProps {
  findings: Finding[]
}

function LevelBadge({
  value,
}: {
  value: string
}) {
  const styles: Record<string, string> = {
    high: "border-rose-400/20 bg-rose-400/10 text-rose-300",
    medium: "border-amber-400/20 bg-amber-400/10 text-amber-300",
    low: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",
  }

  return (
    <span
      className={`inline-flex rounded-md border px-2.5 py-1 text-xs font-medium capitalize ${
        styles[value.toLowerCase()] ??
        "border-slate-700 bg-slate-800/50 text-slate-400"
      }`}
    >
      {value}
    </span>
  )
}

function PriorityBadge({
  priority,
}: {
  priority: Finding["priority"]
}) {
  const styles = {
    HIGH: "border-rose-400/20 bg-rose-400/10 text-rose-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/10 text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",
  }

  return (
    <span
      className={`inline-flex rounded-md border px-2.5 py-1 text-xs font-semibold ${
        styles[priority]
      }`}
    >
      {priority}
    </span>
  )
}

export default function Assets({ findings }: AssetsProps) {
  const assetMap = new Map<string, Finding[]>()

  findings.forEach((finding) => {
    const existing = assetMap.get(finding.asset_name) ?? []
    assetMap.set(finding.asset_name, [...existing, finding])
  })

  const assets = Array.from(assetMap.entries()).map(
    ([assetName, assetFindings]) => {
      const highestPriority = assetFindings.some(
        (item) => item.priority === "HIGH",
      )
        ? "HIGH"
        : assetFindings.some((item) => item.priority === "MEDIUM")
          ? "MEDIUM"
          : "LOW"

      const highestScore = Math.max(
        ...assetFindings.map((item) => item.astra_score),
      )

      const first = assetFindings[0]

      return {
        assetName,
        assetFindings,
        highestPriority,
        highestScore,
        first,
      }
    },
  )

  const internetFacing = assets.filter(
    (asset) => asset.first.internet_facing,
  ).length

  const criticalAssets = assets.filter(
    (asset) => asset.first.asset_criticality === "high",
  ).length

  const sensitiveAssets = assets.filter(
    (asset) => asset.first.data_sensitivity === "high",
  ).length

  return (
    <div className="min-h-full bg-[#060A0F] text-slate-200">
      {/* Header */}
      <div className="border-b border-slate-800/80 bg-[#0B1118]/90">
        <div className="mx-auto max-w-[1500px] px-8 py-6">
          <div className="flex flex-col justify-between gap-5 lg:flex-row lg:items-end">
            <div>
              <p className="text-xs font-medium uppercase tracking-[0.14em] text-sky-400">
                Asset Intelligence
              </p>

              <h1 className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">
                Environmental context
              </h1>

              <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
                Understand the systems behind your findings and the
                environmental factors that influence ASTRA prioritisation.
              </p>
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#111923] px-3 py-2 text-xs text-slate-400">
              <ShieldCheck size={15} className="text-emerald-400" />
              Context engine active
            </div>
          </div>
        </div>
      </div>

      <main className="mx-auto max-w-[1500px] space-y-7 px-8 py-7">

        {/* Metrics */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-5">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-[0.12em] text-slate-500">
                Assets
              </p>
              <Server size={17} className="text-sky-400" />
            </div>

            <p className="mt-3 text-2xl font-semibold text-slate-100">
              {assets.length}
            </p>

            <p className="mt-1 text-xs text-slate-500">
              Assets represented in current findings
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-5">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-[0.12em] text-slate-500">
                Internet-facing
              </p>
              <Globe2 size={17} className="text-rose-300" />
            </div>

            <p className="mt-3 text-2xl font-semibold text-slate-100">
              {internetFacing}
            </p>

            <p className="mt-1 text-xs text-slate-500">
              Assets with direct external exposure
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-5">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-[0.12em] text-slate-500">
                High criticality
              </p>
              <AlertTriangle size={17} className="text-amber-400" />
            </div>

            <p className="mt-3 text-2xl font-semibold text-slate-100">
              {criticalAssets}
            </p>

            <p className="mt-1 text-xs text-slate-500">
              Assets marked highly critical
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-5">
            <div className="flex items-center justify-between">
              <p className="text-xs uppercase tracking-[0.12em] text-slate-500">
                Sensitive data
              </p>
              <Database size={17} className="text-violet-400" />
            </div>

            <p className="mt-3 text-2xl font-semibold text-slate-100">
              {sensitiveAssets}
            </p>

            <p className="mt-1 text-xs text-slate-500">
              Assets containing highly sensitive data
            </p>
          </div>
        </section>

        {/* Search */}
        <section className="flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-[#0B1118] p-4 md:flex-row md:items-center">
          <div className="relative max-w-md flex-1">
            <Search
              size={16}
              className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
            />

            <input
              type="text"
              placeholder="Search assets..."
              className="w-full rounded-lg border border-slate-800 bg-[#060A0F] py-2.5 pl-9 pr-3 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-sky-400/40"
            />
          </div>

          <p className="text-xs text-slate-500">
            {assets.length} asset{assets.length === 1 ? "" : "s"} in scope
          </p>
        </section>

        {/* Asset table */}
        <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#0B1118]">
          <div className="border-b border-slate-800 px-5 py-4">
            <p className="text-xs font-medium uppercase tracking-[0.12em] text-slate-500">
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
                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Asset
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Criticality
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Data sensitivity
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Exposure
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Findings
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    Highest priority
                  </th>

                  <th className="px-5 py-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">
                    ASTRA score
                  </th>
                </tr>
              </thead>

              <tbody>
                {assets.map((asset) => (
                  <tr
                    key={asset.assetName}
                    className="border-b border-slate-800/70 transition hover:bg-[#111923]"
                  >
                    <td className="px-5 py-5">
                      <div className="flex items-center gap-3">
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-[#111923]">
                          <Server size={16} className="text-sky-400" />
                        </div>

                        <div>
                          <p className="text-sm font-medium text-slate-200">
                            {asset.assetName}
                          </p>

                          <p className="mt-1 text-xs text-slate-500">
                            {asset.first.asset_ip ?? "IP unavailable"}
                          </p>
                        </div>
                      </div>
                    </td>

                    <td className="px-5 py-5">
                      <LevelBadge
                        value={asset.first.asset_criticality}
                      />
                    </td>

                    <td className="px-5 py-5">
                      <LevelBadge
                        value={asset.first.data_sensitivity}
                      />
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
                          {asset.first.internet_facing
                            ? "External"
                            : "Internal"}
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
                        priority={
                          asset.highestPriority as Finding["priority"]
                        }
                      />
                    </td>

                    <td className="px-5 py-5">
                      <span className="text-sm font-semibold text-slate-200">
                        {asset.highestScore}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {assets.length === 0 && (
            <div className="px-6 py-16 text-center">
              <Server
                size={28}
                className="mx-auto text-slate-700"
              />

              <p className="mt-3 text-sm font-medium text-slate-400">
                No asset context available
              </p>

              <p className="mt-1 text-xs text-slate-600">
                Assets will appear when vulnerability findings are loaded.
              </p>
            </div>
          )}
        </section>
      </main>
    </div>
  )
}
