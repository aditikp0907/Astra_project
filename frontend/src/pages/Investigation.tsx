import type { Finding } from "../api/findings"
import {
  ArrowLeft,
  ShieldAlert,
  Database,
  Globe,
  Server,
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
} from "lucide-react"

interface InvestigationProps {
  finding: Finding
  onBack: () => void
}

export default function Investigation({ finding, onBack }: InvestigationProps) {
  const priorityClass =
    finding.priority === "HIGH"
      ? "text-red-400 bg-red-500/10 border-red-500/20"
      : finding.priority === "MEDIUM"
        ? "text-yellow-400 bg-yellow-500/10 border-yellow-500/20"
        : "text-emerald-400 bg-emerald-500/10 border-emerald-500/20"

  return (
    <div className="min-h-screen bg-[#070b12] text-slate-200 p-6 lg:p-8">
      <button
        onClick={onBack}
        className="mb-6 flex items-center gap-2 text-sm text-slate-400 hover:text-white"
      >
        <ArrowLeft size={16} />
        Back to Findings
      </button>

      <div className="mb-8">
        <div className="flex flex-wrap items-center gap-3">
          <ShieldAlert className="text-cyan-400" size={28} />

          <h1 className="text-2xl font-semibold">
            Vulnerability Investigation
          </h1>

          <span
            className={`rounded-full border px-3 py-1 text-xs font-semibold ${priorityClass}`}
          >
            {finding.priority}
          </span>
        </div>

        <p className="mt-2 text-sm text-slate-500">
          ASTRA contextual analysis for {finding.asset_name}
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5 lg:col-span-2">
          <h2 className="mb-5 text-sm font-semibold uppercase tracking-wider text-slate-400">
            Vulnerability Details
          </h2>

          <div className="grid gap-4 sm:grid-cols-2">
            <Info label="CVE" value={finding.cve_id ?? "Not available"} />

            <Info label="CWE" value={finding.cwe_id ?? "Not available"} />

            <Info
              label="CVSS"
              value={
                finding.cvss_score !== null
                  ? String(finding.cvss_score)
                  : "Not available"
              }
            />

            <Info
              label="EPSS"
              value={
                finding.epss_score !== null
                  ? String(finding.epss_score)
                  : "Not available"
              }
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5">
          <h2 className="mb-5 text-sm font-semibold uppercase tracking-wider text-slate-400">
            ASTRA Decision
          </h2>

          <div className="text-center">
            <div className="text-5xl font-bold text-cyan-400">
              {finding.astra_score}
            </div>

            <div className="mt-2 text-xs uppercase tracking-wider text-slate-500">
              ASTRA Score
            </div>

            <div className="mt-6">
              <div className="mb-2 flex justify-between text-xs">
                <span className="text-slate-500">Confidence</span>

                <span className="text-slate-300">
                  {finding.confidence}%
                </span>
              </div>

              <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-cyan-400"
                  style={{ width: `${finding.confidence}%` }}
                />
              </div>
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5">
          <h2 className="mb-5 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-400">
            <Server size={16} />
            Asset Context
          </h2>

          <div className="space-y-4">
            <Info label="Asset" value={finding.asset_name} />

            <Info
              label="IP Address"
              value={finding.asset_ip ?? "Not available"}
            />

            <Info
              label="Exposure"
              value={
                finding.internet_facing
                  ? "Internet-facing"
                  : "Internal"
              }
            />

            <Info
              label="Criticality"
              value={finding.asset_criticality}
            />

            <Info
              label="Data Sensitivity"
              value={finding.data_sensitivity}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5">
          <h2 className="mb-5 flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-400">
            <Activity size={16} />
            Threat Signals
          </h2>

          <Signal
            icon={<AlertTriangle size={16} />}
            label="KEV Listed"
            active={finding.kev_listed}
          />

          <Signal
            icon={<Globe size={16} />}
            label="Internet Facing"
            active={finding.internet_facing}
          />

          <Signal
            icon={<Database size={16} />}
            label="CTI Available"
            active={finding.cti_available}
          />

          <Signal
            icon={<Activity size={16} />}
            label="EPSS Available"
            active={finding.epss_score !== null}
          />
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5 lg:col-span-3">
          <h2 className="mb-5 text-sm font-semibold uppercase tracking-wider text-slate-400">
            ASTRA Reasoning Trace
          </h2>

          <div className="space-y-3">
            {finding.reasons.map((reason, index) => (
              <div
                key={`${reason}-${index}`}
                className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#080d15] p-3"
              >
                <CheckCircle2
                  size={17}
                  className="mt-0.5 shrink-0 text-cyan-400"
                />

                <span className="text-sm text-slate-300">
                  {reason}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b111b] p-5 lg:col-span-3">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-slate-400">
            Analyst Decision
          </h2>

          <p className="mb-4 text-sm text-slate-500">
            ASTRA provides a recommendation. The final decision remains with
            the analyst.
          </p>

          <div className="flex flex-wrap gap-3">
            <button className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-400 hover:bg-emerald-500/20">
              <CheckCircle2 size={16} />
              Accept
            </button>

            <button className="flex items-center gap-2 rounded-lg border border-yellow-500/30 bg-yellow-500/10 px-4 py-2 text-sm text-yellow-400 hover:bg-yellow-500/20">
              <AlertTriangle size={16} />
              Modify
            </button>

            <button className="flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2 text-sm text-red-400 hover:bg-red-500/20">
              <XCircle size={16} />
              Reject
            </button>
          </div>
        </div>

      </div>
    </div>
  )
}

function Info({
  label,
  value,
}: {
  label: string
  value: string
}) {
  return (
    <div>
      <div className="mb-1 text-xs uppercase tracking-wider text-slate-500">
        {label}
      </div>

      <div className="text-sm font-medium text-slate-200">
        {value}
      </div>
    </div>
  )
}

function Signal({
  icon,
  label,
  active,
}: {
  icon: React.ReactNode
  label: string
  active: boolean
}) {
  return (
    <div className="mb-3 flex items-center justify-between rounded-lg border border-slate-800 bg-[#080d15] p-3">
      <div className="flex items-center gap-3">
        <span
          className={
            active ? "text-cyan-400" : "text-slate-600"
          }
        >
          {icon}
        </span>

        <span className="text-sm text-slate-300">
          {label}
        </span>
      </div>

      <span
        className={`text-xs font-medium ${
          active ? "text-cyan-400" : "text-slate-600"
        }`}
      >
        {active ? "Detected" : "Not detected"}
      </span>
    </div>
  )
}