import {
  ArrowLeft,
  CheckCircle2,
  CircleAlert,
  Globe2,
  Server,
  ShieldCheck,
  Target,
} from "lucide-react"
import type { Finding } from "../api/findings"

interface InvestigationProps {
  finding: Finding
  onBack: () => void
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-rose-400/20 bg-rose-400/10 text-rose-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/10 text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300",
  }

  return (
    <span
      className={`inline-flex items-center rounded-md border px-3 py-1.5 text-xs font-semibold tracking-wide ${styles[priority]}`}
    >
      {priority}
    </span>
  )
}

function Signal({
  active,
  label,
}: {
  active: boolean
  label: string
}) {
  return (
    <div className="flex items-center justify-between border-b border-slate-800/70 py-3.5 last:border-b-0">
      <span className="text-sm text-slate-300">{label}</span>

      {active ? (
        <span className="flex items-center gap-1.5 text-xs font-medium text-rose-300">
          <CircleAlert size={14} />
          Active
        </span>
      ) : (
        <span className="flex items-center gap-1.5 text-xs font-medium text-slate-500">
          <CheckCircle2 size={14} />
          Not detected
        </span>
      )}
    </div>
  )
}

function EvidenceCard({
  label,
  value,
  description,
}: {
  label: string
  value: string
  description: string
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-5">
      <p className="text-xs font-medium uppercase tracking-[0.12em] text-slate-500">
        {label}
      </p>

      <p className="mt-2 text-lg font-semibold text-slate-100">
        {value}
      </p>

      <p className="mt-1 text-xs leading-5 text-slate-500">
        {description}
      </p>
    </div>
  )
}

export default function Investigation({
  finding,
  onBack,
}: InvestigationProps) {
  return (
    <div className="min-h-full bg-[#060A0F] text-slate-200">
      <div className="border-b border-slate-800/80 bg-[#0B1118]/90">
        <div className="mx-auto max-w-[1500px] px-8 py-5">
          <button
            onClick={onBack}
            className="mb-5 flex items-center gap-2 text-sm text-slate-400 transition hover:text-slate-100"
          >
            <ArrowLeft size={16} />
            Back to findings
          </button>

          <div className="flex items-start justify-between gap-6">
            <div>
              <div className="mb-2 flex items-center gap-2 text-xs font-medium uppercase tracking-[0.14em] text-sky-400">
                <ShieldCheck size={15} />
                Vulnerability Investigation
              </div>

              <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
                {finding.cve_id ?? "Unidentified vulnerability"}
              </h1>

              <p className="mt-2 text-sm text-slate-400">
                Contextual assessment for{" "}
                <span className="text-slate-200">
                  {finding.asset_name}
                </span>
              </p>
            </div>

            <div className="flex items-center gap-3">
              <PriorityBadge priority={finding.priority} />

              <div className="rounded-lg border border-slate-800 bg-[#111923] px-4 py-2.5 text-right">
                <p className="text-[10px] uppercase tracking-[0.12em] text-slate-500">
                  ASTRA score
                </p>

                <p className="text-lg font-semibold text-slate-100">
                  {finding.astra_score}
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <main className="mx-auto max-w-[1500px] space-y-7 px-8 py-7">

        {/* Assessment summary */}
        <section className="grid gap-4 lg:grid-cols-[1.5fr_1fr]">
          <div className="rounded-xl border border-sky-400/15 bg-[#0B1118] p-6">
            <div className="flex items-start gap-4">
              <div className="rounded-lg border border-sky-400/20 bg-sky-400/10 p-2.5 text-sky-300">
                <Target size={20} />
              </div>

              <div>
                <p className="text-xs font-medium uppercase tracking-[0.12em] text-sky-400">
                  ASTRA assessment
                </p>

                <h2 className="mt-2 text-xl font-semibold text-slate-100">
                  {finding.priority} priority recommended
                </h2>

                <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
                  ASTRA combines technical severity, exploitation likelihood,
                  threat evidence, and environmental context to determine
                  remediation priority.
                </p>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B1118] p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs uppercase tracking-[0.12em] text-slate-500">
                  Evidence confidence
                </p>

                <p className="mt-2 text-2xl font-semibold text-slate-100">
                  {finding.confidence}%
                </p>
              </div>

              <div className="flex h-12 w-12 items-center justify-center rounded-full border border-emerald-400/20 bg-emerald-400/10 text-emerald-300">
                <ShieldCheck size={21} />
              </div>
            </div>

            <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-emerald-400"
                style={{ width: `${finding.confidence}%` }}
              />
            </div>

            <p className="mt-3 text-xs text-slate-500">
              Based on the availability of supporting assessment signals.
            </p>
          </div>
        </section>

        {/* Technical evidence */}
        <section>
          <div className="mb-3">
            <p className="text-xs font-medium uppercase tracking-[0.14em] text-slate-500">
              Technical evidence
            </p>

            <h2 className="mt-1 text-lg font-semibold text-slate-100">
              Vulnerability intelligence
            </h2>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <EvidenceCard
              label="CVE"
              value={finding.cve_id ?? "Not available"}
              description="Vulnerability identifier"
            />

            <EvidenceCard
              label="CWE"
              value={finding.cwe_id ?? "Not available"}
              description="Underlying weakness classification"
            />

            <EvidenceCard
              label="CVSS"
              value={
                finding.cvss_score !== null
                  ? finding.cvss_score.toFixed(1)
                  : "N/A"
              }
              description="Technical severity score"
            />

            <EvidenceCard
              label="EPSS"
              value={
                finding.epss_score !== null
                  ? `${Math.round(finding.epss_score * 100)}%`
                  : "N/A"
              }
              description="Estimated exploitation likelihood"
            />
          </div>
        </section>

        {/* Context and signals */}
        <div className="grid gap-6 lg:grid-cols-2">

          {/* Asset context */}
          <section className="rounded-xl border border-slate-800 bg-[#0B1118]">
            <div className="border-b border-slate-800 px-5 py-4">
              <div className="flex items-center gap-2">
                <Server size={17} className="text-sky-400" />

                <h2 className="font-semibold text-slate-100">
                  Asset context
                </h2>
              </div>

              <p className="mt-1 text-xs text-slate-500">
                Environmental factors influencing remediation priority
              </p>
            </div>

            <div className="grid grid-cols-2 gap-px bg-slate-800">
              <div className="bg-[#0B1118] p-4">
                <p className="text-xs text-slate-500">Asset</p>

                <p className="mt-1 text-sm font-medium text-slate-200">
                  {finding.asset_name}
                </p>
              </div>

              <div className="bg-[#0B1118] p-4">
                <p className="text-xs text-slate-500">IP address</p>

                <p className="mt-1 text-sm font-medium text-slate-200">
                  {finding.asset_ip ?? "Not available"}
                </p>
              </div>

              <div className="bg-[#0B1118] p-4">
                <p className="text-xs text-slate-500">Criticality</p>

                <p className="mt-1 text-sm font-medium capitalize text-slate-200">
                  {finding.asset_criticality}
                </p>
              </div>

              <div className="bg-[#0B1118] p-4">
                <p className="text-xs text-slate-500">Data sensitivity</p>

                <p className="mt-1 text-sm font-medium capitalize text-slate-200">
                  {finding.data_sensitivity}
                </p>
              </div>

              <div className="col-span-2 bg-[#0B1118] p-4">
                <p className="text-xs text-slate-500">Exposure</p>

                <div className="mt-2 flex items-center gap-2">
                  <Globe2
                    size={15}
                    className={
                      finding.internet_facing
                        ? "text-rose-300"
                        : "text-slate-500"
                    }
                  />

                  <span className="text-sm font-medium text-slate-200">
                    {finding.internet_facing
                      ? "Internet-facing asset"
                      : "Not internet-facing"}
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* Threat signals */}
          <section className="rounded-xl border border-slate-800 bg-[#0B1118]">
            <div className="border-b border-slate-800 px-5 py-4">
              <div className="flex items-center gap-2">
                <CircleAlert size={17} className="text-amber-400" />

                <h2 className="font-semibold text-slate-100">
                  Threat signals
                </h2>
              </div>

              <p className="mt-1 text-xs text-slate-500">
                External evidence affecting the assessment
              </p>
            </div>

            <div className="px-5">
              <Signal
                active={finding.kev_listed}
                label="Known Exploited Vulnerabilities"
              />

              <Signal
                active={finding.cti_available}
                label="Threat intelligence"
              />

              <Signal
                active={finding.internet_facing}
                label="Internet exposure"
              />

              <Signal
                active={
                  finding.epss_score !== null &&
                  finding.epss_score >= 0.1
                }
                label="Elevated exploitation likelihood"
              />
            </div>
          </section>
        </div>

        {/* Reasoning trace */}
        <section className="rounded-xl border border-slate-800 bg-[#0B1118]">
          <div className="border-b border-slate-800 px-5 py-4">
            <p className="text-xs font-medium uppercase tracking-[0.12em] text-violet-400">
              Transparent reasoning
            </p>

            <h2 className="mt-1 font-semibold text-slate-100">
              ASTRA reasoning trace
            </h2>

            <p className="mt-1 text-xs text-slate-500">
              Evidence used to produce the current assessment
            </p>
          </div>

          <div className="divide-y divide-slate-800/80">
            {finding.reasons.map((reason, index) => (
              <div
                key={`${reason}-${index}`}
                className="flex gap-4 px-5 py-4"
              >
                <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-violet-400/20 bg-violet-400/10 text-xs font-semibold text-violet-300">
                  {index + 1}
                </div>

                <div className="pt-1">
                  <p className="text-sm leading-6 text-slate-300">
                    {reason}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Analyst decision */}
        <section className="rounded-xl border border-slate-800 bg-[#111923] p-6">
          <div className="flex flex-col justify-between gap-5 lg:flex-row lg:items-center">
            <div>
              <div className="flex items-center gap-2">
                <ShieldCheck size={17} className="text-sky-400" />

                <h2 className="font-semibold text-slate-100">
                  Analyst decision
                </h2>
              </div>

              <p className="mt-1 text-sm text-slate-500">
                Review ASTRA's recommendation before taking remediation action.
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              <button className="rounded-lg border border-slate-700 bg-[#0B1118] px-4 py-2.5 text-sm font-medium text-slate-300 transition hover:border-slate-600 hover:text-slate-100">
                Reject
              </button>

              <button className="rounded-lg border border-amber-400/20 bg-amber-400/10 px-4 py-2.5 text-sm font-medium text-amber-300 transition hover:bg-amber-400/15">
                Modify assessment
              </button>

              <button className="rounded-lg border border-emerald-400/20 bg-emerald-400/10 px-4 py-2.5 text-sm font-medium text-emerald-300 transition hover:bg-emerald-400/15">
                Accept recommendation
              </button>
            </div>
          </div>
        </section>

      </main>
    </div>
  )
}
