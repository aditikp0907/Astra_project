import { useState } from "react"
import type { Finding } from "../api/findings"
import { Search, ShieldCheck } from "lucide-react"

interface FindingIntakeProps {
  onInvestigate: (finding: Finding) => void
}

const API_BASE_URL = "http://127.0.0.1:8000"

export default function FindingIntake({ onInvestigate }: FindingIntakeProps) {
  const [cveId, setCveId] = useState("")
  const [assetName, setAssetName] = useState("")
  const [assetIp, setAssetIp] = useState("")
  const [internetFacing, setInternetFacing] = useState(false)
  const [assetCriticality, setAssetCriticality] = useState("medium")
  const [dataSensitivity, setDataSensitivity] = useState("medium")
  const [confidentiality, setConfidentiality] = useState("medium")
  const [integrity, setIntegrity] = useState("medium")
  const [availability, setAvailability] = useState("medium")
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")

  async function handleAssess() {
    setError("")

    if (!cveId.trim()) {
      setError("CVE ID is required.")
      return
    }

    if (!assetName.trim()) {
      setError("Asset name is required.")
      return
    }

    setLoading(true)

    try {
      const response = await fetch(`${API_BASE_URL}/api/assess`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          finding_id: `ASTRA-INTAKE-${Date.now()}`,
          title: `Assessment for ${cveId.trim()}`,
          description:
            "Finding submitted through the ASTRA analyst intake.",

          vulnerability: {
            cve_id: cveId.trim() || null,
            cwe_id: null,
            cvss_score: null,
            cvss_vector: null,
          },

          asset: {
            asset_id: null,
            asset_name: assetName.trim() || null,
            asset_ip: assetIp.trim() || null,
            hostname: assetIp.trim() || null,
            port: null,
            protocol: null,
            criticality: assetCriticality,
            internet_facing: internetFacing,
            data_sensitivity: dataSensitivity,
          },

          threat: {
            epss_score: null,
            kev_listed: false,
            cti_available: false,
          },

          impact: {
            confidentiality,
            integrity,
            availability,
          },

          source_name: "ASTRA Analyst Intake",
          source_document: null,

          raw_fields: {
            submitted_via: "web_intake",
          },

          extraction_confidence: 1.0,
          requires_review: true,
        }),
      })

      const data = await response.json().catch(() => null)

      if (!response.ok) {
        const detail =
          typeof data?.detail === "string"
            ? data.detail
            : data?.detail?.message
              ? data.detail.message
              : `Assessment failed: ${response.status}`

        throw new Error(detail)
      }

      if (!data?.finding || !data?.finding?.assessment) {
        throw new Error(
          "ASTRA returned an incomplete assessment response."
        )
      }

      const finding = data.finding
      const assessment = data.finding.assessment

      const assessedFinding: Finding = {
        finding_id: finding.finding_id,
        title: finding.title ?? null,
        description: finding.description ?? null,

        cve_id: finding.vulnerability?.cve_id ?? null,
        cwe_id: finding.vulnerability?.cwe_id ?? null,
        cvss_score: finding.vulnerability?.cvss_score ?? null,

        epss_score: finding.threat?.epss_score ?? null,
        kev_listed: finding.threat?.kev_listed ?? false,
        cti_available: finding.threat?.cti_available ?? false,

        asset_name:
          finding.asset?.asset_name ?? assetName.trim(),

        asset_ip:
          finding.asset?.asset_ip ?? (assetIp.trim() || null),

        internet_facing:
          finding.asset?.internet_facing ?? internetFacing,

        asset_criticality:
          finding.asset?.criticality ?? assetCriticality,

        data_sensitivity:
          finding.asset?.data_sensitivity ?? dataSensitivity,

        priority: assessment.priority ?? "LOW",
        astra_score: assessment.astra_score ?? 0,
        confidence: assessment.confidence ?? 0,
        reasons: assessment.reasons ?? [],
        review_status: "pending",
        analyst_decision: null,
        analyst_notes: null,
        attack_technique: null,
        reviewed_at: null,
}

      onInvestigate(assessedFinding)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to assess finding. Check that the ASTRA backend is running."
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm font-medium text-sky-400">
          Vulnerability Management
        </p>

        <h1 className="mt-1 text-3xl font-semibold text-slate-100">
          Add Finding
        </h1>

        <p className="mt-2 text-sm text-slate-400">
          Provide vulnerability and asset context for ASTRA assessment.
        </p>
      </div>

      <div className="grid gap-6 xl:grid-cols-[1fr_360px]">
        <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
          <div className="mb-6 flex items-center gap-3">
            <div className="rounded-lg bg-sky-500/10 p-2">
              <ShieldCheck className="h-5 w-5 text-sky-400" />
            </div>

            <div>
              <h2 className="font-semibold text-slate-100">
                Finding Details
              </h2>

              <p className="text-xs text-slate-500">
                Enter the available vulnerability information.
              </p>
            </div>
          </div>

          <div className="grid gap-5 md:grid-cols-2">
            <label className="space-y-2">
              <span className="text-sm text-slate-300">CVE ID</span>

              <input
                value={cveId}
                onChange={(e) => setCveId(e.target.value.toUpperCase())}
                placeholder="CVE-2024-3094"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-slate-100 outline-none focus:border-sky-500"
              />
            </label>

            <label className="space-y-2">
              <span className="text-sm text-slate-300">Asset Name</span>

              <input
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Production Web Server"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-slate-100 outline-none focus:border-sky-500"
              />
            </label>

            <label className="space-y-2">
              <span className="text-sm text-slate-300">IP / Hostname</span>

              <input
                value={assetIp}
                onChange={(e) => setAssetIp(e.target.value)}
                placeholder="10.10.10.20"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-slate-100 outline-none focus:border-sky-500"
              />
            </label>

            <label className="flex items-center gap-3 pt-7">
              <input
                type="checkbox"
                checked={internetFacing}
                onChange={(e) => setInternetFacing(e.target.checked)}
                className="h-4 w-4 accent-sky-500"
              />

              <span className="text-sm text-slate-300">
                Internet-facing asset
              </span>
            </label>

            <SelectField
              label="Asset Criticality"
              value={assetCriticality}
              onChange={setAssetCriticality}
            />

            <SelectField
              label="Data Sensitivity"
              value={dataSensitivity}
              onChange={setDataSensitivity}
            />
          </div>

          <div className="mt-8 border-t border-slate-800 pt-6">
            <h3 className="mb-4 text-sm font-semibold text-slate-200">
              Environmental Impact
            </h3>

            <div className="grid gap-5 md:grid-cols-3">
              <SelectField
                label="Confidentiality"
                value={confidentiality}
                onChange={setConfidentiality}
              />

              <SelectField
                label="Integrity"
                value={integrity}
                onChange={setIntegrity}
              />

              <SelectField
                label="Availability"
                value={availability}
                onChange={setAvailability}
              />
            </div>
          </div>

          {error && (
            <div className="mt-6 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              {error}
            </div>
          )}

          <button
            onClick={handleAssess}
            disabled={loading}
            className="mt-8 inline-flex items-center gap-2 rounded-lg bg-sky-500 px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <Search className="h-4 w-4" />
            {loading ? "Assessing..." : "Enrich & Assess"}
          </button>
        </div>

        <div className="h-fit rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
          <h2 className="font-semibold text-slate-100">
            What ASTRA will do
          </h2>

          <div className="mt-5 space-y-4 text-sm text-slate-400">
            <Step number="01" text="Validate the finding information." />
            <Step number="02" text="Retrieve vulnerability intelligence." />
            <Step number="03" text="Add threat and environmental context." />
            <Step number="04" text="Apply transparent ASTRA reasoning." />
            <Step number="05" text="Return priority, confidence and evidence." />
          </div>
        </div>
      </div>
    </div>
  )
}

function SelectField({
  label,
  value,
  onChange,
}: {
  label: string
  value: string
  onChange: (value: string) => void
}) {
  return (
    <label className="space-y-2">
      <span className="text-sm text-slate-300">{label}</span>

      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 text-sm text-slate-100 outline-none focus:border-sky-500"
      >
        <option value="low">Low</option>
        <option value="medium">Medium</option>
        <option value="high">High</option>
      </select>
    </label>
  )
}

function Step({ number, text }: { number: string; text: string }) {
  return (
    <div className="flex gap-3">
      <span className="text-xs font-semibold text-sky-400">{number}</span>
      <span>{text}</span>
    </div>
  )
}




