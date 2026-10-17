import { useState } from "react"
import { toFinding } from "../api/findings"
import type { CanonicalFinding, Finding } from "../api/findings"
import { Search, ShieldCheck } from "lucide-react"
import { ui } from "../components/ui"
import { API_ORIGIN } from "../lib/api";

interface FindingIntakeProps {
  onInvestigate: (finding: Finding) => void
}

const API_BASE_URL = API_ORIGIN;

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

      onInvestigate(toFinding(data.finding as CanonicalFinding))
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
    <div className="grid gap-6 xl:grid-cols-[1fr_360px]">
      <section className={ui.panel}>
        <div className={ui.panelHeader}>
          <div className={ui.eyebrow}>
            <ShieldCheck size={13} />
            Finding details
          </div>
          <h2 className={ui.sectionTitle}>Vulnerability and asset context</h2>
          <p className={ui.sectionDescription}>
            Enter the information you have. Unknown values stay unknown.
          </p>
        </div>

        <div className={ui.panelBody}>
          <div className="grid gap-5 md:grid-cols-2">
            <label className="space-y-2">
              <span className={ui.label}>CVE ID</span>
              <input
                value={cveId}
                onChange={(e) => setCveId(e.target.value.toUpperCase())}
                placeholder="CVE-2024-3094"
                className={ui.input}
              />
            </label>

            <label className="space-y-2">
              <span className={ui.label}>Asset name</span>
              <input
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Production Web Server"
                className={ui.input}
              />
            </label>

            <label className="space-y-2">
              <span className={ui.label}>IP / Hostname</span>
              <input
                value={assetIp}
                onChange={(e) => setAssetIp(e.target.value)}
                placeholder="10.10.10.20"
                className={ui.input}
              />
            </label>

            <label className="flex items-center gap-3 md:pt-6">
              <input
                type="checkbox"
                checked={internetFacing}
                onChange={(e) => setInternetFacing(e.target.checked)}
                className="h-4 w-4 accent-cyan-400"
              />
              <span className="text-xs text-slate-300">
                Internet-facing asset
              </span>
            </label>

            <SelectField
              label="Asset criticality"
              value={assetCriticality}
              onChange={setAssetCriticality}
            />

            <SelectField
              label="Data sensitivity"
              value={dataSensitivity}
              onChange={setDataSensitivity}
            />
          </div>

          <div className="mt-8 border-t border-slate-800 pt-6">
            <div className={ui.label}>Environmental impact</div>

            <div className="mt-4 grid gap-5 md:grid-cols-3">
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

          {error && <div className={`mt-6 ${ui.error}`}>{error}</div>}

          <button
            onClick={handleAssess}
            disabled={loading}
            className={`mt-8 ${ui.buttonPrimary}`}
          >
            <Search size={13} />
            {loading ? "Assessing..." : "Enrich & Assess"}
          </button>
        </div>
      </section>

      <section className={`h-fit ${ui.panel}`}>
        <div className={ui.panelHeader}>
          <div className={ui.eyebrow}>Assessment pipeline</div>
          <h2 className={ui.sectionTitle}>What ASTRA will do</h2>
        </div>

        <div className={`${ui.panelBody} space-y-2.5`}>
          <Step number="01" text="Validate the finding information." />
          <Step number="02" text="Retrieve vulnerability intelligence." />
          <Step number="03" text="Add threat and environmental context." />
          <Step number="04" text="Apply transparent ASTRA reasoning." />
          <Step number="05" text="Return priority, confidence and evidence." />
        </div>
      </section>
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
      <span className={ui.label}>{label}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={ui.input}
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
    <div className={`flex gap-3 p-3 ${ui.inset}`}>
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-cyan-400/[0.06] text-[10.5px] font-semibold text-cyan-300">
        {number}
      </span>
      <span className="self-center text-xs leading-5 text-slate-400">
        {text}
      </span>
    </div>
  )
}
