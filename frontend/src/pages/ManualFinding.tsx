import { useState } from "react"
import { toFinding } from "../api/findings"
import type { CanonicalFinding, Finding } from "../api/findings"
import { Search, ShieldCheck } from "lucide-react"
import { ui } from "../components/ui"
import { API_ORIGIN } from "../lib/api";
import { getUser } from "../lib/auth";

interface FindingIntakeProps {
  onInvestigate: (finding: Finding) => void
}

const API_BASE_URL = API_ORIGIN;

// Shared with the report upload form, so the name and organisation are
// entered once.
const DETAILS_KEY = "astra-upload-details";

function rememberedDetails(): { organisation: string; uploaded_by: string } {
  try {
    const stored = JSON.parse(localStorage.getItem(DETAILS_KEY) ?? "null");
    return { organisation: stored?.organisation ?? "", uploaded_by: stored?.uploaded_by ?? "" };
  } catch {
    return { organisation: "", uploaded_by: "" };
  }
}

function rememberDetails(organisation: string, enteredBy: string) {
  try {
    const stored = JSON.parse(localStorage.getItem(DETAILS_KEY) ?? "{}") ?? {};
    localStorage.setItem(DETAILS_KEY, JSON.stringify({ ...stored, organisation, uploaded_by: enteredBy }));
  } catch {
    // Storage unavailable: nothing is remembered.
  }
}

/** "" means unknown and is sent as null: ASTRA never scores a guess. */
const orNull = (value: string) => (value ? value : null);

export default function FindingIntake({ onInvestigate }: FindingIntakeProps) {
  const [cveId, setCveId] = useState("")
  const [assetName, setAssetName] = useState("")
  const [assetIp, setAssetIp] = useState("")
  const [internetFacing, setInternetFacing] = useState("")
  const [assetCriticality, setAssetCriticality] = useState("")
  const [dataSensitivity, setDataSensitivity] = useState("")
  const [confidentiality, setConfidentiality] = useState("")
  const [integrity, setIntegrity] = useState("")
  const [availability, setAvailability] = useState("")
  const [organisation, setOrganisation] = useState(() => rememberedDetails().organisation)
  const [engagement, setEngagement] = useState("")
  // Signed in: the account is who entered the finding.
  const signedIn = getUser()
  const [enteredBy, setEnteredBy] = useState(() => signedIn?.display_name ?? rememberedDetails().uploaded_by)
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

    if (!organisation.trim() || !enteredBy.trim()) {
      setError("Enter the organisation and your name.")
      return
    }

    rememberDetails(organisation.trim(), enteredBy.trim())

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
            criticality: orNull(assetCriticality),
            internet_facing: internetFacing === "" ? null : internetFacing === "yes",
            data_sensitivity: orNull(dataSensitivity),
          },

          threat: {
            epss_score: null,
            // Looked up from CISA by ASTRA; never assumed "not listed".
            kev_listed: null,
            cti_available: null,
          },

          impact: {
            confidentiality: orNull(confidentiality),
            integrity: orNull(integrity),
            availability: orNull(availability),
          },

          source_name: "ASTRA Analyst Intake",
          source_document: null,

          raw_fields: {
            submitted_via: "web_intake",
            organisation: organisation.trim(),
            engagement: engagement.trim() || undefined,
            entered_by: enteredBy.trim(),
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
            Enter the information you have. Fields left as Unknown stay unknown: ASTRA uses a neutral default,
            says so in the reasons and lowers the confidence instead of guessing.
          </p>
        </div>

        <div className={ui.panelBody}>
          <div className="mb-6 grid gap-5 border-b border-slate-800 pb-6 md:grid-cols-3">
            <label className="space-y-2">
              <span className={ui.label}>
                Organisation <span className="text-red-300">*</span>
              </span>
              <input
                value={organisation}
                onChange={(e) => setOrganisation(e.target.value)}
                placeholder="Whose system is affected"
                maxLength={120}
                className={ui.input}
              />
            </label>
            <label className="space-y-2">
              <span className={ui.label}>Engagement</span>
              <input
                value={engagement}
                onChange={(e) => setEngagement(e.target.value)}
                placeholder="e.g. Internal audit 2026"
                maxLength={160}
                className={ui.input}
              />
            </label>
            <label className="space-y-2">
              <span className={ui.label}>
                Entered by <span className="text-red-300">*</span>
              </span>
              <input
                value={enteredBy}
                readOnly={Boolean(signedIn)}
                title={signedIn ? "Taken from your account" : undefined}
                onChange={(e) => setEnteredBy(e.target.value)}
                placeholder="Your name"
                maxLength={120}
                className={ui.input}
              />
            </label>
          </div>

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

            <label className="space-y-2">
              <span className={ui.label}>Internet-facing</span>
              <select
                value={internetFacing}
                onChange={(e) => setInternetFacing(e.target.value)}
                className={ui.input}
              >
                <option value="">Unknown</option>
                <option value="yes">Yes, reachable from the internet</option>
                <option value="no">No, internal only</option>
              </select>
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
        <option value="">Unknown</option>
        <option value="low">Low</option>
        <option value="medium">Medium</option>
        <option value="high">High</option>
        <option value="critical">Critical</option>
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
