import { API_ORIGIN, apiRequest } from "../lib/api"

export type Priority = "LOW" | "MEDIUM" | "HIGH"
export type FindingStatus = "open" | "in_progress" | "remediated" | "false_positive"
export type ReviewDecision = "accept" | "modify" | "reject"

export interface Finding {
  finding_id: string
  title?: string | null
  description?: string | null
  cve_id: string | null
  cwe_id: string | null
  cvss_score: number | null
  cvss_vector: string | null
  epss_score: number | null
  // null = unknown; never coerced to false
  kev_listed: boolean | null
  exploited_in_wild: boolean | null
  cti_available: boolean | null
  attack_technique: string | null
  asset_name: string
  asset_ip: string | null
  internet_facing: boolean | null
  asset_criticality: string | null
  data_sensitivity: string | null
  priority: "LOW" | "MEDIUM" | "HIGH"
  astra_score: number
  confidence: number
  reasons: string[]
  factors: AssessmentFactor[]
  model_version: string | null
  requires_review: boolean
  review_status: "pending" | "reviewed"
  analyst_decision: ReviewDecision | null
  // The analyst's own priority when they changed ASTRA's recommendation.
  analyst_priority: Priority | null
  analyst_notes: string | null
  reviewed_at: string | null
  status: FindingStatus
  status_updated_at: string | null
  source_name: string | null
  source_document: string | null
  hostname: string | null
  port: number | null
  /** What the VAPT report itself said, kept beside ASTRA's assessment. */
  report: ReportEvidence
  created_at: string | null
  updated_at: string | null
}

export interface RelatedCve {
  cve_id: string
  kev_listed: boolean | null
  epss_score: number | null
  primary: boolean
  cvss_score?: number | null
  /** "version": found by matching the product version in NVD. */
  source?: string
}

export interface ReportEvidence {
  severity: string | null
  exploitation_demonstrated: boolean
  remediation: string | null
  proof_of_concept: string | null
  impact: string | null
  cvss_source: string | null
  extraction_method: string | null
  /** The scanner whose export the finding was imported from (Nessus, Burp...). */
  source_tool: string | null
  tool_id: string | null
  related_cves: RelatedCve[]
  ruled_out_cves: string[]
  hostnames: string[]
  urls: string[]
  ports: number[]
  // Who brought the report in, for which organisation and engagement.
  organisation: string | null
  engagement: string | null
  uploaded_by: string | null
  uploaded_at: string | null
  assessor: string | null
  test_date: string | null
  first_uploaded_by: string | null
  first_uploaded_at: string | null
  // Findings entered by hand instead of uploaded.
  entered_by: string | null
  entered_at: string | null
  // What ASTRA worked out beyond the report.
  cve_source: string | null
  cwe_source: string | null
  weakness_name: string | null
  version_match: VersionMatch | null
  attack_mappings: AttackMapping[]
  /** India's CERT-In vulnerability note for this CVE, if any. */
  certin: CertInNote | null
}

export interface CertInNote {
  code: string
  title: string | null
  date: string | null
  severity: string | null
  exploited: boolean
  url: string
  notes: string[]
}

/** CVEs NVD lists for the product version a finding names. */
export interface VersionMatch {
  product: string
  version: string
  cpe: string
  cve_count: number
  kev_count?: number
  /** True: the finding is scored on these CVEs. False: listed as an extra observation. */
  scored?: boolean
  top_cves?: RelatedCve[]
}

/** A suggested MITRE ATT&CK technique and why. */
export interface AttackMapping {
  technique_id: string
  name: string
  tactics: string[]
  role: "exploitation_technique" | "primary_impact" | "secondary_impact"
  basis: "cve" | "definition" | "class"
  source: string
  cve?: string
  cwe?: string
  share?: number
  class_cves?: number
}

function asStrings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : []
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null
}

export function toReportEvidence(
  raw: Record<string, unknown> | null | undefined,
): ReportEvidence {
  const fields = raw ?? {}
  return {
    severity: asString(fields.severity),
    exploitation_demonstrated: fields.exploitation_demonstrated === true,
    remediation: asString(fields.remediation),
    proof_of_concept: asString(fields.proof_of_concept),
    impact: asString(fields.impact),
    cvss_source: asString(fields.cvss_source),
    extraction_method: asString(fields.extraction_method),
    source_tool: asString(fields.source_tool),
    tool_id: asString(fields.tool_id),
    related_cves: Array.isArray(fields.related_cves)
      ? (fields.related_cves as RelatedCve[])
      : [],
    ruled_out_cves: asStrings(fields.ruled_out_cves),
    hostnames: asStrings(fields.hostnames),
    urls: asStrings(fields.urls),
    ports: Array.isArray(fields.ports)
      ? fields.ports.filter((item): item is number => typeof item === "number")
      : [],
    organisation: asString(fields.organisation),
    engagement: asString(fields.engagement),
    uploaded_by: asString(fields.uploaded_by),
    uploaded_at: asString(fields.uploaded_at),
    assessor: asString(fields.assessor),
    test_date: asString(fields.test_date),
    first_uploaded_by: asString(fields.first_uploaded_by),
    first_uploaded_at: asString(fields.first_uploaded_at),
    entered_by: asString(fields.entered_by),
    entered_at: asString(fields.entered_at),
    cve_source: asString(fields.cve_source),
    cwe_source: asString(fields.cwe_source),
    weakness_name: asString(fields.weakness_name),
    version_match:
      fields.version_match && typeof fields.version_match === "object"
        ? (fields.version_match as VersionMatch)
        : null,
    attack_mappings: Array.isArray(fields.attack_mappings)
      ? (fields.attack_mappings as AttackMapping[])
      : [],
    certin:
      fields.certin && typeof fields.certin === "object" ? (fields.certin as CertInNote) : null,
  }
}

/** Open or in remediation: the findings that still carry risk. */
export function isActive(finding: Pick<Finding, "status">): boolean {
  return finding.status === "open" || finding.status === "in_progress"
}

/** The priority work is planned on: the analyst's when they changed it. */
export function effectivePriority(finding: Finding): Priority {
  return finding.analyst_priority ?? finding.priority
}

export interface AssessmentFactor {
  name: string
  value: number
  weight: number
  contribution: number
  source: "observed" | "reported" | "default"
  detail: string
}

export interface CanonicalFinding {
  finding_id: string
  title: string | null
  description: string | null
  vulnerability?: {
    cve_id: string | null
    cwe_id: string | null
    cvss_score: number | null
    cvss_vector: string | null
  } | null
  asset?: {
    asset_name: string | null
    asset_ip: string | null
    hostname?: string | null
    port?: number | null
    criticality: string | null
    internet_facing: boolean | null
    data_sensitivity: string | null
  } | null
  threat?: {
    epss_score: number | null
    kev_listed: boolean | null
    exploited_in_wild?: boolean | null
    cti_available: boolean | null
    attack_technique: string | null
  } | null
  assessment?: {
    priority: "LOW" | "MEDIUM" | "HIGH" | null
    astra_score: number | null
    confidence: number | null
    reasons?: string[] | null
    factors?: AssessmentFactor[] | null
    model_version?: string | null
  } | null
  requires_review?: boolean | null
  analyst_review?: {
    status: "pending" | "reviewed"
    decision: ReviewDecision | null
    priority?: Priority | null
    notes: string | null
    reviewed_at: string | null
  } | null
  status?: FindingStatus | null
  status_updated_at?: string | null
  source_name?: string | null
  source_document?: string | null
  raw_fields?: Record<string, unknown> | null
  created_at?: string | null
  updated_at?: string | null
}

export interface FindingsResponse {
  count: number
  findings: Finding[]
}

const API_BASE_URL = API_ORIGIN

export function toFinding(item: CanonicalFinding): Finding {
  const vulnerability = item.vulnerability
  const asset = item.asset
  const threat = item.threat
  const assessment = item.assessment
  const analystReview = item.analyst_review

  return {
    finding_id: item.finding_id,
    title: item.title,
    description: item.description,

    cve_id: vulnerability?.cve_id ?? null,
    cwe_id: vulnerability?.cwe_id ?? null,
    cvss_score: vulnerability?.cvss_score ?? null,
    cvss_vector: vulnerability?.cvss_vector ?? null,

    epss_score: threat?.epss_score ?? null,
    kev_listed: threat?.kev_listed ?? null,
    exploited_in_wild: threat?.exploited_in_wild ?? null,
    cti_available: threat?.cti_available ?? null,
    attack_technique: threat?.attack_technique ?? null,

    asset_name: asset?.asset_name ?? asset?.hostname ?? asset?.asset_ip ?? "Unnamed asset",
    asset_ip: asset?.asset_ip ?? null,
    internet_facing: asset?.internet_facing ?? null,
    asset_criticality: asset?.criticality ?? null,
    data_sensitivity: asset?.data_sensitivity ?? null,

    priority: assessment?.priority ?? "LOW",
    astra_score: assessment?.astra_score ?? 0,
    confidence: assessment?.confidence ?? 0,
    reasons: Array.isArray(assessment?.reasons)
      ? assessment.reasons
      : [],
    factors: Array.isArray(assessment?.factors) ? assessment.factors : [],
    model_version: assessment?.model_version ?? null,
    requires_review: item.requires_review ?? false,

    review_status: analystReview?.status ?? "pending",
    analyst_decision: analystReview?.decision ?? null,
    analyst_priority: analystReview?.priority ?? null,
    analyst_notes: analystReview?.notes ?? null,
    reviewed_at: analystReview?.reviewed_at ?? null,

    status: item.status ?? "open",
    status_updated_at: item.status_updated_at ?? null,
    source_name: item.source_name ?? null,
    source_document: item.source_document ?? null,
    hostname: asset?.hostname ?? null,
    port: asset?.port ?? null,
    report: toReportEvidence(item.raw_fields),
    created_at: item.created_at ?? null,
    updated_at: item.updated_at ?? null,
  }
}

export async function getFindings(): Promise<FindingsResponse> {
  let response: Response

  try {
    response = await fetch(`${API_BASE_URL}/api/findings`)
  } catch {
    throw new Error(
      "Unable to connect to the ASTRA backend. Make sure the API server is running."
    )
  }

  if (!response.ok) {
    throw new Error(
      `ASTRA API error: HTTP ${response.status} ${response.statusText}`
    )
  }

  let data: unknown

  try {
    data = await response.json()
  } catch {
    throw new Error("ASTRA API returned an invalid JSON response.")
  }

  if (!data || typeof data !== "object") {
    throw new Error("ASTRA API returned an invalid response.")
  }

  const payload = data as {
    count?: unknown
    findings?: unknown
  }

  if (!Array.isArray(payload.findings)) {
    throw new Error("ASTRA API response does not contain a valid findings list.")
  }

  return {
    count:
      typeof payload.count === "number"
        ? payload.count
        : payload.findings.length,
    findings: payload.findings.map((item) =>
      toFinding(item as CanonicalFinding)
    ),
  }
}

export async function reviewFinding(
  findingId: string,
  decision: ReviewDecision,
  notes?: string,
  priority?: Priority,
): Promise<Finding> {
  if (!findingId.trim()) {
    throw new Error("Finding ID is required.")
  }

  let response: Response

  try {
    response = await fetch(
      `${API_BASE_URL}/api/findings/${encodeURIComponent(findingId)}/review`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision,
          notes: notes ?? null,
          priority: priority ?? null,
        }),
      },
    )
  } catch {
    throw new Error(
      "Unable to connect to the ASTRA backend. Make sure the API server is running."
    )
  }

  if (!response.ok) {
    let errorData: {
      detail?: {
        message?: string
      }
    } | null = null

    try {
      errorData = await response.json()
    } catch {
      // Backend returned a non-JSON error response.
    }

    throw new Error(
      errorData?.detail?.message ??
        `ASTRA review API error: HTTP ${response.status} ${response.statusText}`,
    )
  }

  let data: unknown

  try {
    data = await response.json()
  } catch {
    throw new Error("ASTRA review API returned invalid JSON.")
  }

  if (
    !data ||
    typeof data !== "object" ||
    !("finding" in data) ||
    !data.finding
  ) {
    throw new Error("ASTRA review API returned an invalid finding.")
  }

  return toFinding(data.finding as CanonicalFinding)
}
/** Confirm a suggested ATT&CK technique as the finding's mapping. */
export async function confirmMitreTechnique(
  findingId: string,
  techniqueId: string,
  rationale: string,
  confidence: number,
): Promise<void> {
  await apiRequest(`/api/findings/${encodeURIComponent(findingId)}/mitre`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ technique_id: techniqueId, rationale, confidence }),
  })
}

export interface MitreEvidence {
  finding_id: string
  technique_id: string
  technique_name: string
  description: string | null
  tactics: string[]
  platforms: string[]
  mapping_type: string
  confidence: number
  rationale: string | null
  source: string | null
  source_url: string | null
  version: string | null
}

export async function getFindingMitre(
  findingId: string,
): Promise<MitreEvidence> {
  if (!findingId.trim()) {
    throw new Error("Finding ID is required.")
  }

  let response: Response

  try {
    response = await fetch(
      `${API_BASE_URL}/api/findings/${encodeURIComponent(findingId)}/mitre`,
    )
  } catch {
    throw new Error(
      "Unable to connect to the ASTRA backend. Make sure the API server is running.",
    )
  }

  if (!response.ok) {
    let errorData: {
      detail?: {
        message?: string
      }
    } | null = null

    try {
      errorData = await response.json()
    } catch {
      // Backend returned a non-JSON error response.
    }

    throw new Error(
      errorData?.detail?.message ??
        `ASTRA MITRE API error: HTTP ${response.status} ${response.statusText}`,
    )
  }

  let data: unknown

  try {
    data = await response.json()
  } catch {
    throw new Error("ASTRA MITRE API returned invalid JSON.")
  }

  if (!data || typeof data !== "object") {
    throw new Error("ASTRA MITRE API returned an invalid response.")
  }

  const payload = data as Record<string, unknown>

  if (
    typeof payload.finding_id !== "string" ||
    typeof payload.technique_id !== "string" ||
    typeof payload.technique_name !== "string"
  ) {
    throw new Error(
      "ASTRA MITRE API returned incomplete technique evidence.",
    )
  }

  return {
    finding_id: payload.finding_id,
    technique_id: payload.technique_id,
    technique_name: payload.technique_name,
    description:
      typeof payload.description === "string"
        ? payload.description
        : null,
    tactics: Array.isArray(payload.tactics)
      ? payload.tactics.filter(
          (item): item is string => typeof item === "string",
        )
      : [],
    platforms: Array.isArray(payload.platforms)
      ? payload.platforms.filter(
          (item): item is string => typeof item === "string",
        )
      : [],
    mapping_type:
      typeof payload.mapping_type === "string"
        ? payload.mapping_type
        : "unknown",
    confidence:
      typeof payload.confidence === "number"
        ? payload.confidence
        : 0,
    rationale:
      typeof payload.rationale === "string"
        ? payload.rationale
        : null,
    source:
      typeof payload.source === "string"
        ? payload.source
        : null,
    source_url:
      typeof payload.source_url === "string"
        ? payload.source_url
        : null,
    version:
      typeof payload.version === "string"
        ? payload.version
        : null,
  }
}

export async function getFinding(findingId: string): Promise<Finding> {
  const body = await apiRequest<{ finding: CanonicalFinding }>(
    `/api/findings/${encodeURIComponent(findingId)}`,
  )
  return toFinding(body.finding)
}

export async function setFindingStatus(
  findingId: string,
  status: FindingStatus,
  note?: string,
): Promise<Finding> {
  const body = await apiRequest<{ finding: CanonicalFinding }>(
    `/api/findings/${encodeURIComponent(findingId)}/status`,
    { method: "PATCH", body: JSON.stringify({ status, note: note ?? null }) },
  )
  return toFinding(body.finding)
}

// ------------------------------------------------------------ asset inventory

export interface AssetContext {
  internet_facing: boolean | null
  criticality: string | null
  data_sensitivity: string | null
}

export interface AssetRecord {
  asset_key: string
  asset_name: string
  asset_ip: string | null
  in_inventory: boolean
  context: AssetContext
  owner: string | null
  notes: string | null
  updated_at: string | null
  finding_count: number
  open_count: number
  priorities: Record<Priority, number>
  kev_count: number
  max_score: number | null
  finding_ids: string[]
}

export interface RescoredFinding {
  finding_id: string
  title: string | null
  cve_id: string | null
  previous_score: number | null
  new_score: number
  previous_priority: Priority | null
  new_priority: Priority
  direction: "up" | "down"
}

export interface AssetUpdate {
  asset_name?: string | null
  asset_ip?: string | null
  internet_facing: boolean | null
  criticality: string | null
  data_sensitivity: string | null
  owner?: string | null
  notes?: string | null
}

export async function getAssets(): Promise<AssetRecord[]> {
  const body = await apiRequest<{ assets: AssetRecord[] }>("/api/assets")
  return body.assets
}

export async function saveAssetContext(
  assetKey: string,
  update: AssetUpdate,
): Promise<{ rescored: RescoredFinding[]; decisions_flagged: number }> {
  return apiRequest(`/api/assets/${encodeURIComponent(assetKey)}`, {
    method: "PUT",
    body: JSON.stringify(update),
  })
}

// --------------------------------------------------------------------- health

export interface HealthReport {
  status: "healthy" | "degraded"
  version: string
  components: {
    database: { status: string; findings?: number; open_findings?: number }
    intelligence_refresh: {
      status: "running" | "idle"
      schedule_hours: number
      last_finished: string | null
    }
    scoring_model: { status: string; version: string }
  }
  checked_at: string
}

export function getHealth(signal?: AbortSignal): Promise<HealthReport> {
  return apiRequest<HealthReport>("/api/health", { signal })
}
