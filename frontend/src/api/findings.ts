export interface Finding {
  finding_id?: string
  title?: string | null
  description?: string | null
  cve_id: string | null
  cwe_id: string | null
  cvss_score: number | null
  epss_score: number | null
  kev_listed: boolean
  cti_available: boolean
  asset_name: string
  asset_ip: string | null
  internet_facing: boolean
  asset_criticality: string
  data_sensitivity: string
  priority: "LOW" | "MEDIUM" | "HIGH"
  astra_score: number
  confidence: number
  reasons: string[]
  review_status: "pending" | "reviewed"
  analyst_decision: "accept" | "modify" | "reject" | null
  analyst_notes: string | null
  reviewed_at: string | null
}

interface CanonicalFinding {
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
    criticality: string | null
    internet_facing: boolean | null
    data_sensitivity: string | null
  } | null
  threat?: {
    epss_score: number | null
    kev_listed: boolean | null
    cti_available: boolean | null
  } | null
  assessment?: {
    priority: "LOW" | "MEDIUM" | "HIGH" | null
    astra_score: number | null
    confidence: number | null
    reasons?: string[] | null
  } | null
  analyst_review?: {
    status: "pending" | "reviewed"
    decision: "accept" | "modify" | "reject" | null
    notes: string | null
    reviewed_at: string | null
  } | null
}

export interface FindingsResponse {
  count: number
  findings: Finding[]
}

const API_BASE_URL = "http://127.0.0.1:8000"

function toFinding(item: CanonicalFinding): Finding {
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

    epss_score: threat?.epss_score ?? null,
    kev_listed: threat?.kev_listed ?? false,
    cti_available: threat?.cti_available ?? false,

    asset_name: asset?.asset_name ?? "Unknown asset",
    asset_ip: asset?.asset_ip ?? null,
    internet_facing: asset?.internet_facing ?? false,
    asset_criticality: asset?.criticality ?? "unknown",
    data_sensitivity: asset?.data_sensitivity ?? "unknown",

    priority: assessment?.priority ?? "LOW",
    astra_score: assessment?.astra_score ?? 0,
    confidence: assessment?.confidence ?? 0,
    reasons: Array.isArray(assessment?.reasons)
      ? assessment.reasons
      : [],

    review_status: analystReview?.status ?? "pending",
    analyst_decision: analystReview?.decision ?? null,
    analyst_notes: analystReview?.notes ?? null,
    reviewed_at: analystReview?.reviewed_at ?? null,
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
  decision: "accept" | "modify" | "reject",
  notes?: string,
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
