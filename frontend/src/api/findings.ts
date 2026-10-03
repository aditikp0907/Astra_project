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
  vulnerability: {
    cve_id: string | null
    cwe_id: string | null
    cvss_score: number | null
    cvss_vector: string | null
  }
  asset: {
    asset_name: string | null
    asset_ip: string | null
    criticality: string | null
    internet_facing: boolean | null
    data_sensitivity: string | null
  }
  threat: {
    epss_score: number | null
    kev_listed: boolean | null
    cti_available: boolean | null
  }
  assessment: {
    priority: "LOW" | "MEDIUM" | "HIGH" | null
    astra_score: number | null
    confidence: number | null
    reasons: string[]
  }
  analyst_review: {
    status: "pending" | "reviewed"
    decision: "accept" | "modify" | "reject" | null
    notes: string | null
    reviewed_at: string | null
  }
}

export interface FindingsResponse {
  count: number
  findings: Finding[]
}

const API_BASE_URL = "http://127.0.0.1:8000"

function toFinding(item: CanonicalFinding): Finding {
  return {
    finding_id: item.finding_id,
    title: item.title,
    description: item.description,
    cve_id: item.vulnerability.cve_id,
    cwe_id: item.vulnerability.cwe_id,
    cvss_score: item.vulnerability.cvss_score,
    epss_score: item.threat.epss_score,
    kev_listed: item.threat.kev_listed ?? false,
    cti_available: item.threat.cti_available ?? false,
    asset_name: item.asset.asset_name ?? "Unknown asset",
    asset_ip: item.asset.asset_ip,
    internet_facing: item.asset.internet_facing ?? false,
    asset_criticality: item.asset.criticality ?? "unknown",
    data_sensitivity: item.asset.data_sensitivity ?? "unknown",
    priority: item.assessment.priority ?? "LOW",
    astra_score: item.assessment.astra_score ?? 0,
    confidence: item.assessment.confidence ?? 0,
    reasons: item.assessment.reasons,
    review_status: item.analyst_review?.status ?? "pending",
    analyst_decision: item.analyst_review?.decision ?? null,
    analyst_notes: item.analyst_review?.notes ?? null,
    reviewed_at: item.analyst_review?.reviewed_at ?? null,
  }
}

export async function getFindings(): Promise<FindingsResponse> {
  const response = await fetch(`${API_BASE_URL}/api/findings`)

  if (!response.ok) {
    throw new Error(`ASTRA API error: ${response.status}`)
  }

  const data = await response.json()

  return {
    count: data.count,
    findings: data.findings.map(toFinding),
  }
}

export async function reviewFinding(
  findingId: string,
  decision: "accept" | "modify" | "reject",
  notes?: string,
): Promise<Finding> {
  const response = await fetch(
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

  if (!response.ok) {
    const errorData = await response.json().catch(() => null)

    throw new Error(
      errorData?.detail?.message ??
        `ASTRA review API error: ${response.status}`,
    )
  }

  const data = await response.json()

  return toFinding(data.finding)
}
