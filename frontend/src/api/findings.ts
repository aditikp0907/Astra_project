export interface Finding {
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
}

export interface FindingsResponse {
  count: number
  findings: Finding[]
}

const API_BASE_URL = "http://127.0.0.1:8000"

export async function getFindings(): Promise<FindingsResponse> {
  const response = await fetch(`${API_BASE_URL}/api/findings`)

  if (!response.ok) {
    throw new Error(`ASTRA API error: ${response.status}`)
  }

  return response.json()
}
