import { apiRequest } from "../lib/api"

/** One row of the upload register. */
export interface UploadRecord {
  document_id: string
  filename: string
  sha256: string
  size_bytes: number
  organisation: string | null
  engagement: string | null
  uploaded_by: string | null
  assessor: string | null
  test_date: string | null
  notes: string | null
  uploaded_at: string
  page_count: number | null
  ocr_pages: number | null
  extraction_method: string | null
  findings_found: number | null
  findings_new: number | null
  findings_updated: number | null
  status: "processing" | "completed" | "failed"
}

export interface OrganisationSummary {
  organisation: string
  uploads: number
  findings: number
  last_upload: string
}

export function getUploads(organisation?: string, signal?: AbortSignal) {
  const query = organisation ? `?organisation=${encodeURIComponent(organisation)}` : ""
  return apiRequest<{ uploads: UploadRecord[] }>(`/api/uploads${query}`, { signal })
}

export function getOrganisations(signal?: AbortSignal) {
  return apiRequest<{ organisations: OrganisationSummary[] }>("/api/organisations", { signal })
}
