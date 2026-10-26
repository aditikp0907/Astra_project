import { apiRequest } from "../lib/api"

/** Compliance evidence pack: summary and ZIP download. */

export interface EvidenceSummary {
  findings: number
  closed: number
  open: number
  overdue: number
  closed_on_time_percent: number | null
  verified_by_retest: number
  exploited_in_the_wild: number
  risk_acceptances: number
  reports: number
  median_days_to_close: Record<string, number>
}

export interface FrameworkRow {
  framework: string
  control: string
  evidence: string
}

export interface OverdueRow {
  finding_id: string
  title: string
  host: string
  astra_priority: string
  deadline: string
}

export interface EvidenceOverview {
  organisation: string | null
  as_of: string
  summary: EvidenceSummary
  frameworks: FrameworkRow[]
  overdue: OverdueRow[]
}

export function getEvidenceSummary(organisation: string | null, signal?: AbortSignal) {
  return apiRequest<EvidenceOverview>("/api/compliance/summary", {
    method: "POST",
    body: JSON.stringify({ organisation }),
    signal,
  })
}

export async function downloadEvidencePack(organisation: string | null) {
  const file = await apiRequest<{ filename: string; media_type: string; content_base64: string }>(
    "/api/compliance/evidence-pack",
    { method: "POST", body: JSON.stringify({ organisation }) },
  )
  const bytes = Uint8Array.from(atob(file.content_base64), (c) => c.charCodeAt(0))
  const url = URL.createObjectURL(new Blob([bytes], { type: file.media_type }))
  const link = document.createElement("a")
  link.href = url
  link.download = file.filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
