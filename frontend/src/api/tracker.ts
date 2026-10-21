import { apiRequest } from "../lib/api"

/** Fix Tracker: the plan as work packages per owner, exports, and the re-test check. */

export interface TrackerFindingRef {
  finding_id: string
  title: string
  urgency: string
  score: number
}

export interface TrackerAction {
  key: string
  order: number
  title: string
  theme: string
  urgency: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
  deadline: string
  effort: "S" | "M" | "L"
  effort_label: string
  risk_percent: number
  residual_percent: number
  breaks_chains: string[]
  hosts: string[]
  more_hosts: number
  findings: TrackerFindingRef[]
  steps: string[]
  verify: string[]
  why_now: string
  owner: string
  owner_from_inventory: boolean
}

export interface WorkPackage {
  owner: string
  from_inventory: boolean
  actions: TrackerAction[]
  findings: number
  risk_percent: number
  next_deadline: string
}

export interface TrackerUpload {
  document_id: string
  filename: string
  organisation: string | null
  engagement: string | null
  uploaded_at: string
  test_date: string | null
}

export interface TrackerProgress {
  findings: number
  open: number
  in_progress: number
  fixed: number
  false_positive: number
  fixed_percent: number
  risk_removed_percent: number
}

export interface WorkPackages {
  upload: TrackerUpload | null
  progress: TrackerProgress
  summary: { findings: number; actions: number; risk_after_first_three: number }
  packages: WorkPackage[]
  overdue: number
}

export interface RetestRow {
  finding_id: string
  title: string
  host: string | null
  priority: string | null
  score: number | null
  status: string
}

export interface RetestComparison {
  original: TrackerUpload
  retest: TrackerUpload
  counts: { still_open: number; fixed: number; not_found: number; new: number }
  fix_rate_percent: number
  likely_fix_rate_percent: number
  warnings: string[]
  still_open: RetestRow[]
  fixed: RetestRow[]
  not_found: RetestRow[]
  new: RetestRow[]
}

export function getWorkPackages(documentId: string | null, signal?: AbortSignal) {
  return apiRequest<WorkPackages>("/api/tracker/packages", {
    method: "POST",
    body: JSON.stringify({ document_id: documentId }),
    signal,
  })
}

/** Download the tasks (CSV) or the deadlines (.ics) as a file. */
export async function downloadExport(documentId: string | null, format: "csv" | "ics") {
  const file = await apiRequest<{ filename: string; media_type: string; content: string }>("/api/tracker/export", {
    method: "POST",
    body: JSON.stringify({ document_id: documentId, format }),
  })
  const url = URL.createObjectURL(new Blob([file.content], { type: `${file.media_type};charset=utf-8` }))
  const link = document.createElement("a")
  link.href = url
  link.download = file.filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function compareRetest(originalId: string, retestId: string) {
  return apiRequest<RetestComparison>("/api/tracker/retest", {
    method: "POST",
    body: JSON.stringify({ original_id: originalId, retest_id: retestId }),
  })
}

export function applyRetest(originalId: string, retestId: string, includeNotFound: boolean) {
  return apiRequest<{ closed: string[]; reopened: string[]; comparison: RetestComparison }>("/api/tracker/retest/apply", {
    method: "POST",
    body: JSON.stringify({ original_id: originalId, retest_id: retestId, include_not_found: includeNotFound }),
  })
}
