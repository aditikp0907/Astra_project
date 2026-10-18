import { apiRequest } from "../lib/api"

/** A specific, step-by-step plan for one finding (app/remediation/playbook.py). */
export interface RemediationPlan {
  finding_id: string
  title: string
  where: string
  priority: string
  urgency: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
  deadline: string
  deadline_reason: string
  owner: string
  fix: string[]
  until_fixed: string[]
  verify: string[]
  watch_for: string[]
  basis: string[]
}

export interface RemediationProgramme {
  generated_on: string
  summary: { findings: number; immediate: number; this_week: number; this_month: number; this_quarter: number }
  waves: {
    urgency: string
    label: string
    window: string
    items: { finding_id: string; title: string; where: string; action: string; deadline: string; owner: string; verify: string }[]
  }[]
  crisis: {
    scenarios: {
      finding_id: string
      title: string
      where: string
      why: string
      detect: string[]
      contain: string[]
      evidence: string[]
    }[]
    roles: { role: string; does: string }[]
    timeline: { when: string; do: string }[]
    decision_rules: string[]
  }
}

export interface RemediationResponse {
  plans: Record<string, RemediationPlan>
  programme: RemediationProgramme
}

export function getRemediation(findingIds: string[], signal?: AbortSignal) {
  return apiRequest<RemediationResponse>("/api/remediation/plan", {
    method: "POST",
    body: JSON.stringify({ finding_ids: findingIds }),
    signal,
  })
}

export function getFindingRemediation(findingId: string, signal?: AbortSignal) {
  return apiRequest<RemediationPlan>(`/api/findings/${encodeURIComponent(findingId)}/remediation`, { signal })
}
