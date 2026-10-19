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
  ssvc: SsvcDecision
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
  strategy: DecisionStrategy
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

/** The decision plan: actions in order, attack chains, questions (app/remediation/strategy.py). */
export interface DecisionStrategy {
  summary: { findings: number; actions: number; total_risk: number; risk_after_first_three: number; chains: number; questions: number }
  actions: {
    key: string
    order: number
    title: string
    theme: string
    urgency: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    deadline: string
    effort: "S" | "M" | "L"
    effort_label: string
    risk: number
    risk_percent: number
    residual_percent: number
    why_now: string
    breaks_chains: string[]
    hosts: string[]
    more_hosts: number
    findings: { finding_id: string; title: string; urgency: string; score: number }[]
    steps: string[]
    verify: string[]
    owner: string
  }[]
  chains: {
    name: string
    where: string
    story: string
    steps: { label: string; findings: { finding_id: string; title: string }[] }[]
    break_at: string
    break_ids: string[]
    break_advice: string
  }[]
  verify_first: {
    questions: { question: string; host: string; fact: string; if_yes: string; if_no: string; affects: number; risk: number; how: string }[]
    confirm: { finding_id: string; title: string; why: string; how: string }[]
  }
  adds: {
    moved: { finding_id: string; title: string; report: string; astra: string; reason: string }[]
    added: { cwe: number; cve: number; epss: number; kev: number; attack: number; fixed_version: number }
  }
  ssvc: SsvcSummary
  evaluation: OrderEvaluation | null
}

/** CISA SSVC decision for one finding (app/remediation/ssvc.py). */
export interface SsvcDecision {
  decision: "Act" | "Attend" | "Track*" | "Track"
  meaning: string
  inputs: { key: string; label: string; value: string; why: string; assumed: boolean }[]
  assumed: string[]
  stable: boolean
  range: string[]
  flips: { input: string; label: string; if_value: string; decision: string; text: string }[]
}

export interface SsvcSummary {
  counts: Record<"Act" | "Attend" | "Track*" | "Track", number>
  unstable: { finding_id: string; title: string; decision: string; range: string[]; flip: string; count: number }[]
  unstable_count: number
  disagree: { finding_id: string; title: string; astra: string; ssvc: string; count: number }[]
  disagree_count: number
}

export interface OrderEvaluation {
  orders: { name: string; open_risk_percent: number; removed_in_first_quarter: number }[]
  astra_vs_best_baseline: number
  baseline: string
  note: string
}
