import { API_ORIGIN } from "../lib/api";

const API_BASE = `${API_ORIGIN}/api`;

export type Verdict =
  | "accepted_while_exploited"
  | "exploited_after_decision"
  | "exploited"
  | "elevated_likelihood"
  | "unknown"
  | "no_known_exploitation"
  | "closed";

export interface AuditEntry {
  line: number;
  cve_id: string;
  asset: string | null;
  title: string | null;
  decision: string;
  decision_raw: string | null;
  decision_date: string | null;
  expiry_date: string | null;
  owner: string | null;
  reason: string | null;
  verdict: Verdict;
  kev_listed: boolean | null;
  kev_date_added: string | null;
  kev_vulnerability_name: string | null;
  kev_required_action: string | null;
  kev_due_date: string | null;
  past_cisa_due_date: boolean;
  known_ransomware_use: boolean | null;
  epss_score: number | null;
  epss_percentile: number | null;
  exposed_since: string | null;
  days_exposed: number | null;
  accepted_after_listing_days: number | null;
  expired: boolean;
}

export interface AuditSummary {
  total_entries: number;
  open_risks: number;
  closed: number;
  known_exploited: number;
  exploited_after_decision: number;
  accepted_while_exploited: number;
  ransomware_linked: number;
  past_cisa_due_date: number;
  elevated_likelihood: number;
  expired_decisions: number;
  unknown: number;
  epss_unavailable: number;
  longest_exposure_days: number | null;
  longest_exposure_cve: string | null;
  median_exposure_days: number | null;
  total_exposure_days: number;
}

export interface AuditResult {
  audited_on: string;
  summary: AuditSummary;
  entries: AuditEntry[];
  warnings: string[];
  source_errors: string[];
  sources: {
    kev: {
      name: string;
      url: string;
      available: boolean;
      catalog_version: string | null;
      date_released: string | null;
      retrieved_at: string | null;
    };
    epss: {
      name: string;
      url: string;
      available: boolean;
      score_date: string | null;
    };
  };
}

export interface ImportResult {
  imported: number;
  already_tracked: number;
  skipped: number;
  decisions_flagged: number;
  finding_ids: string[];
}

async function readError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    if (typeof body?.detail === "string") return body.detail;
    if (typeof body?.message === "string") return body.message;
  } catch {
    // Fall through to the generic message.
  }
  return `Request failed (${response.status})`;
}

async function send<T>(path: string, init: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, init);
  } catch {
    throw new Error(
      "Unable to connect to the ASTRA backend. Make sure it is running on port 8000.",
    );
  }
  if (!response.ok) throw new Error(await readError(response));
  return (await response.json()) as T;
}

export function auditRegister(file: File): Promise<AuditResult> {
  const body = new FormData();
  body.append("file", file);
  return send<AuditResult>("/audit/risk-register", { method: "POST", body });
}

export async function getSampleRegister(): Promise<File> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}/audit/sample-register`);
  } catch {
    throw new Error("Unable to connect to the ASTRA backend.");
  }
  if (!response.ok) throw new Error(await readError(response));
  const text = await response.text();
  return new File([text], "sample_risk_register.csv", { type: "text/csv" });
}

export function importEntries(entries: AuditEntry[]): Promise<ImportResult> {
  return send<ImportResult>("/audit/risk-register/import", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      entries: entries.map((entry) => ({
        cve_id: entry.cve_id,
        asset: entry.asset,
        title: entry.title ?? entry.kev_vulnerability_name,
        decision: entry.decision,
        decision_date: entry.decision_date,
        expiry_date: entry.expiry_date,
        reason: entry.reason,
      })),
    }),
  });
}
