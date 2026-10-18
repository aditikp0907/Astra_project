import { apiRequest } from "../lib/api"

/** Software journey: products, versions/builds, features and finding traces. */

export type SdlcStage = "requirements" | "design" | "development" | "testing" | "staging" | "production"

export const SDLC_STAGES: { stage: SdlcStage; label: string }[] = [
  { stage: "requirements", label: "Requirements" },
  { stage: "design", label: "Design" },
  { stage: "development", label: "Development" },
  { stage: "testing", label: "Testing / QA" },
  { stage: "staging", label: "Staging / UAT" },
  { stage: "production", label: "Production" },
]

export const VERSION_STATUSES = ["planned", "in development", "in testing", "released", "retired"] as const

export function stageLabel(stage: string | null | undefined): string {
  return SDLC_STAGES.find((item) => item.stage === stage)?.label ?? "Stage not set"
}

export interface Product {
  product_id: string
  name: string
  organisation: string | null
  description: string | null
  created_at: string
  version_count?: number
  latest_version?: { version: string; build: string | null; stage: string | null } | null
  traced_findings?: number
}

export interface ProductVersion {
  version_id: string
  product_id: string
  version: string
  build: string | null
  stage: SdlcStage | null
  status: string | null
  released_at: string | null
  notes: string | null
  seq_no: number
  created_at: string
  // Journey figures
  tested?: boolean
  open?: number
  risk?: number
  by_priority?: Record<"HIGH" | "MEDIUM" | "LOW", number>
  introduced?: number
  fixed?: number
  new?: number
  gone?: number
}

export interface Feature {
  feature_id: string
  product_id: string
  name: string
  segment: string | null
  introduced_version_id: string | null
  notes: string | null
  findings?: number
  open?: number
  risk?: number
}

export interface TracedFinding {
  finding_id: string
  product_id: string
  feature_id: string | null
  introduced_version_id: string | null
  found_version_id: string | null
  found_stage: SdlcStage | null
  fixed_version_id: string | null
  fix_confirmed: boolean
  reopened: boolean
  cause: string | null
  updated_by: string | null
  updated_at: string
  title: string | null
  astra_score: number | null
  priority: "HIGH" | "MEDIUM" | "LOW"
  status: string
  closed: boolean
  cve_id: string | null
  cwe_id: string | null
  asset_ip: string | null
  hostname: string | null
  /** version_id -> "present" | "absent" */
  states: Record<string, "present" | "absent">
}

export interface Journey {
  product: Product
  versions: ProductVersion[]
  features: Feature[]
  segments: { segment: string; findings: number; open: number; risk: number }[]
  findings: TracedFinding[]
  open_finding_ids: string[]
  funnel: { stage: SdlcStage; label: string; count: number }[]
  shift_left_percent: number | null
  forecast: {
    based_on: string | null
    open_now: number
    risk_now: number
    suggested_fix_ids: string[]
    risk_if_suggested_fixed: number
  }
}

export interface Trace {
  finding_id: string
  product_id: string
  feature_id: string | null
  introduced_version_id: string | null
  found_version_id: string | null
  found_stage: SdlcStage | null
  fixed_version_id: string | null
  fix_confirmed: boolean
  reopened: boolean
  cause: string | null
  updated_by: string | null
  updated_at: string
  seen_in: { version_id: string; version: string; build: string | null; stage: string | null; state: string }[]
}

/** What an upload for a product version found compared with the previous version. */
export interface VersionComparison {
  product: Product
  version: ProductVersion
  previous_version: ProductVersion | null
  new: { finding_id: string; title: string | null }[]
  still_open: { finding_id: string; title: string | null }[]
  likely_fixed: { finding_id: string; title: string | null }[]
  reopened: { finding_id: string; title: string | null }[]
}

export function versionLabel(version: Pick<ProductVersion, "version" | "build"> | null | undefined): string {
  if (!version) return "—"
  return version.build ? `${version.version} (build ${version.build})` : version.version
}

export function listProducts(signal?: AbortSignal) {
  return apiRequest<{ products: Product[] }>("/api/products", { signal })
}

export function createProduct(body: { name: string; organisation?: string | null; description?: string | null }) {
  return apiRequest<Product>("/api/products", { method: "POST", body: JSON.stringify(body) })
}

export function getJourney(productId: string, signal?: AbortSignal) {
  return apiRequest<Journey>(`/api/products/${encodeURIComponent(productId)}/journey`, { signal })
}

export function addVersion(
  productId: string,
  body: { version: string; build?: string | null; stage?: string | null; status?: string | null; notes?: string | null },
) {
  return apiRequest<ProductVersion>(`/api/products/${encodeURIComponent(productId)}/versions`, {
    method: "POST",
    body: JSON.stringify(body),
  })
}

export function updateVersion(versionId: string, body: Partial<Pick<ProductVersion, "stage" | "status" | "build" | "notes">>) {
  return apiRequest<ProductVersion>(`/api/versions/${encodeURIComponent(versionId)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  })
}

export function addFeature(
  productId: string,
  body: { name: string; segment?: string | null; introduced_version_id?: string | null; notes?: string | null },
) {
  return apiRequest<Feature>(`/api/products/${encodeURIComponent(productId)}/features`, {
    method: "POST",
    body: JSON.stringify(body),
  })
}

export function getTrace(findingId: string, signal?: AbortSignal) {
  return apiRequest<{ trace: Trace | null }>(`/api/findings/${encodeURIComponent(findingId)}/trace`, { signal })
}

export function saveTrace(
  findingId: string,
  body: Partial<Omit<Trace, "finding_id" | "seen_in" | "updated_at" | "updated_by">> & { product_id: string },
) {
  return apiRequest<{ trace: Trace }>(`/api/findings/${encodeURIComponent(findingId)}/trace`, {
    method: "PUT",
    body: JSON.stringify(body),
  })
}

/** Optional upload fields: the product version a report tested. */
export interface SoftwareDetails {
  product: string
  product_version: string
  build: string
  sdlc_stage: string
}

export const EMPTY_SOFTWARE: SoftwareDetails = { product: "", product_version: "", build: "", sdlc_stage: "" }

/** Both or neither: a version without a product (or the reverse) cannot be traced. */
export function softwareProblem(software: SoftwareDetails): string | null {
  const product = software.product.trim()
  const version = software.product_version.trim()
  if (product && !version) return "Add the version of this product, or clear the product."
  if (version && !product) return "Add the product this version belongs to, or clear the version."
  return null
}
