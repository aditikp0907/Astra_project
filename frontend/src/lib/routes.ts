/**
 * Every ASTRA page, in workflow order. The sidebar, command palette,
 * breadcrumbs and guide all read this list, so they never disagree.
 */
export type Page =
  | "dashboard"
  | "add-finding"
  | "risk-audit"
  | "findings"
  | "software"
  | "assets"
  | "threat-intelligence"
  | "analysis"
  | "decision-center"
  | "decision-lab"
  | "risk-operations"
  | "fix-tracker"
  | "evidence"
  | "reports"
  | "engine-health"
  | "users";

export type Stage = "overview" | "ingest" | "understand" | "decide" | "act" | "system";

export interface PageInfo {
  page: Page;
  title: string;
  stage: Stage;
  /** One line for the command palette. */
  hint: string;
  keywords?: string;
  /** Shown only to admins of a deployment with sign-in. */
  adminOnly?: boolean;
}

export const STAGES: { stage: Stage; label: string; step?: number }[] = [
  { stage: "overview", label: "Overview" },
  { stage: "ingest", label: "Bring in", step: 1 },
  { stage: "understand", label: "Understand", step: 2 },
  { stage: "decide", label: "Decide", step: 3 },
  { stage: "act", label: "Act", step: 4 },
  { stage: "system", label: "System" },
];

export const PAGES: PageInfo[] = [
  { page: "dashboard", title: "Command Center", stage: "overview", hint: "Risk posture and what needs you now", keywords: "home overview dashboard" },
  { page: "add-finding", title: "Add Findings", stage: "ingest", hint: "Upload a VAPT report or enter a finding", keywords: "upload pdf vapt new create intake import" },
  { page: "risk-audit", title: "Risk Register Audit", stage: "ingest", hint: "Check accepted risks against CISA KEV", keywords: "csv register exceptions accepted audit" },
  { page: "findings", title: "Findings", stage: "understand", hint: "Every finding, prioritised and explained", keywords: "list vulnerabilities cve" },
  { page: "software", title: "Software Journey", stage: "understand", hint: "Vulnerabilities across versions, builds and SDLC stages", keywords: "sdlc version build release product feature segment traceability journey forecast regression" },
  { page: "assets", title: "Asset Inventory", stage: "understand", hint: "Exposure and business context per asset", keywords: "inventory context criticality exposure servers" },
  { page: "threat-intelligence", title: "Threat Intelligence", stage: "understand", hint: "EPSS, KEV and the automatic refresh", keywords: "epss kev nvd refresh feeds" },
  { page: "analysis", title: "Analysis", stage: "understand", hint: "Risk matrix: severity against context", keywords: "matrix chart heatmap" },
  { page: "decision-center", title: "Decision Center", stage: "decide", hint: "Ranked queue and decision integrity", keywords: "stale decisions governance queue" },
  { page: "decision-lab", title: "Decision Lab", stage: "decide", hint: "What-if analysis and risk acceptance", keywords: "accept defer what if simulate" },
  { page: "risk-operations", title: "Risk Operations", stage: "act", hint: "Remediation actions, SLAs, attack paths", keywords: "remediation sla actions owner" },
  { page: "fix-tracker", title: "Fix Tracker", stage: "act", hint: "Tasks per team, ticket and calendar export, re-test check", keywords: "jira tickets tasks owner team export csv calendar ics retest re-test verify fixed progress" },
  { page: "evidence", title: "Audit Evidence", stage: "act", hint: "Compliance evidence pack for auditors", keywords: "audit auditor compliance evidence iso 27001 pci dss sebi cscrf rbi cert-in zip proof closure" },
  { page: "reports", title: "Reports", stage: "act", hint: "Export the remediation plan", keywords: "export print pdf report" },
  { page: "engine-health", title: "Engine Health", stage: "system", hint: "Backend, database and refresh status", keywords: "health status system" },
  { page: "users", title: "Users", stage: "system", hint: "Who can sign in, and what they can do", keywords: "accounts login sign in roles admin password", adminOnly: true },
];

/** The pages a user may see: admin-only pages need an admin account. */
export function visiblePages(role: string | null | undefined): PageInfo[] {
  return PAGES.filter((info) => !info.adminOnly || role === "admin");
}

export const PAGE_INFO = Object.fromEntries(PAGES.map((info) => [info.page, info])) as Record<
  Page,
  PageInfo
>;

export interface Route {
  page: Page;
  /** Open investigation, on the findings page. */
  findingId: string | null;
  /** Optional view filter, e.g. findings?view=review. */
  view: string | null;
}

const DEFAULT_ROUTE: Route = { page: "dashboard", findingId: null, view: null };

export function parseHash(hash: string): Route {
  const [path, query = ""] = hash.replace(/^#\/?/, "").split("?");
  const [page, id] = path.split("/");
  if (!page || !(page in PAGE_INFO)) return DEFAULT_ROUTE;
  const view = new URLSearchParams(query).get("view");
  return {
    page: page as Page,
    findingId: id ? decodeURIComponent(id) : null,
    view,
  };
}

export function toHash(route: Partial<Route> & { page: Page }): string {
  let hash = `#/${route.page}`;
  if (route.findingId) hash += `/${encodeURIComponent(route.findingId)}`;
  if (route.view) hash += `?view=${encodeURIComponent(route.view)}`;
  return hash;
}
