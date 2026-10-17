import { API_ORIGIN } from "../lib/api";

const API_BASE = `${API_ORIGIN}/api`;

export interface AttackPath {
  id: number;
  finding_id: string;
  path_name: string;
  source_asset: string | null;
  target_asset: string | null;
  attack_stage: string | null;
  technique_id: string | null;
  technique_name: string | null;
  relationship: string | null;
  evidence: string | null;
  confidence: number;
  created_at: string;
  updated_at: string;
}

export interface RemediationAction {
  id: number;
  finding_id: string;
  action_title: string;
  action_description: string | null;
  remediation_type: string | null;
  owner: string | null;
  status: string;
  priority: string;
  notes: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface SLARecord {
  id: number;
  finding_id: string;
  priority: string;
  sla_days: number;
  due_date: string;
  status: string;
  completed_at: string | null;
  overdue: number;
  created_at: string;
  updated_at: string;
}

async function request<T>(
  path: string,
  options?: RequestInit,
): Promise<T> {
  let response: Response;

  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: {
        "Content-Type": "application/json",
        ...(options?.headers || {}),
      },
      ...options,
    });
  } catch {
    throw new Error(
      "Unable to connect to the ASTRA backend. Make sure FastAPI is running on port 8000.",
    );
  }

  if (!response.ok) {
    let message = `Request failed (${response.status})`;

    try {
      const body = await response.json();

      if (typeof body?.detail === "string") {
        message = body.detail;
      } else if (typeof body?.message === "string") {
        message = body.message;
      }
    } catch {
      // Keep generic HTTP error.
    }

    throw new Error(message);
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new Error("ASTRA returned an invalid response.");
  }
}

export async function getAttackPaths(
  findingId: string,
): Promise<AttackPath[]> {
  const data = await request<AttackPath[]>(
    `/attack-paths/${encodeURIComponent(findingId)}`,
  );

  if (!Array.isArray(data)) {
    throw new Error("Invalid attack path response.");
  }

  return data;
}

export async function createAttackPath(payload: {
  finding_id: string;
  path_name: string;
  source_asset?: string;
  target_asset?: string;
  attack_stage?: string;
  technique_id?: string;
  technique_name?: string;
  relationship?: string;
  evidence?: string;
  confidence?: number;
}): Promise<AttackPath> {
  return request<AttackPath>("/attack-paths", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteAttackPath(
  pathId: number,
): Promise<void> {
  await request(`/attack-paths/${pathId}`, {
    method: "DELETE",
  });
}

export async function getRemediationActions(
  findingId: string,
): Promise<RemediationAction[]> {
  const data = await request<RemediationAction[]>(
    `/remediation-actions/${encodeURIComponent(findingId)}`,
  );

  if (!Array.isArray(data)) {
    throw new Error("Invalid remediation response.");
  }

  return data;
}

export async function createRemediationAction(payload: {
  finding_id: string;
  action_title: string;
  action_description?: string;
  remediation_type?: string;
  owner?: string;
  priority?: string;
  notes?: string;
}): Promise<RemediationAction> {
  return request<RemediationAction>("/remediation-actions", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateRemediationAction(
  actionId: number,
  payload: {
    status: string;
    owner?: string;
    notes?: string;
  },
): Promise<RemediationAction> {
  return request<RemediationAction>(
    `/remediation-actions/${actionId}`,
    {
      method: "PATCH",
      body: JSON.stringify(payload),
    },
  );
}

export async function getSLA(
  findingId: string,
): Promise<SLARecord | null> {
  const response = await fetch(
    `${API_BASE}/sla/${encodeURIComponent(findingId)}`,
  );

  if (response.status === 404) {
    return null;
  }

  if (!response.ok) {
    throw new Error(`Unable to load SLA (${response.status}).`);
  }

  return (await response.json()) as SLARecord | null;
}

export async function createOrUpdateSLA(payload: {
  finding_id: string;
  priority: string;
  sla_days: number;
  due_date?: string;
}): Promise<SLARecord> {
  return request<SLARecord>("/sla", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function completeSLA(
  findingId: string,
): Promise<SLARecord> {
  return request<SLARecord>(
    `/sla/${encodeURIComponent(findingId)}`,
    {
      method: "PATCH",
      body: JSON.stringify({
        status: "completed",
        overdue: false,
      }),
    },
  );
}

export interface RefreshResult {
  checked: number;
  skipped_no_cve: number;
  changed: number;
  failed: number;
  stale_decisions?: number;
  decisions_flagged?: number;
}

export interface RefreshStatus {
  running: boolean;
  last_started: string | null;
  last_finished: string | null;
  last_result: RefreshResult | null;
  schedule_hours: number;
}

export async function getRefreshStatus(): Promise<RefreshStatus> {
  return request<RefreshStatus>("/intelligence/status");
}

export async function startRefresh(): Promise<{ status: string }> {
  return request<{ status: string }>("/intelligence/refresh", {
    method: "POST",
  });
}
