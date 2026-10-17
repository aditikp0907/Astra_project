import { API_ORIGIN } from "../lib/api";

const API_BASE = `${API_ORIGIN}/api`;

export interface Alert {
  id: number;
  finding_id: string;
  created_at: string;
  type: "newly_exploited" | "kev_confirmed" | "priority_raised" | "decision_stale";
  severity: "critical" | "warning";
  title: string;
  message: string;
  target: "finding" | "decision-center";
}

export interface AlertFeed {
  alerts: Alert[];
  latest_id: number;
}

export async function getAlerts(signal?: AbortSignal): Promise<AlertFeed> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}/alerts?limit=30`, { signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new Error("Unable to reach ASTRA for alerts.", { cause: err });
  }
  if (!response.ok) throw new Error(`Alerts returned HTTP ${response.status}`);
  return (await response.json()) as AlertFeed;
}
