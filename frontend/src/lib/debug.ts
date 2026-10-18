/**
 * Debug mode: timing for slow operations.
 *
 * Switched on from Engine Health (or by opening ASTRA with ?debug=1) and
 * remembered per browser. While on, the upload page shows how long each
 * step took, and every ASTRA API call made by this browser is timed.
 */

import { useEffect, useState } from "react";

const KEY = "astra-debug";
const CHANGED = "astra:debug-changed";
const MAX_REQUESTS = 60;

export interface RequestTiming {
  method: string;
  path: string;
  status: number | null;
  ms: number;
  at: string;
}

export interface TraceStep {
  step: string;
  at: number;
  seconds: number;
  depth: number;
  slow: boolean;
  meta?: Record<string, unknown>;
  error?: string;
}

export interface Trace {
  name: string;
  meta: Record<string, unknown>;
  started_at: string;
  seconds: number;
  slowest_step: string | null;
  steps: TraceStep[];
  truncated: boolean;
}

const requests: RequestTiming[] = [];

function read(): boolean {
  try {
    if (new URLSearchParams(window.location.search).get("debug") === "1") {
      localStorage.setItem(KEY, "1");
    }
    return localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

let enabled = read();

export function debugEnabled(): boolean {
  return enabled;
}

export function setDebug(on: boolean) {
  enabled = on;
  try {
    localStorage.setItem(KEY, on ? "1" : "0");
  } catch {
    // Storage blocked: lasts for this page only.
  }
  window.dispatchEvent(new Event(CHANGED));
}

export function onDebugChange(handler: () => void): () => void {
  window.addEventListener(CHANGED, handler);
  return () => window.removeEventListener(CHANGED, handler);
}

/** Re-render when debug mode is switched or a request is timed. */
export function useDebugMode(): boolean {
  const [on, setOn] = useState(enabled);
  useEffect(() => onDebugChange(() => setOn(enabled)), []);
  return on;
}

/** Called by the fetch wrapper for every ASTRA API call. */
export function recordRequest(method: string, url: string, status: number | null, ms: number) {
  if (!enabled) return;
  let path = url;
  try {
    const parsed = new URL(url, window.location.origin);
    path = parsed.pathname + parsed.search;
  } catch {
    // Keep the raw URL.
  }
  requests.unshift({ method, path, status, ms: Math.round(ms), at: new Date().toISOString() });
  requests.length = Math.min(requests.length, MAX_REQUESTS);
  window.dispatchEvent(new Event(CHANGED));
}

export function recentRequests(): RequestTiming[] {
  return [...requests];
}

/** Seconds shown with sensible precision. */
export function formatSeconds(seconds: number): string {
  if (seconds < 0.001) return "<1 ms";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  return `${seconds.toFixed(seconds < 10 ? 2 : 1)} s`;
}
