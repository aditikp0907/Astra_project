import { useEffect, useState } from "react";
import { useAsyncData } from "../hooks/useAsyncData";
import { Bug, ChevronDown, Clock, Gauge, Globe, RefreshCw } from "lucide-react";

import { API_ORIGIN } from "../lib/api";
import { formatSeconds, onDebugChange, recentRequests, setDebug, useDebugMode } from "../lib/debug";
import type { RequestTiming, Trace } from "../lib/debug";

/**
 * One timed operation as a waterfall: each step's bar starts where the step
 * started and is as long as the step took. Slow steps are amber.
 */
export function TraceView({ trace, open = false }: { trace: Trace; open?: boolean }) {
  const total = Math.max(trace.seconds, 0.001);
  const slowCount = trace.steps.filter((s) => s.slow).length;

  return (
    <details open={open} className="group">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-4 gap-y-1 px-6 py-3 text-xs">
        <ChevronDown size={13} className="text-slate-500 transition group-open:rotate-180" />
        <span className="font-medium text-slate-200">{trace.name}</span>
        {typeof trace.meta?.file === "string" && <span className="text-slate-500">{trace.meta.file}</span>}
        <span className={`font-mono ${slowCount ? "text-amber-300" : "text-emerald-300"}`}>
          {formatSeconds(trace.seconds)}
        </span>
        {trace.slowest_step && (
          <span className="text-slate-500">
            slowest: <span className="text-slate-300">{trace.slowest_step}</span>
          </span>
        )}
        <span className="ml-auto text-[10.5px] text-slate-600">
          {new Date(trace.started_at).toLocaleTimeString()}
        </span>
      </summary>

      <div className="space-y-1 px-6 pb-4">
        {trace.steps.length === 0 && <div className="text-[11px] text-slate-600">No steps recorded.</div>}
        {trace.steps.map((s, index) => {
          const left = Math.min(100, (s.at / total) * 100);
          const width = Math.max(0.6, Math.min(100 - left, (s.seconds / total) * 100));
          return (
            <div
              key={index}
              className="grid grid-cols-[minmax(0,1fr)_72px] items-center gap-3 text-[11px] sm:grid-cols-[minmax(0,260px)_1fr_72px]"
            >
              <span
                className={`truncate ${s.depth > 1 ? "text-slate-500" : "text-slate-300"} ${s.error ? "text-red-300" : ""}`}
                style={{ paddingLeft: `${(s.depth - 1) * 12}px` }}
                title={[s.step, s.meta ? JSON.stringify(s.meta) : "", s.error ? `failed: ${s.error}` : ""]
                  .filter(Boolean)
                  .join("  ")}
              >
                {s.step}
                {s.error && " (failed)"}
              </span>
              <div className="relative hidden h-2 rounded bg-slate-800/60 sm:block">
                <div
                  className={`absolute top-0 h-2 rounded ${s.slow ? "bg-amber-400/80" : s.depth > 1 ? "bg-cyan-400/40" : "bg-cyan-400/80"}`}
                  style={{ left: `${left}%`, width: `${width}%` }}
                />
              </div>
              <span className={`text-right font-mono ${s.slow ? "text-amber-300" : "text-slate-500"}`}>
                {formatSeconds(s.seconds)}
              </span>
            </div>
          );
        })}
        {trace.truncated && (
          <div className="pt-1 text-[10.5px] text-slate-600">Only the first steps were kept for this operation.</div>
        )}
      </div>
    </details>
  );
}

/** Timing panel shown under upload results while debug mode is on. */
export function UploadTimings({ trace }: { trace?: Trace | null }) {
  const on = useDebugMode();
  if (!on || !trace) return null;
  return (
    <section className="mt-6 rounded-xl border border-amber-400/15 bg-surface">
      <div className="flex items-center gap-2 border-b border-slate-800 px-6 py-3 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-amber-300">
        <Bug size={13} />
        Debug mode: where the time went
      </div>
      <TraceView trace={trace} open />
    </section>
  );
}

interface DebugSnapshot {
  slow_step_seconds: number;
  startup: Array<{ step: string; seconds: number; slow: boolean }>;
  startup_seconds: number;
  recent: Trace[];
}

/** Engine Health section: the debug switch, start-up, recent operations and browser API calls. */
export function DebugPanel() {
  const on = useDebugMode();
  const [requests, setRequests] = useState<RequestTiming[]>(recentRequests());
  const {
    data,
    error,
    loading,
    reload: load,
  } = useAsyncData<DebugSnapshot | null>(
    async (signal) => {
      if (!on) return null;
      const response = await fetch(`${API_ORIGIN}/api/debug/timings`, { signal });
      if (!response.ok) throw new Error(`Timings endpoint returned HTTP ${response.status}`);
      return response.json();
    },
    [on],
    "Unable to load timings.",
  );
  const snapshot = on ? data : null;

  useEffect(() => onDebugChange(() => setRequests(recentRequests())), []);

  return (
    <section className="mt-6 rounded-xl border border-slate-800 bg-surface">
      <div className="flex flex-col gap-4 border-b border-slate-800 px-6 py-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-amber-300/90">
            <Bug size={13} />
            Debug mode
          </div>
          <h2 className="mt-2 text-lg font-medium text-white">Find what is slow</h2>
          <p className="mt-1 max-w-2xl text-xs leading-5 text-slate-500">
            Times every step: server start-up, reading the PDF and OCR, finding the findings, each NVD, EPSS and KEV
            lookup, scoring and saving. Steps slower than{" "}
            {snapshot ? formatSeconds(snapshot.slow_step_seconds) : "3 s"} are shown in amber. Turning it on only
            changes what you see; scores are not affected.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {on && (
            <button
              onClick={() => void load()}
              disabled={loading}
              className="flex items-center gap-2 rounded-lg border border-slate-800 px-3 py-2 text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400 hover:text-cyan-300 disabled:opacity-50"
            >
              <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
              Refresh
            </button>
          )}
          <button
            role="switch"
            aria-checked={on}
            onClick={() => setDebug(!on)}
            className={`relative h-6 w-11 rounded-full border transition ${on ? "border-amber-400/40 bg-amber-400/30" : "border-slate-700 bg-slate-800"}`}
          >
            <span
              className={`absolute top-0.5 h-4 w-4 rounded-full transition-all ${on ? "left-6 bg-amber-300" : "left-0.5 bg-slate-500"}`}
            />
            <span className="sr-only">Debug mode</span>
          </button>
        </div>
      </div>

      {!on ? (
        <div className="px-6 py-5 text-xs text-slate-600">
          Off. Switch it on, then upload a report: the results page will show how long each step took.
        </div>
      ) : (
        <div className="divide-y divide-slate-800">
          {error && <div className="px-6 py-3 text-xs text-red-300">{error}</div>}

          {snapshot && (
            <div className="px-6 py-4">
              <SubHeading icon={<Gauge size={12} />} label="Server start-up" value={formatSeconds(snapshot.startup_seconds)} />
              <div className="mt-2 grid gap-1 sm:grid-cols-2">
                {snapshot.startup.map((s) => (
                  <div key={s.step} className="flex justify-between gap-3 text-[11px]">
                    <span className="text-slate-400">{s.step}</span>
                    <span className={`font-mono ${s.slow ? "text-amber-300" : "text-slate-500"}`}>
                      {formatSeconds(s.seconds)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {snapshot && (
            <div>
              <div className="px-6 pt-4">
                <SubHeading icon={<Clock size={12} />} label="Recent operations" value={String(snapshot.recent.length)} />
              </div>
              {snapshot.recent.length === 0 ? (
                <div className="px-6 py-3 text-[11px] text-slate-600">
                  Nothing timed since the server started. Upload a report or refresh intelligence.
                </div>
              ) : (
                <div className="mt-1 divide-y divide-slate-800/60">
                  {snapshot.recent.slice(0, 15).map((trace, index) => (
                    <TraceView key={`${trace.started_at}-${index}`} trace={trace} open={index === 0} />
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="px-6 py-4">
            <SubHeading icon={<Globe size={12} />} label="This browser's API calls" value={String(requests.length)} />
            {requests.length === 0 ? (
              <div className="mt-2 text-[11px] text-slate-600">
                Calls are timed from the moment debug mode is on. Open any page to see them here.
              </div>
            ) : (
              <div className="mt-2 max-h-64 space-y-1 overflow-auto">
                {requests.map((r, index) => (
                  <div key={index} className="grid grid-cols-[52px_minmax(0,1fr)_44px_64px] gap-2 text-[11px]">
                    <span className="font-mono text-slate-500">{r.method}</span>
                    <span className="truncate font-mono text-slate-400" title={r.path}>
                      {r.path}
                    </span>
                    <span className={`font-mono ${r.status && r.status < 400 ? "text-slate-500" : "text-red-300"}`}>
                      {r.status ?? "fail"}
                    </span>
                    <span className={`text-right font-mono ${r.ms >= 3000 ? "text-amber-300" : "text-slate-500"}`}>
                      {formatSeconds(r.ms / 1000)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

function SubHeading({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.16em] text-slate-500">
      {icon}
      {label}
      <span className="font-mono normal-case tracking-normal text-slate-300">{value}</span>
    </div>
  );
}
