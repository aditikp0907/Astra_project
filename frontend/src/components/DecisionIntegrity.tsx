import { useState } from "react";
import { AlertTriangle, CheckCircle2, Scale, ShieldCheck } from "lucide-react";
import { useAsyncData } from "../hooks/useAsyncData";
import { API_ORIGIN } from "../lib/api";

const API = API_ORIGIN;

interface Evidence {
  priority?: string | null;
  astra_score?: number | null;
  kev_listed?: boolean | null;
  epss_score?: number | null;
}

interface DecisionStatus {
  finding_id: string;
  title: string | null;
  cve_id: string | null;
  decision: string;
  decision_reason: string;
  decided_at: string;
  expiry_date: string | null;
  status: "valid" | "stale";
  explanation: string[];
  evidence_at_decision: Evidence;
  evidence_now: Evidence;
}

interface DecisionsResponse {
  count: number;
  stale: number;
  decisions: DecisionStatus[];
}

function formatDate(value: string | null): string {
  if (!value) return "No expiry";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString();
}

function priorityLabel(evidence: Evidence): string {
  return evidence.priority ?? "Unknown";
}

/**
 * Accepted and deferred risk decisions, with whether the evidence they were
 * made on still holds. Staleness is decided by the backend
 * (app/governance/decision_integrity.py); this component only displays it.
 */
export default function DecisionIntegrity({
  onFlagged,
}: {
  onFlagged?: () => void;
}) {
  const [checking, setChecking] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const { data, error, loading, reload } = useAsyncData<DecisionsResponse>(
    async (signal) => {
      const response = await fetch(`${API}/api/governance/decisions`, {
        signal,
      });
      if (!response.ok) {
        throw new Error(`Decision API returned HTTP ${response.status}`);
      }
      return response.json();
    },
    [],
    "Unable to load risk decisions.",
  );

  async function flagStale() {
    setChecking(true);
    setActionError(null);
    try {
      const response = await fetch(`${API}/api/governance/decisions/review`, {
        method: "POST",
      });
      if (!response.ok) {
        throw new Error(`Review API returned HTTP ${response.status}`);
      }
      reload();
      onFlagged?.();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Review failed.");
    } finally {
      setChecking(false);
    }
  }

  const decisions = data?.decisions ?? [];
  const stale = data?.stale ?? 0;
  const shownError = actionError ?? error;

  return (
    <section className="mt-6 rounded-xl border border-slate-800 bg-surface">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 px-6 py-5">
        <div>
          <div className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
            Decision integrity
          </div>
          <h2 className="mt-2 text-lg font-medium text-white">
            Are accepted risks still valid?
          </h2>
          <p className="mt-1 max-w-2xl text-xs leading-5 text-slate-600">
            Each accepted or deferred risk is compared with the evidence it was
            decided on. A decision becomes stale when the CVE is newly listed
            in CISA KEV, ASTRA priority rises to HIGH, or the acceptance expires. Stale
            decisions are flagged for re-review, never overturned.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void flagStale()}
          disabled={checking || stale === 0}
          className="flex items-center gap-2 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.06] px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-cyan-300 hover:bg-cyan-400/[0.1] disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Scale size={13} />
          {checking ? "Flagging..." : "Flag stale for review"}
        </button>
      </div>

      {shownError && (
        <div className="mx-6 mt-4 flex items-center gap-3 rounded-lg border border-red-400/20 bg-red-400/[0.04] p-3">
          <AlertTriangle size={15} className="text-red-400" />
          <span className="text-xs text-red-300">{shownError}</span>
        </div>
      )}

      {loading ? (
        <div className="p-10 text-center text-xs text-slate-600">
          Loading risk decisions...
        </div>
      ) : decisions.length === 0 ? (
        <div className="p-10 text-center">
          <ShieldCheck size={20} className="mx-auto mb-3 text-slate-600" />
          <p className="text-sm text-slate-400">No accepted or deferred risks.</p>
          <p className="mt-1 text-xs text-slate-600">
            Risk decisions recorded in Decision Lab appear here.
          </p>
        </div>
      ) : (
        <div className="divide-y divide-slate-800">
          {decisions.map((item) => (
            <div
              key={item.finding_id}
              className="grid gap-4 px-6 py-4 lg:grid-cols-[1.4fr_1fr_1.4fr]"
            >
              <div>
                <div className="flex items-center gap-2">
                  {item.status === "stale" ? (
                    <AlertTriangle size={14} className="shrink-0 text-amber-400" />
                  ) : (
                    <CheckCircle2 size={14} className="shrink-0 text-emerald-400" />
                  )}
                  <span className="text-sm font-medium text-slate-200">
                    {item.title || item.finding_id}
                  </span>
                </div>
                <div className="mt-1 pl-[22px] text-xs text-slate-600">
                  {item.finding_id}
                  {item.cve_id ? ` · ${item.cve_id}` : ""}
                </div>
              </div>

              <div>
                <div className="text-[10.5px] uppercase tracking-[0.16em] text-slate-600">
                  Decision
                </div>
                <div className="mt-1 text-sm capitalize text-slate-300">
                  {item.decision}
                  <span className="ml-2 text-xs normal-case text-slate-600">
                    {formatDate(item.expiry_date)}
                  </span>
                </div>
                <div className="mt-1 text-xs text-slate-600">
                  Priority {priorityLabel(item.evidence_at_decision)} →{" "}
                  {priorityLabel(item.evidence_now)}
                </div>
              </div>

              <div>
                <div className="text-[10.5px] uppercase tracking-[0.16em] text-slate-600">
                  Status
                </div>
                {item.status === "stale" ? (
                  <div className="mt-1 text-sm text-amber-400">
                    Re-review needed: {item.explanation.join("; ")}
                  </div>
                ) : (
                  <div className="mt-1 text-sm text-emerald-400">
                    Evidence unchanged since decision
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
