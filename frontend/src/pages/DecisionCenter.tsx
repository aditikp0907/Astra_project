import { useState } from "react";
import { useAsyncData } from "../hooks/useAsyncData";
import {
  AlertTriangle,
  CheckCircle2,
  GitMerge,
  RefreshCw,
  Target,
} from "lucide-react";
import PageContainer from "../components/PageContainer";
import DecisionIntegrity from "../components/DecisionIntegrity";
import { API_ORIGIN } from "../lib/api";

const API = API_ORIGIN;

interface Finding {
  finding_id: string;
  title: string | null;
  description?: string | null;
  vulnerability?: {
    cve_id?: string | null;
    cwe_id?: string | null;
    cvss_score?: number | null;
  };
  threat?: {
    epss_score?: number | null;
    kev_listed?: boolean | null;
  };
  asset?: {
    asset_ip?: string | null;
    asset_name?: string | null;
  };
  assessment?: {
    priority?: string | null;
    astra_score?: number | null;
    confidence?: number | null;
    reasons?: string[];
  };
  requires_review?: boolean;
}

interface PriorityResponse {
  count: number;
  ranking: Array<{
    rank: number;
    finding: Finding;
  }>;
}

interface CorrelationResponse {
  status: string;
  correlation?: {
    candidate_count?: number;
    persisted_count?: number;
    threshold?: number;
    requires_review?: boolean;
  };
}

export default function DecisionCenter() {
  const [correlating, setCorrelating] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [actionError, setError] = useState<string | null>(null);

  const {
    data,
    error: loadError,
    loading,
    reload: loadQueue,
  } = useAsyncData<PriorityResponse>(
    async (signal) => {
      const response = await fetch(`${API}/api/findings/prioritized`, {
        signal,
      });

      if (!response.ok) {
        throw new Error(`Priority API returned HTTP ${response.status}`);
      }

      return response.json();
    },
    [],
    "Unable to load ASTRA priority queue.",
  );

  const error = actionError ?? loadError;

  const runCorrelation = async () => {
    setCorrelating(true);
    setMessage(null);
    setError(null);

    try {
      const response = await fetch(
        `${API}/api/findings/correlate`,
        {
          method: "POST",
        },
      );

      if (!response.ok) {
        throw new Error(
          `Correlation API returned HTTP ${response.status}`,
        );
      }

      const result: CorrelationResponse = await response.json();

      const candidates =
        result.correlation?.candidate_count ?? 0;

      const persisted =
        result.correlation?.persisted_count ?? 0;

      setMessage(
        `Correlation completed: ${candidates} candidate relationship(s), ${persisted} new record(s).`,
      );

      loadQueue();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Correlation failed safely.",
      );
    } finally {
      setCorrelating(false);
    }
  };

  const findings =
    data?.ranking.map((item) => item.finding) ?? [];

  return (
    <PageContainer
      eyebrow="Analyst decision layer"
      icon={<Target size={13} />}
      title="Decision Center"
      description="Global ASTRA priority queue combining technical, threat, asset and impact context."
      actions={
          <>
            <button
              onClick={() => {
                setError(null);
                loadQueue();
              }}
              disabled={loading}
              className="flex items-center gap-2 rounded-lg border border-slate-800 bg-surface px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400 hover:border-cyan-400/20 hover:text-cyan-300 disabled:opacity-50"
            >
              <RefreshCw
                size={13}
                className={loading ? "animate-spin" : ""}
              />
              Refresh
            </button>

            <button
              onClick={() => void runCorrelation()}
              disabled={correlating}
              className="flex items-center gap-2 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.06] px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-cyan-300 hover:bg-cyan-400/[0.1] disabled:opacity-50"
            >
              <GitMerge
                size={13}
                className={correlating ? "animate-pulse" : ""}
              />
              {correlating ? "Looking for related findings..." : "Find related findings"}
            </button>
          </>
      }
    >

        {error && (
          <div className="mb-6 rounded-xl border border-red-400/20 bg-red-400/[0.04] p-4">
            <div className="flex items-center gap-3">
              <AlertTriangle
                size={17}
                className="text-red-400"
              />
              <span className="text-xs text-red-300">
                {error}
              </span>
            </div>
          </div>
        )}

        {message && (
          <div className="mb-6 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.04] p-4">
            <div className="flex items-center gap-3">
              <CheckCircle2
                size={17}
                className="text-emerald-400"
              />
              <span className="text-xs text-emerald-300">
                {message}
              </span>
            </div>
          </div>
        )}

        <DecisionIntegrity onFlagged={loadQueue} />

        <section className="mt-6 rounded-xl border border-slate-800 bg-surface">

          <div className="flex items-center justify-between border-b border-slate-800 px-6 py-5">
            <div>
              <div className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                Remediation queue
              </div>

              <h2 className="mt-2 text-lg font-medium text-white">
                ASTRA global priority ranking
              </h2>

              <p className="mt-1 text-xs text-slate-600">
                Findings are ranked independently of which report
                they originated from.
              </p>
            </div>

            <div className="text-right">
              <div className="text-[10.5px] uppercase tracking-[0.15em] text-slate-500">
                Ranked
              </div>
              <div className="mt-1 text-lg font-semibold text-slate-400">
                {findings.length}
              </div>
            </div>
          </div>

          {loading ? (
            <div className="p-10 text-center text-xs text-slate-600">
              Loading priority queue...
            </div>
          ) : findings.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-600">
              No assessed findings available.
            </div>
          ) : (
            <div className="divide-y divide-slate-800">
              {findings.map((finding, index) => (
                <PriorityRow
                  key={finding.finding_id}
                  rank={index + 1}
                  finding={finding}
                />
              ))}
            </div>
          )}
        </section>
    </PageContainer>
  );
}

function PriorityRow({
  rank,
  finding,
}: {
  rank: number;
  finding: Finding;
}) {
  const priority =
    finding.assessment?.priority ?? "LOW";

  const score =
    finding.assessment?.astra_score ?? 0;

  const confidence =
    finding.assessment?.confidence ?? 0;

  const priorityClass =
    priority === "HIGH"
      ? "border-red-400/20 bg-red-400/[0.05] text-red-300"
      : priority === "MEDIUM"
        ? "border-amber-400/20 bg-amber-400/[0.05] text-amber-300"
        : "border-slate-700 bg-slate-800/30 text-slate-400";

  return (
    <div className="grid gap-4 px-6 py-5 lg:grid-cols-[48px_1fr_100px_100px_120px] lg:items-center">

      <div className="text-xs font-mono text-slate-500">
        #{String(rank).padStart(2, "0")}
      </div>

      <div className="min-w-0">
        <div className="truncate text-sm font-medium text-white">
          {finding.title || "Untitled finding"}
        </div>

        <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-slate-600">
          {finding.vulnerability?.cve_id && (
            <span>
              {finding.vulnerability.cve_id}
            </span>
          )}

          {finding.vulnerability?.cwe_id && (
            <span>
              {finding.vulnerability.cwe_id}
            </span>
          )}

          {finding.asset?.asset_ip && (
            <span>
              {finding.asset.asset_ip}
            </span>
          )}
        </div>
      </div>

      <div>
        <div className="text-[10px] uppercase tracking-[0.15em] text-slate-500">
          ASTRA
        </div>
        <div className="mt-1 text-xl font-semibold text-white">
          {score}
        </div>
      </div>

      <div>
        <div className="text-[10px] uppercase tracking-[0.15em] text-slate-500">
          Confidence
        </div>
        <div className="mt-1 text-sm font-medium text-slate-300">
          {confidence}%
        </div>
      </div>

      <div>
        <span
          className={`inline-flex rounded-md border px-3 py-1.5 text-[10.5px] font-semibold uppercase tracking-[0.14em] ${priorityClass}`}
        >
          {priority}
        </span>

        {confidence < 50 && (
          <div className="mt-2 text-[10px] uppercase tracking-[0.12em] text-amber-500/70">
            Low confidence
          </div>
        )}
      </div>
    </div>
  );
}
