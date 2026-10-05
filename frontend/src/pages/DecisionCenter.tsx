import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GitMerge,
  RefreshCw,
  ShieldAlert,
  Target,
} from "lucide-react";

const API = "http://localhost:8000";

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
  const [data, setData] = useState<PriorityResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      const response = await fetch(`${API}/api/findings/prioritized`);

      if (!response.ok) {
        throw new Error(
          `Priority API returned HTTP ${response.status}`,
        );
      }

      const result: PriorityResponse = await response.json();
      setData(result);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load ASTRA priority queue.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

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

      await loadQueue();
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

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  const findings =
    data?.ranking.map((item) => item.finding) ?? [];

  const high = findings.filter(
    (f) => f.assessment?.priority === "HIGH",
  ).length;

  const medium = findings.filter(
    (f) => f.assessment?.priority === "MEDIUM",
  ).length;

  const low = findings.filter(
    (f) => f.assessment?.priority === "LOW",
  ).length;

  const review = findings.filter(
    (f) => f.requires_review,
  ).length;

  return (
    <main className="relative flex-1 overflow-auto">
      <div className="pointer-events-none absolute inset-0 opacity-[0.025] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:48px_48px]" />

      <div className="relative mx-auto max-w-[1680px] p-6 lg:p-8">

        <header className="mb-8 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
              <Target size={13} />
              Analyst decision layer
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white lg:text-4xl">
              Decision Center
            </h1>

            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              Global ASTRA priority queue combining technical,
              threat, asset and impact context.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={() => void loadQueue()}
              disabled={loading}
              className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-400 hover:border-cyan-400/20 hover:text-cyan-300 disabled:opacity-50"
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
              className="flex items-center gap-2 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.06] px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-cyan-300 hover:bg-cyan-400/[0.1] disabled:opacity-50"
            >
              <GitMerge
                size={13}
                className={correlating ? "animate-pulse" : ""}
              />
              {correlating ? "Correlating..." : "Run Correlation"}
            </button>
          </div>
        </header>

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

        <section className="grid gap-4 md:grid-cols-4">
          <Metric
            label="Total findings"
            value={data?.count ?? 0}
            icon={<Target size={16} />}
          />

          <Metric
            label="High priority"
            value={high}
            icon={<ShieldAlert size={16} />}
            emphasis="high"
          />

          <Metric
            label="Medium priority"
            value={medium}
            icon={<AlertTriangle size={16} />}
            emphasis="medium"
          />

          <Metric
            label="Needs review"
            value={review}
            icon={<GitMerge size={16} />}
          />
        </section>

        <section className="mt-6 rounded-xl border border-slate-800 bg-[#0a1019]">

          <div className="flex items-center justify-between border-b border-slate-800 px-6 py-5">
            <div>
              <div className="text-[9px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                Remediation queue
              </div>

              <h2 className="mt-2 text-lg font-medium text-white">
                ASTRA global priority ranking
              </h2>

              <p className="mt-1 text-[11px] text-slate-600">
                Findings are ranked independently of which report
                they originated from.
              </p>
            </div>

            <div className="text-right">
              <div className="text-[9px] uppercase tracking-[0.15em] text-slate-700">
                Low priority
              </div>
              <div className="mt-1 text-lg font-semibold text-slate-400">
                {low}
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
      </div>
    </main>
  );
}

function Metric({
  label,
  value,
  icon,
  emphasis,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  emphasis?: "high" | "medium";
}) {
  const iconClass =
    emphasis === "high"
      ? "text-red-400"
      : emphasis === "medium"
        ? "text-amber-400"
        : "text-cyan-400";

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
      <div className="flex items-center justify-between">
        <span className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
          {label}
        </span>

        <span className={iconClass}>
          {icon}
        </span>
      </div>

      <div className="mt-5 text-3xl font-semibold text-white">
        {value}
      </div>
    </div>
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

      <div className="text-xs font-mono text-slate-700">
        #{String(rank).padStart(2, "0")}
      </div>

      <div className="min-w-0">
        <div className="truncate text-sm font-medium text-white">
          {finding.title || "Untitled finding"}
        </div>

        <div className="mt-2 flex flex-wrap gap-3 text-[10px] text-slate-600">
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
        <div className="text-[8px] uppercase tracking-[0.15em] text-slate-700">
          ASTRA
        </div>
        <div className="mt-1 text-xl font-semibold text-white">
          {score}
        </div>
      </div>

      <div>
        <div className="text-[8px] uppercase tracking-[0.15em] text-slate-700">
          Confidence
        </div>
        <div className="mt-1 text-sm font-medium text-slate-300">
          {confidence}%
        </div>
      </div>

      <div>
        <span
          className={`inline-flex rounded-md border px-3 py-1.5 text-[9px] font-semibold uppercase tracking-[0.14em] ${priorityClass}`}
        >
          {priority}
        </span>

        {finding.requires_review && (
          <div className="mt-2 text-[8px] uppercase tracking-[0.12em] text-amber-500/70">
            Review required
          </div>
        )}
      </div>
    </div>
  );
}
