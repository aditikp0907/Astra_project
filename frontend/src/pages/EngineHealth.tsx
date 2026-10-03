import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  CheckCircle2,
  CircleAlert,
  RefreshCw,
  Server,
  ShieldCheck,
} from "lucide-react";

interface HealthResponse {
  status: string;
  service: string;
  pipeline: string;
}

export default function EngineHealth() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<string | null>(null);

  const checkHealth = useCallback(async () => {
    setLoading(true);
    setError(null);

    try {
      const response = await fetch("http://localhost:8000/api/health");

      if (!response.ok) {
        throw new Error(`Health endpoint returned HTTP ${response.status}`);
      }

      const data: HealthResponse = await response.json();
      setHealth(data);
      setCheckedAt(new Date().toLocaleString());
    } catch (err) {
      setHealth(null);
      setError(
        err instanceof Error
          ? err.message
          : "Unable to reach the ASTRA health endpoint.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
  }, [checkHealth]);

  const healthy = health?.status === "healthy";

  return (
    <main className="relative flex-1 overflow-auto">
      <div className="pointer-events-none absolute inset-0 opacity-[0.025] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:48px_48px]" />

      <div className="relative mx-auto max-w-[1680px] p-6 lg:p-8">
        <header className="mb-8 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
              <Activity size={13} />
              System observability
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white lg:text-4xl">
              Engine Health
            </h1>

            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              Operational status of the ASTRA security reasoning engine and
              canonical assessment pipeline.
            </p>
          </div>

          <button
            onClick={() => void checkHealth()}
            disabled={loading}
            className="flex items-center justify-center gap-2 rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-400 transition hover:border-cyan-400/20 hover:text-cyan-300 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw size={13} className={loading ? "animate-spin" : ""} />
            Refresh health
          </button>
        </header>

        {error ? (
          <section className="rounded-xl border border-red-400/20 bg-red-400/[0.04] p-6">
            <div className="flex items-start gap-3">
              <CircleAlert className="mt-0.5 shrink-0 text-red-400" size={18} />
              <div>
                <div className="text-sm font-medium text-red-300">
                  Engine health check failed
                </div>
                <div className="mt-1 text-xs text-slate-500">{error}</div>
              </div>
            </div>
          </section>
        ) : (
          <>
            <section className="grid gap-4 md:grid-cols-3">
              <HealthCard
                label="ASTRA service"
                value={health?.service ?? "Checking"}
                healthy={healthy}
                icon={<Server size={17} />}
              />

              <HealthCard
                label="Service status"
                value={health?.status ?? "Checking"}
                healthy={healthy}
                icon={<Activity size={17} />}
              />

              <HealthCard
                label="Assessment pipeline"
                value={health?.pipeline ?? "Checking"}
                healthy={health?.pipeline === "canonical"}
                icon={<ShieldCheck size={17} />}
              />
            </section>

            <section className="mt-6 rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-6 py-5">
                <div className="text-[9px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                  Runtime architecture
                </div>
                <h2 className="mt-2 text-lg font-medium text-white">
                  ASTRA reasoning components
                </h2>
                <p className="mt-1 text-[11px] text-slate-600">
                  These architectural states describe the current implemented
                  design rather than independent health endpoints.
                </p>
              </div>

              <div className="grid gap-px bg-slate-800 md:grid-cols-2">
                <ArchitectureRow
                  title="Rule-based reasoning"
                  description="Transparent deterministic prioritisation rules"
                  status="Active"
                />
                <ArchitectureRow
                  title="Human-in-the-loop"
                  description="Analyst review remains separate from automated assessment"
                  status="Active"
                />
                <ArchitectureRow
                  title="Technical severity"
                  description="CVSS remains an external technical severity signal"
                  status="Active"
                />
                <ArchitectureRow
                  title="Contextual prioritisation"
                  description="Threat, asset and impact context contribute to ASTRA priority"
                  status="Active"
                />
              </div>
            </section>

            <section className="mt-6 grid gap-6 xl:grid-cols-[1fr_0.7fr]">
              <div className="rounded-xl border border-slate-800 bg-[#0a1019]">
                <div className="border-b border-slate-800 px-6 py-5">
                  <div className="text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-600">
                    Health response
                  </div>
                  <h2 className="mt-2 text-sm font-medium text-white">
                    Canonical API status
                  </h2>
                </div>

                <pre className="overflow-auto p-6 font-mono text-xs leading-6 text-cyan-300/80">
{JSON.stringify(health ?? {}, null, 2)}
                </pre>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-6">
                <div className="text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-600">
                  Last verification
                </div>

                <div className="mt-4 flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-400/15 bg-emerald-400/[0.05]">
                    <CheckCircle2 className="text-emerald-300" size={18} />
                  </div>

                  <div>
                    <div className="text-sm font-medium text-white">
                      {healthy ? "Healthy" : "Unavailable"}
                    </div>
                    <div className="mt-1 text-[10px] text-slate-600">
                      {checkedAt ?? "Health check pending"}
                    </div>
                  </div>
                </div>

                <div className="mt-6 rounded-lg border border-slate-800 bg-[#080e17] p-4">
                  <div className="text-[8px] uppercase tracking-[0.16em] text-slate-700">
                    Endpoint
                  </div>
                  <div className="mt-2 font-mono text-[11px] text-slate-400">
                    GET /api/health
                  </div>
                </div>
              </div>
            </section>
          </>
        )}
      </div>
    </main>
  );
}

function HealthCard({
  label,
  value,
  healthy,
  icon,
}: {
  label: string;
  value: string;
  healthy: boolean;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0a1019] p-5">
      <div className="flex items-center justify-between">
        <span className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
          {label}
        </span>
        <span className={healthy ? "text-emerald-300" : "text-slate-600"}>
          {icon}
        </span>
      </div>

      <div className="mt-5 flex items-center gap-3">
        <span
          className={`h-2 w-2 rounded-full ${
            healthy ? "bg-emerald-400" : "bg-slate-700"
          }`}
        />

        <span className="text-xl font-semibold text-white">{value}</span>
      </div>

      <div className="mt-2 text-[10px] text-slate-600">
        {healthy ? "Verified by health endpoint" : "Awaiting verification"}
      </div>
    </div>
  );
}

function ArchitectureRow({
  title,
  description,
  status,
}: {
  title: string;
  description: string;
  status: string;
}) {
  return (
    <div className="bg-[#0a1019] p-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="text-xs font-medium text-slate-200">{title}</div>
          <div className="mt-1 text-[10px] leading-5 text-slate-600">
            {description}
          </div>
        </div>

        <span className="shrink-0 rounded-md border border-emerald-400/15 bg-emerald-400/[0.04] px-2 py-1 text-[8px] font-semibold uppercase tracking-[0.12em] text-emerald-300">
          {status}
        </span>
      </div>
    </div>
  );
}

