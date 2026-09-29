import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Database,
  FileText,
  LayoutDashboard,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Target,
  Users,
} from "lucide-react";

import { getFindings } from "./api/findings";
import type { Finding } from "./api/findings";
import Findings from "./pages/Findings";
import Investigation from "./pages/Investigation";

type Page = "dashboard" | "findings";

interface NavItemProps {
  icon: React.ReactElement<{ className?: string }>;
  label: string;
  active?: boolean;
  onClick?: () => void;
}

function NavItem({ icon, label, active, onClick }: NavItemProps) {
  return (
    <button
      onClick={onClick}
      className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition ${
        active
          ? "bg-cyan-500/10 text-cyan-400"
          : "text-slate-400 hover:bg-slate-800/60 hover:text-white"
      }`}
    >
      {React.cloneElement(icon, {
        className: `h-4 w-4 ${active ? "text-cyan-400" : ""}`,
      })}
      <span>{label}</span>
    </button>
  );
}

function StatCard({
  icon,
  label,
  value,
  description,
}: {
  icon: React.ReactElement<{ className?: string }>;
  label: string;
  value: string | number;
  description: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0c111b] p-5">
      <div className="mb-4 flex items-center justify-between">
        <span className="text-xs uppercase tracking-wider text-slate-500">
          {label}
        </span>
        {React.cloneElement(icon, {
          className: "h-4 w-4 text-slate-500",
        })}
      </div>

      <div className="text-2xl font-semibold text-white">{value}</div>

      <div className="mt-1 text-xs text-slate-500">{description}</div>
    </div>
  );
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "bg-red-500/10 text-red-400 border-red-500/20",
    MEDIUM: "bg-amber-500/10 text-amber-400 border-amber-500/20",
    LOW: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  };

  return (
    <span
      className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function ThreatBadge({ finding }: { finding: Finding }) {
  if (finding.kev_listed) {
    return (
      <span className="rounded-full border border-red-500/20 bg-red-500/10 px-2.5 py-1 text-[11px] font-semibold text-red-400">
        ACTIVE
      </span>
    );
  }

  if (finding.cti_available) {
    return (
      <span className="rounded-full border border-amber-500/20 bg-amber-500/10 px-2.5 py-1 text-[11px] font-semibold text-amber-400">
        ELEVATED
      </span>
    );
  }

  return (
    <span className="rounded-full border border-slate-700 bg-slate-800/50 px-2.5 py-1 text-[11px] font-semibold text-slate-400">
      LOW
    </span>
  );
}

function Dashboard({
  findings,
  loading,
  error,
}: {
  findings: Finding[];
  loading: boolean;
  error: string | null;
}) {
  const highCount = findings.filter((f) => f.priority === "HIGH").length;
  const mediumCount = findings.filter((f) => f.priority === "MEDIUM").length;
  const lowCount = findings.filter((f) => f.priority === "LOW").length;
  const kevCount = findings.filter((f) => f.kev_listed).length;

  if (loading) {
    return (
      <main className="flex-1 p-8">
        <div className="rounded-xl border border-slate-800 bg-[#0c111b] p-10 text-center text-slate-500">
          Loading ASTRA findings...
        </div>
      </main>
    );
  }

  if (error) {
    return (
      <main className="flex-1 p-8">
        <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-10 text-center">
          <AlertTriangle className="mx-auto mb-3 text-red-400" size={28} />
          <p className="text-red-400">{error}</p>
        </div>
      </main>
    );
  }

  return (
    <main className="flex-1 overflow-auto p-8">
      <div className="mb-8">
        <div className="flex items-center gap-3">
          <div>
            <h1 className="text-2xl font-semibold text-white">
              Security Command Center
            </h1>
            <p className="mt-1 text-sm text-slate-500">
              Context-aware vulnerability prioritisation and threat analysis.
            </p>
          </div>

          <div className="ml-auto flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/5 px-3 py-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className="text-xs text-emerald-400">ENGINE ONLINE</span>
          </div>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={<Shield />}
          label="Total Findings"
          value={findings.length}
          description="Findings processed by ASTRA"
        />

        <StatCard
          icon={<AlertTriangle />}
          label="High Priority"
          value={highCount}
          description={`${mediumCount} medium  |  ${lowCount} low`}
        />

        <StatCard
          icon={<Activity />}
          label="Active Threat Signals"
          value={kevCount}
          description="Known exploited vulnerabilities"
        />

        <StatCard
          icon={<Users />}
          label="Analyst Decisions"
          value="0"
          description="Awaiting human validation"
        />
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-[1.6fr_1fr]">
        <section className="rounded-xl border border-slate-800 bg-[#0c111b]">
          <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
            <div>
              <h2 className="font-medium text-white">Priority Queue</h2>
              <p className="mt-1 text-xs text-slate-500">
                Findings requiring security attention
              </p>
            </div>

            <span className="text-xs text-slate-500">
              {findings.length} findings
            </span>
          </div>

          <div className="divide-y divide-slate-800">
            {findings.map((finding) => (
              <div
                key={`${finding.cve_id}-${finding.asset_name}`}
                className="flex items-center gap-4 px-5 py-4 transition hover:bg-slate-900/40"
              >
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-900">
                  <ShieldAlert
                    size={18}
                    className={
                      finding.priority === "HIGH"
                        ? "text-red-400"
                        : finding.priority === "MEDIUM"
                          ? "text-amber-400"
                          : "text-emerald-400"
                    }
                  />
                </div>

                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-white">
                      {finding.cve_id ?? "Unknown CVE"}
                    </span>
                    <ThreatBadge finding={finding} />
                  </div>

                  <div className="mt-1 text-xs text-slate-500">
                    {finding.asset_name}  |  {finding.asset_ip ?? "No IP"}
                  </div>
                </div>

                <div className="hidden text-right sm:block">
                  <div className="text-xs text-slate-500">CVSS</div>
                  <div className="text-sm font-medium text-white">
                    {finding.cvss_score ?? " | "}
                  </div>
                </div>

                <div className="hidden text-right md:block">
                  <div className="text-xs text-slate-500">Confidence</div>
                  <div className="text-sm font-medium text-white">
                    {finding.confidence}%
                  </div>
                </div>

                <PriorityBadge priority={finding.priority} />
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-[#0c111b]">
          <div className="border-b border-slate-800 px-5 py-4">
            <h2 className="font-medium text-white">Priority Landscape</h2>
            <p className="mt-1 text-xs text-slate-500">
              Current ASTRA recommendation distribution
            </p>
          </div>

          <div className="space-y-5 p-5">
            {[
              {
                label: "HIGH",
                count: highCount,
                total: findings.length,
                className: "bg-red-400",
              },
              {
                label: "MEDIUM",
                count: mediumCount,
                total: findings.length,
                className: "bg-amber-400",
              },
              {
                label: "LOW",
                count: lowCount,
                total: findings.length,
                className: "bg-emerald-400",
              },
            ].map((item) => {
              const percentage =
                item.total > 0 ? (item.count / item.total) * 100 : 0;

              return (
                <div key={item.label}>
                  <div className="mb-2 flex justify-between text-xs">
                    <span className="text-slate-400">{item.label}</span>
                    <span className="text-slate-500">{item.count}</span>
                  </div>

                  <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${item.className}`}
                      style={{ width: `${percentage}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="border-t border-slate-800 p-5">
            <div className="flex items-center gap-3">
              <Target size={18} className="text-cyan-400" />
              <div>
                <div className="text-sm font-medium text-white">
                  Context-aware prioritisation
                </div>
                <div className="mt-1 text-xs leading-5 text-slate-500">
                  ASTRA combines technical severity, threat signals and asset
                  context instead of relying on CVSS alone.
                </div>
              </div>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}

function App() {
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [page, setPage] = useState<Page>("dashboard");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getFindings()
      .then((data) => setFindings(data.findings))
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Unable to load findings");
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="flex min-h-screen bg-[#070b12] text-slate-200">
      <aside className="hidden w-64 shrink-0 border-r border-slate-800 bg-[#090e17] lg:flex lg:flex-col">
        <div className="border-b border-slate-800 px-5 py-5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/10">
              <Shield className="text-cyan-400" size={20} />
            </div>

            <div>
              <div className="font-semibold tracking-wide text-white">
                ASTRA
              </div>
              <div className="text-[10px] uppercase tracking-widest text-slate-500">
                Security Intelligence
              </div>
            </div>
          </div>
        </div>

        <div className="flex-1 space-y-1 p-4">
          <div className="mb-3 px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-600">
            Operations
          </div>

          <NavItem
            icon={<LayoutDashboard />}
            label="Command Center"
            active={page === "dashboard"}
            onClick={() => setPage("dashboard")}
          />

          <NavItem
            icon={<Search />}
            label="Findings"
            active={page === "findings"}
            onClick={() => setPage("findings")}
          />

          <NavItem icon={<Database />} label="Assets" />
          <NavItem icon={<Activity />} label="Threat Intelligence" />
          <NavItem icon={<BarChart3 />} label="Analysis" />

          <div className="mb-3 mt-7 px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-600">
            Governance
          </div>

          <NavItem icon={<Users />} label="Decisions" />
          <NavItem icon={<FileText />} label="Reports" />
          <NavItem icon={<Settings />} label="Engine Health" />
        </div>

        <div className="border-t border-slate-800 p-4">
          <div className="rounded-lg border border-slate-800 bg-[#0c111b] p-3">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              <span className="text-xs text-slate-300">ASTRA Engine</span>
            </div>

            <div className="mt-2 text-[11px] text-slate-500">
              Rule-based reasoning  |  v0.1.0
            </div>
          </div>
        </div>
      </aside>

      {page === "dashboard" ? (
        <Dashboard findings={findings} loading={loading} error={error} />
      ) : (
        <main className="flex-1 overflow-auto">
          {selectedFinding ? (
        <Investigation
          finding={selectedFinding}
          onBack={() => setSelectedFinding(null)}
        />
      ) : (
        <Findings onInvestigate={(finding) => setSelectedFinding(finding)} />
      )}
        </main>
      )}
    </div>
  );
}

export default App;


