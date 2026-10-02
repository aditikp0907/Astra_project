import React, { useEffect, useMemo, useState } from "react";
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
  Zap,
  ChevronRight,
  CircleDot,
  Radar,
  PlusCircle,
} from "lucide-react";

import { getFindings } from "./api/findings";
import type { Finding } from "./api/findings";
import Findings from "./pages/Findings";
import Investigation from "./pages/Investigation";
import Assets from "./pages/Assets";
import FindingIntake from "./pages/FindingIntake";

type Page = "dashboard" | "findings" | "assets" | "add-finding";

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
      className={`group flex w-full items-center gap-3 rounded-xl border px-3 py-2.5 text-sm transition-all ${
        active
          ? "border-cyan-400/10 bg-cyan-400/[0.07] text-cyan-300 shadow-[inset_2px_0_0_rgba(34,211,238,0.8)]"
          : "border-transparent text-slate-500 hover:border-slate-800 hover:bg-white/[0.025] hover:text-slate-200"
      }`}
    >
      {React.cloneElement(icon, {
        className: `h-[17px] w-[17px] ${
          active
            ? "text-cyan-300"
            : "text-slate-600 transition-colors group-hover:text-slate-300"
        }`,
      })}
      <span className="flex-1 text-left">{label}</span>
      {active && <span className="h-1.5 w-1.5 rounded-full bg-cyan-300" />}
    </button>
  );
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-400/20 bg-red-400/[0.08] text-red-300",
    MEDIUM: "border-amber-400/20 bg-amber-400/[0.08] text-amber-300",
    LOW: "border-emerald-400/20 bg-emerald-400/[0.08] text-emerald-300",
  };

  return (
    <span
      className={`rounded-full border px-2.5 py-1 text-[10px] font-bold tracking-wider ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function SignalPill({
  label,
  value,
  active,
}: {
  label: string;
  value: string;
  active?: boolean;
}) {
  return (
    <div
      className={`rounded-lg border px-3 py-2 ${
        active
          ? "border-cyan-400/15 bg-cyan-400/[0.04]"
          : "border-slate-800 bg-[#0a1019]"
      }`}
    >
      <div className="text-[9px] uppercase tracking-[0.18em] text-slate-600">
        {label}
      </div>
      <div className="mt-1 text-xs font-medium text-slate-300">{value}</div>
    </div>
  );
}

function Dashboard({
  findings,
  loading,
  error,
  onInvestigate,
}: {
  findings: Finding[];
  loading: boolean;
  error: string | null;
  onInvestigate: (finding: Finding) => void;
}) {
  const highCount = findings.filter((f) => f.priority === "HIGH").length;
  const mediumCount = findings.filter((f) => f.priority === "MEDIUM").length;
  const lowCount = findings.filter((f) => f.priority === "LOW").length;
  const kevCount = findings.filter((f) => f.kev_listed).length;
  const internetFacing = findings.filter((f) => f.internet_facing).length;

  const highest = useMemo(() => {
    return [...findings].sort((a, b) => b.astra_score - a.astra_score)[0];
  }, [findings]);

  if (loading) {
    return (
      <main className="flex-1 p-8">
        <div className="rounded-2xl border border-slate-800 bg-[#0a1019] p-12 text-center text-sm text-slate-500">
          Initialising ASTRA intelligence layer...
        </div>
      </main>
    );
  }

  if (error) {
    return (
      <main className="flex-1 p-8">
        <div className="rounded-2xl border border-red-500/20 bg-red-500/[0.04] p-12 text-center">
          <AlertTriangle className="mx-auto mb-3 text-red-400" size={28} />
          <p className="text-sm text-red-300">{error}</p>
        </div>
      </main>
    );
  }

  return (
    <main className="relative flex-1 overflow-auto">
      <div className="pointer-events-none absolute inset-0 opacity-[0.035] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:40px_40px]" />

      <div className="relative mx-auto max-w-[1600px] p-6 lg:p-8">
        <header className="mb-8 flex flex-col gap-5 xl:flex-row xl:items-end xl:justify-between">
          <div>
            <div className="mb-3 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
              <Radar size={13} />
              Security Decision Environment
            </div>

            <h1 className="text-3xl font-semibold tracking-tight text-white lg:text-4xl">
              Command Center
            </h1>

            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              Adaptive Security Threat Reasoning and Assessment - turning vulnerability data into contextual security decisions.
              vulnerability data into contextual security decisions.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <div className="rounded-xl border border-slate-800 bg-[#0a1019] px-4 py-3">
              <div className="text-[9px] uppercase tracking-[0.18em] text-slate-600">
                Analysis state
              </div>
              <div className="mt-1 flex items-center gap-2 text-xs text-emerald-300">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                ENGINE ONLINE
              </div>
            </div>

            <div className="rounded-xl border border-cyan-400/10 bg-cyan-400/[0.035] px-4 py-3">
              <div className="text-[9px] uppercase tracking-[0.18em] text-slate-600">
                Model
              </div>
              <div className="mt-1 text-xs text-cyan-300">
                RULE ENGINE - v0.1.0
              </div>
            </div>
          </div>
        </header>

        <section className="grid gap-4 md:grid-cols-3">
          <div className="rounded-2xl border border-slate-800 bg-[#0a1019] p-5">
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                Findings
              </span>
              <ShieldAlert size={16} className="text-slate-600" />
            </div>
            <div className="mt-4 text-3xl font-semibold text-white">
              {findings.length}
            </div>
            <div className="mt-2 text-xs text-slate-600">
              {highCount} high | {mediumCount} medium | {lowCount} low
            </div>
          </div>

          <div className="rounded-2xl border border-red-400/10 bg-red-400/[0.025] p-5">
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-[0.18em] text-red-300/60">
                Threat pressure
              </span>
              <Zap size={16} className="text-red-300/60" />
            </div>
            <div className="mt-4 text-3xl font-semibold text-red-300">
              {kevCount}
            </div>
            <div className="mt-2 text-xs text-slate-600">
              known exploited signals detected
            </div>
          </div>

          <div className="rounded-2xl border border-cyan-400/10 bg-cyan-400/[0.025] p-5">
            <div className="flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-[0.18em] text-cyan-300/60">
                Exposure surface
              </span>
              <Target size={16} className="text-cyan-300/60" />
            </div>
            <div className="mt-4 text-3xl font-semibold text-cyan-300">
              {internetFacing}
            </div>
            <div className="mt-2 text-xs text-slate-600">
              internet-facing affected assets
            </div>
          </div>
        </section>

        <section className="mt-6 overflow-hidden rounded-2xl border border-slate-800 bg-[#0a1019]">
          <div className="border-b border-slate-800 px-6 py-5">
            <div className="flex items-center gap-2">
              <CircleDot size={15} className="text-cyan-400" />
              <span className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                Decision Field
              </span>
            </div>
            <h2 className="mt-2 text-lg font-medium text-white">
              Why does ASTRA care?
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              The current highest-priority finding and the signals influencing
              its recommendation.
            </p>
          </div>

          {highest ? (
            <div className="grid gap-0 lg:grid-cols-[1.05fr_1fr]">
              <div className="border-b border-slate-800 p-6 lg:border-b-0 lg:border-r">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                      Current decision
                    </div>
                    <div className="mt-2 flex items-center gap-3">
                      <span className="text-2xl font-semibold text-white">
                        {highest.cve_id ?? "Unknown CVE"}
                      </span>
                      <PriorityBadge priority={highest.priority} />
                    </div>
                    <div className="mt-2 text-xs text-slate-500">
                      {highest.asset_name} | {highest.asset_ip}
                      {highest.asset_ip ?? "No IP recorded"}
                    </div>
                  </div>

                  <div className="text-right">
                    <div className="text-[9px] uppercase tracking-[0.18em] text-slate-600">
                      ASTRA score
                    </div>
                    <div className="mt-1 text-3xl font-semibold text-cyan-300">
                      {highest.astra_score}
                    </div>
                  </div>
                </div>

                <div className="mt-7 grid grid-cols-2 gap-2">
                  <SignalPill
                    label="Technical"
                    value={`CVSS ${highest.cvss_score ?? "N/A"}`}
                    active
                  />
                  <SignalPill
                    label="Likelihood"
                    value={`EPSS ${highest.epss_score ?? "N/A"}`}
                    active={Boolean(highest.epss_score)}
                  />
                  <SignalPill
                    label="Threat"
                    value={highest.kev_listed ? "KEV listed" : "No KEV"}
                    active={highest.kev_listed}
                  />
                  <SignalPill
                    label="Context"
                    value={
                      highest.internet_facing
                        ? "Internet-facing"
                        : "Internal asset"
                    }
                    active={highest.internet_facing}
                  />
                </div>

                <button
                  onClick={() => onInvestigate(highest)}
                  className="mt-5 flex w-full items-center justify-between rounded-xl border border-cyan-400/15 bg-cyan-400/[0.045] px-4 py-3 text-xs font-medium text-cyan-300 transition hover:border-cyan-400/30 hover:bg-cyan-400/[0.08]"
                >
                  Open vulnerability investigation
                  <ChevronRight size={15} />
                </button>
              </div>

              <div className="p-6">
                <div className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                  Reasoning inputs
                </div>

                <div className="mt-4 space-y-3">
                  {highest.reasons.slice(0, 5).map((reason, index) => (
                    <div
                      key={reason}
                      className="flex gap-3 rounded-xl border border-slate-800 bg-[#080e17] p-3"
                    >
                      <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-cyan-400/[0.06] text-[10px] text-cyan-400">
                        0{index + 1}
                      </div>
                      <span className="text-xs leading-5 text-slate-400">
                        {reason}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="p-10 text-center text-sm text-slate-600">
              No findings available.
            </div>
          )}
        </section>

        <div className="mt-6 grid gap-6 xl:grid-cols-[1.35fr_0.65fr]">
          <section className="rounded-2xl border border-slate-800 bg-[#0a1019]">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-sm font-medium text-white">
                  Attention Queue
                </h2>
                <p className="mt-1 text-[11px] text-slate-600">
                  Findings currently requiring analyst attention
                </p>
              </div>
              <span className="text-[10px] uppercase tracking-wider text-slate-600">
                {findings.length} items
              </span>
            </div>

            <div className="divide-y divide-slate-800">
              {findings.map((finding) => (
                <button
                  key={`${finding.cve_id}-${finding.asset_name}`}
                  onClick={() => onInvestigate(finding)}
                  className="flex w-full items-center gap-4 px-5 py-4 text-left transition hover:bg-white/[0.02]"
                >
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-800 bg-[#080e17]">
                    <Shield
                      size={15}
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
                      <span className="text-xs font-medium text-slate-200">
                        {finding.cve_id ?? "Unknown CVE"}
                      </span>
                      <PriorityBadge priority={finding.priority} />
                    </div>
                    <div className="mt-1 truncate text-[11px] text-slate-600">
                      {finding.asset_name} | {finding.asset_ip}
                      {finding.asset_ip ?? "No IP"}
                    </div>
                  </div>

                  <div className="hidden text-right sm:block">
                    <div className="text-[9px] uppercase tracking-wider text-slate-700">
                      Confidence
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      {finding.confidence}%
                    </div>
                  </div>

                  <ChevronRight
                    size={14}
                    className="text-slate-700 transition group-hover:text-slate-400"
                  />
                </button>
              ))}
            </div>
          </section>

          <section className="rounded-2xl border border-slate-800 bg-[#0a1019]">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-medium text-white">
                Priority Landscape
              </h2>
              <p className="mt-1 text-[11px] text-slate-600">
                Current recommendation distribution
              </p>
            </div>

            <div className="space-y-5 p-5">
              {[
                ["HIGH", highCount, "bg-red-400"],
                ["MEDIUM", mediumCount, "bg-amber-400"],
                ["LOW", lowCount, "bg-emerald-400"],
              ].map(([label, count, bar]) => {
                const numericCount = Number(count);
                const percentage =
                  findings.length > 0
                    ? (numericCount / findings.length) * 100
                    : 0;

                return (
                  <div key={String(label)}>
                    <div className="mb-2 flex justify-between text-[10px] uppercase tracking-wider">
                      <span className="text-slate-500">{label}</span>
                      <span className="text-slate-600">{numericCount}</span>
                    </div>

                    <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className={`h-full rounded-full ${bar}`}
                        style={{ width: `${percentage}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="border-t border-slate-800 p-5">
              <div className="flex gap-3">
                <Activity size={16} className="mt-0.5 text-cyan-400" />
                <p className="text-[11px] leading-5 text-slate-500">
                  ASTRA combines technical severity, exploitation signals and
                  environmental context before producing a recommendation.
                </p>
              </div>
            </div>
          </section>
        </div>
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
        setError(
          err instanceof Error ? err.message : "Unable to load findings",
        );
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="min-h-screen bg-[#060a10] text-slate-200">
      <div className="flex min-h-screen">
        <aside className="hidden w-[270px] shrink-0 border-r border-slate-800/80 bg-[#080d14] lg:flex lg:flex-col">
          <div className="border-b border-slate-800/80 px-5 py-5">
            <div className="flex items-center gap-3">
              <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/[0.06]">
                <Shield className="text-cyan-300" size={20} />
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-cyan-300 shadow-[0_0_10px_rgba(103,232,249,0.8)]" />
              </div>

              <div>
                <div className="text-base font-semibold tracking-[0.16em] text-white">
                  ASTRA
                </div>
                <div className="mt-0.5 text-[8px] uppercase tracking-[0.17em] text-slate-600">
                  Security Reasoning Platform
                </div>
              </div>
            </div>

            <div className="mt-4 rounded-lg border border-slate-800 bg-[#060b12] px-3 py-2">
              <div className="text-[8px] uppercase tracking-[0.18em] text-slate-700">
                Adaptive Security Threat Reasoning and Assessment
              </div>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-4">
            <div className="mb-3 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-700">
              Operations
            </div>

            <div className="space-y-1">
              <NavItem
                icon={<LayoutDashboard />}
                label="Command Center"
                active={page === "dashboard"}
                onClick={() => {
                  setSelectedFinding(null);
                  setPage("dashboard");
                }}
              />

              <NavItem
                icon={<Search />}
                label="Findings"
                active={page === "findings"}
                onClick={() => {
                  setSelectedFinding(null);
                  setPage("findings");
                }}
              />

              <NavItem
  icon={<Database />}
  label="Asset Intelligence"
  active={page === "assets"}
  onClick={() => {
    setSelectedFinding(null);
    setPage("assets");
  }}
/>
              <NavItem
            icon={<PlusCircle />}
            label="Add Finding"
            active={page === "add-finding"}
            onClick={() => {
              setSelectedFinding(null);
              setPage("add-finding");
            }}
          />

          <NavItem icon={<Activity />} label="Threat Intelligence" />
              <NavItem icon={<BarChart3 />} label="Analysis" />
            </div>

            <div className="mb-3 mt-8 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-700">
              Governance
            </div>

            <div className="space-y-1">
              <NavItem icon={<Users />} label="Decision Center" />
              <NavItem icon={<FileText />} label="Reports" />
              <NavItem icon={<Settings />} label="Engine Health" />
            </div>
          </div>

          <div className="border-t border-slate-800/80 p-4">
            <div className="rounded-xl border border-slate-800 bg-[#060b12] p-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                  <span className="text-[10px] font-medium text-slate-400">
                    Reasoning Engine
                  </span>
                </div>
                <span className="text-[9px] text-emerald-400">ONLINE</span>
              </div>

              <div className="mt-2 text-[9px] leading-4 text-slate-700">
                Transparent rule-based reasoning
                <br />
                Human-in-the-loop architecture
              </div>
            </div>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex h-14 shrink-0 items-center justify-between border-b border-slate-800/70 bg-[#070c13]/90 px-5 backdrop-blur-xl lg:px-7">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.18em] text-slate-600">
                <span>ASTRA</span>
                <ChevronRight size={11} />
                <span className="text-slate-400">
                  {page === "dashboard" ? "Command Center" : page === "assets" ? "Asset Intelligence" : "Findings"}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-4">
              <div className="hidden items-center gap-2 text-[9px] uppercase tracking-[0.16em] text-slate-700 sm:flex">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Local analysis
              </div>

              <div className="h-4 w-px bg-slate-800" />

              <div className="flex items-center gap-2 text-[10px] text-slate-600">
                <Shield size={13} />
                ASTRA v0.1.0
              </div>
            </div>
          </header>

          {page === "dashboard" ? (
            <Dashboard
              findings={findings}
              loading={loading}
              error={error}
              onInvestigate={(finding) => {
                setSelectedFinding(finding);
                setPage("findings");
              }}
            />
          ) : page === "assets" ? (
            <main className="flex-1 overflow-auto">
              <Assets findings={findings} />
            </main>
          ) : page === "add-finding" ? (
            <main className="flex-1 overflow-auto">
              <FindingIntake
                onInvestigate={() => {
                  setPage("findings");
                }}
              />
            </main>
          ) : (
            <main className="flex-1 overflow-auto">
              {selectedFinding ? (
                <Investigation
                  finding={selectedFinding}
                  onBack={() => setSelectedFinding(null)}
                />
              ) : (
                <Findings
                  onInvestigate={(finding) => setSelectedFinding(finding)}
                />
              )}
            </main>
          )}
        </div>
      </div>
    </div>
  );
}

export default App;


