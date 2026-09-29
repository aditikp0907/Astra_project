import React from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  ChevronRight,
  CircleDot,
  Database,
  FileWarning,
  Gauge,
  LayoutDashboard,
  Network,
  Search,
  Shield,
  ShieldAlert,
  Target,
  Users,
} from "lucide-react";

const findings = [
  {
    cve: "CVE-2024-0001",
    asset: "Production-Customer-Server",
    cvss: "8.8",
    threat: "ACTIVE",
    priority: "HIGH",
    confidence: "87%",
  },
  {
    cve: "CVE-2025-1123",
    asset: "Authentication-Gateway",
    cvss: "9.1",
    threat: "ELEVATED",
    priority: "HIGH",
    confidence: "91%",
  },
  {
    cve: "CVE-2025-0874",
    asset: "Internal-Test-Server",
    cvss: "8.8",
    threat: "LOW",
    priority: "MEDIUM",
    confidence: "78%",
  },
  {
    cve: "CVE-2026-0312",
    asset: "Development-API",
    cvss: "7.5",
    threat: "LOW",
    priority: "LOW",
    confidence: "94%",
  },
];

function App() {
  return (
    <div className="min-h-screen bg-[#070b12] text-slate-200">
      <div className="flex min-h-screen">

        {/* Sidebar */}
        <aside className="w-64 border-r border-slate-800 bg-[#0a0f18] px-5 py-6">

          <div className="mb-10 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 ring-1 ring-cyan-400/30">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>

            <div>
              <h1 className="text-lg font-semibold tracking-wide text-white">
                ASTRA
              </h1>
              <p className="text-[10px] uppercase tracking-[0.2em] text-slate-500">
                Security Reasoning
              </p>
            </div>
          </div>

          <nav className="space-y-1">

            <NavItem icon={<LayoutDashboard />} label="Command Center" active />
            <NavItem icon={<FileWarning />} label="Findings" />
            <NavItem icon={<Target />} label="Assets" />
            <NavItem icon={<Network />} label="Threat Intelligence" />
            <NavItem icon={<Activity />} label="Analysis" />
            <NavItem icon={<Users />} label="Decisions" />
            <NavItem icon={<BarChart3 />} label="Reports" />

          </nav>

          <div className="mt-10 border-t border-slate-800 pt-6">
            <p className="mb-3 px-3 text-[10px] uppercase tracking-[0.2em] text-slate-600">
              System
            </p>

            <NavItem icon={<Gauge />} label="Engine Health" />
            <NavItem icon={<Database />} label="Data Sources" />
          </div>

          <div className="mt-auto pt-12">
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <div className="mb-2 flex items-center gap-2">
                <CircleDot className="h-3 w-3 fill-emerald-400 text-emerald-400" />
                <span className="text-xs font-medium text-emerald-400">
                  ENGINE ONLINE
                </span>
              </div>

              <p className="text-[11px] leading-5 text-slate-500">
                ASTRA reasoning engine is operational and processing security
                intelligence.
              </p>
            </div>
          </div>
        </aside>

        {/* Main */}
        <main className="flex-1">

          {/* Header */}
          <header className="flex h-20 items-center justify-between border-b border-slate-800 px-8">

            <div>
              <p className="text-xs uppercase tracking-[0.2em] text-slate-500">
                Security Operations
              </p>

              <h2 className="mt-1 text-xl font-semibold text-white">
                Command Center
              </h2>
            </div>

            <div className="flex items-center gap-4">

              <button className="rounded-lg border border-slate-800 p-2 text-slate-400 hover:text-white">
                <Search className="h-4 w-4" />
              </button>

              <button className="relative rounded-lg border border-slate-800 p-2 text-slate-400 hover:text-white">
                <Bell className="h-4 w-4" />
                <span className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-cyan-400" />
              </button>

              <div className="h-8 w-px bg-slate-800" />

              <div className="flex items-center gap-3">
                <div className="flex h-8 w-8 items-center justify-center rounded-full bg-cyan-500/10 text-xs font-semibold text-cyan-400">
                  AP
                </div>

                <div className="hidden sm:block">
                  <p className="text-xs font-medium text-white">
                    Security Analyst
                  </p>
                  <p className="text-[10px] text-slate-500">
                    Analyst Workspace
                  </p>
                </div>
              </div>

            </div>
          </header>

          <div className="space-y-6 p-8">

            {/* Status banner */}
            <div className="flex items-center justify-between rounded-xl border border-cyan-500/20 bg-cyan-500/5 px-5 py-4">

              <div className="flex items-center gap-3">
                <Activity className="h-5 w-5 text-cyan-400" />

                <div>
                  <p className="text-sm font-medium text-white">
                    ASTRA Decision Engine
                  </p>

                  <p className="text-xs text-slate-500">
                    Threat, vulnerability and environmental context are being
                    evaluated together.
                  </p>
                </div>
              </div>

              <span className="hidden text-xs text-cyan-400 sm:block">
                REAL-TIME ANALYSIS
              </span>
            </div>

            {/* KPI cards */}
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">

              <StatCard
                label="Total Findings"
                value="24"
                detail="+4 this cycle"
                icon={<FileWarning />}
              />

              <StatCard
                label="High Priority"
                value="08"
                detail="3 require review"
                icon={<ShieldAlert />}
                danger
              />

              <StatCard
                label="Active Threat Signals"
                value="05"
                detail="2 KEV listed"
                icon={<AlertTriangle />}
                warning
              />

              <StatCard
                label="Analyst Decisions"
                value="17"
                detail="71% reviewed"
                icon={<Users />}
              />

            </div>

            {/* Main analytics */}
            <div className="grid gap-6 xl:grid-cols-3">

              <div className="rounded-xl border border-slate-800 bg-[#0a0f18] p-6 xl:col-span-2">

                <div className="mb-6 flex items-center justify-between">
                  <div>
                    <p className="text-sm font-semibold text-white">
                      Priority Landscape
                    </p>

                    <p className="mt-1 text-xs text-slate-500">
                      Distribution of findings by ASTRA priority.
                    </p>
                  </div>

                  <BarChart3 className="h-4 w-4 text-slate-500" />
                </div>

                <div className="space-y-6">

                  <PriorityBar
                    label="HIGH"
                    count={8}
                    width="82%"
                    className="bg-rose-500"
                  />

                  <PriorityBar
                    label="MEDIUM"
                    count={5}
                    width="54%"
                    className="bg-amber-400"
                  />

                  <PriorityBar
                    label="LOW"
                    count={11}
                    width="91%"
                    className="bg-emerald-400"
                  />

                </div>

              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0a0f18] p-6">

                <div className="mb-6">
                  <p className="text-sm font-semibold text-white">
                    Decision Pressure
                  </p>

                  <p className="mt-1 text-xs text-slate-500">
                    Current analyst workload.
                  </p>
                </div>

                <div className="flex items-center justify-center py-5">
                  <div className="flex h-36 w-36 items-center justify-center rounded-full border-[10px] border-rose-500/20">
                    <div className="text-center">
                      <p className="text-3xl font-semibold text-white">08</p>
                      <p className="text-[10px] uppercase tracking-widest text-slate-500">
                        Review
                      </p>
                    </div>
                  </div>
                </div>

                <div className="mt-5 flex items-center justify-between border-t border-slate-800 pt-4">
                  <span className="text-xs text-slate-500">
                    Awaiting decision
                  </span>

                  <span className="text-xs font-medium text-rose-400">
                    ACTION NEEDED
                  </span>
                </div>

              </div>

            </div>

            {/* Findings */}
            <div className="rounded-xl border border-slate-800 bg-[#0a0f18]">

              <div className="flex items-center justify-between border-b border-slate-800 px-6 py-5">

                <div>
                  <p className="text-sm font-semibold text-white">
                    Priority Queue
                  </p>

                  <p className="mt-1 text-xs text-slate-500">
                    Findings requiring attention based on current ASTRA
                    analysis.
                  </p>
                </div>

                <button className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300">
                  View all
                  <ChevronRight className="h-3 w-3" />
                </button>

              </div>

              <div className="overflow-x-auto">

                <table className="w-full text-left">

                  <thead>
                    <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-600">
                      <th className="px-6 py-4">Vulnerability</th>
                      <th className="px-6 py-4">Asset</th>
                      <th className="px-6 py-4">CVSS</th>
                      <th className="px-6 py-4">Threat</th>
                      <th className="px-6 py-4">Priority</th>
                      <th className="px-6 py-4">Confidence</th>
                    </tr>
                  </thead>

                  <tbody>
                    {findings.map((finding) => (
                      <tr
                        key={finding.cve}
                        className="border-b border-slate-800/70 transition hover:bg-slate-900/50"
                      >
                        <td className="px-6 py-4">
                          <p className="text-xs font-medium text-white">
                            {finding.cve}
                          </p>
                          <p className="mt-1 text-[10px] text-slate-600">
                            Vulnerability finding
                          </p>
                        </td>

                        <td className="px-6 py-4 text-xs text-slate-400">
                          {finding.asset}
                        </td>

                        <td className="px-6 py-4">
                          <span className="rounded-md bg-slate-800 px-2 py-1 text-xs text-slate-300">
                            {finding.cvss}
                          </span>
                        </td>

                        <td className="px-6 py-4">
                          <ThreatBadge value={finding.threat} />
                        </td>

                        <td className="px-6 py-4">
                          <PriorityBadge value={finding.priority} />
                        </td>

                        <td className="px-6 py-4 text-xs text-slate-400">
                          {finding.confidence}
                        </td>
                      </tr>
                    ))}
                  </tbody>

                </table>

              </div>

            </div>

          </div>
        </main>
      </div>
    </div>
  );
}

function NavItem({
  icon,
  label,
  active = false,
}: {
  icon: React.ReactNode;
  label: string;
  active?: boolean;
}) {
  return (
    <button
      className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-xs transition ${
        active
          ? "bg-cyan-500/10 text-cyan-400"
          : "text-slate-500 hover:bg-slate-900 hover:text-slate-200"
      }`}
    >
      {React.cloneElement(icon as React.ReactElement, {
        className: "h-4 w-4",
      })}
      <span>{label}</span>
    </button>
  );
}

function StatCard({
  label,
  value,
  detail,
  icon,
  danger = false,
  warning = false,
}: {
  label: string;
  value: string;
  detail: string;
  icon: React.ReactNode;
  danger?: boolean;
  warning?: boolean;
}) {
  const iconClass = danger
    ? "text-rose-400 bg-rose-500/10"
    : warning
      ? "text-amber-400 bg-amber-500/10"
      : "text-cyan-400 bg-cyan-500/10";

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0a0f18] p-5">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-[10px] uppercase tracking-wider text-slate-600">
            {label}
          </p>
          <p className="mt-3 text-3xl font-semibold tracking-tight text-white">
            {value}
          </p>
        </div>

        <div className={`rounded-lg p-2.5 ${iconClass}`}>
          {React.cloneElement(icon as React.ReactElement, {
            className: "h-4 w-4",
          })}
        </div>
      </div>

      <p className="mt-4 text-[10px] text-slate-600">{detail}</p>
    </div>
  );
}

function PriorityBar({
  label,
  count,
  width,
  className,
}: {
  label: string;
  count: number;
  width: string;
  className: string;
}) {
  return (
    <div>
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10px] font-medium tracking-wider text-slate-500">
          {label}
        </span>
        <span className="text-xs text-slate-400">{count}</span>
      </div>

      <div className="h-2 overflow-hidden rounded-full bg-slate-900">
        <div
          className={`h-full rounded-full ${className}`}
          style={{ width }}
        />
      </div>
    </div>
  );
}

function ThreatBadge({ value }: { value: string }) {
  const styles: Record<string, string> = {
    ACTIVE: "bg-rose-500/10 text-rose-400",
    ELEVATED: "bg-amber-500/10 text-amber-400",
    LOW: "bg-emerald-500/10 text-emerald-400",
  };

  return (
    <span
      className={`rounded-md px-2 py-1 text-[9px] font-medium tracking-wider ${
        styles[value] ?? "bg-slate-800 text-slate-400"
      }`}
    >
      {value}
    </span>
  );
}

function PriorityBadge({ value }: { value: string }) {
  const styles: Record<string, string> = {
    HIGH: "bg-rose-500/10 text-rose-400",
    MEDIUM: "bg-amber-500/10 text-amber-400",
    LOW: "bg-emerald-500/10 text-emerald-400",
  };

  return (
    <span
      className={`rounded-md px-2 py-1 text-[9px] font-medium tracking-wider ${
        styles[value] ?? "bg-slate-800 text-slate-400"
      }`}
    >
      {value}
    </span>
  );
}

export default App;



