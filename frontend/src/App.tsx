import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BookOpen,
  ChevronRight,
  CircleDot,
  Database,
  FileText,
  LayoutDashboard,
  PlusCircle,
  Radar,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Siren,
  Target,
  Users,
  Zap,
} from "lucide-react";

import { getFindings } from "./api/findings";
import type { Finding } from "./api/findings";
import Findings from "./pages/Findings";
import Investigation from "./pages/Investigation";
import Assets from "./pages/Assets";
import FindingIntake from "./pages/FindingIntake";
import EngineHealth from "./pages/EngineHealth";
import Reports from "./pages/Reports";
import ThreatIntelligence from "./pages/ThreatIntelligence";
import DecisionCenter from "./pages/DecisionCenter";
import DecisionLab from "./pages/DecisionLab";
import RiskMatrix from "./pages/RiskMatrix";
import RiskOperations from "./pages/RiskOperations";
import RiskAudit from "./pages/RiskAudit";
import PageContainer from "./components/PageContainer";
import ThemeToggle from "./components/ThemeToggle";
import AlertBell from "./components/AlertBell";
import GuideTour from "./components/GuideTour";
import type { Alert } from "./api/alerts";
import { useAsyncData } from "./hooks/useAsyncData";
import { epssLabel, exposureLabel, kevLabel } from "./lib/format";

type Page = "dashboard" | "risk-audit" | "findings" | "assets" | "add-finding" | "engine-health" | "threat-intelligence" | "decision-center" | "decision-lab" | "analysis" | "risk-operations" | "reports";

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
      className={`group flex w-full items-center gap-3 rounded-lg border px-3 py-2.5 text-sm transition ${
        active
          ? "border-cyan-400/15 bg-cyan-400/[0.07] text-cyan-300"
          : "border-transparent text-slate-500 hover:bg-white/[0.025] hover:text-slate-200"
      }`}
    >
      {React.cloneElement(icon, {
        className: `h-[17px] w-[17px] ${
          active ? "text-cyan-300" : "text-slate-600 group-hover:text-slate-300"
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
      className={`inline-flex rounded-md border px-2 py-1 text-[10.5px] font-bold tracking-[0.12em] ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function StatCard({
  label,
  value,
  detail,
  icon,
  accent = "cyan",
}: {
  label: string;
  value: string | number;
  detail: string;
  icon: React.ReactNode;
  accent?: "cyan" | "red" | "amber" | "emerald";
}) {
  const accents = {
    cyan: "border-cyan-400/10 text-cyan-300",
    red: "border-red-400/10 text-red-300",
    amber: "border-amber-400/10 text-amber-300",
    emerald: "border-emerald-400/10 text-emerald-300",
  };

  return (
    <div className={`rounded-xl border bg-surface p-5 ${accents[accent]}`}>
      <div className="flex items-center justify-between">
        <span className="text-[10.5px] font-semibold uppercase tracking-[0.18em] text-slate-600">
          {label}
        </span>
        <span className="opacity-70">{icon}</span>
      </div>

      <div className="mt-4 text-3xl font-semibold tracking-tight text-white">
        {value}
      </div>

      <div className="mt-2 text-xs text-slate-600">{detail}</div>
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
  const threatSignalCount = findings.filter(
    (f) =>
      f.epss_score !== null ||
      f.kev_listed ||
      f.cti_available,
  ).length;
  const internetFacing = findings.filter((f) => f.internet_facing).length;

  const averageScore = findings.length
    ? Math.round(
        findings.reduce((sum, finding) => sum + finding.astra_score, 0) /
          findings.length,
      )
    : 0;

  const modelVersion =
    findings.find((finding) => finding.model_version)?.model_version ?? null;

  const averageConfidence = findings.length
    ? Math.round(
        findings.reduce((sum, finding) => sum + finding.confidence, 0) /
          findings.length,
      )
    : 0;

  const highest = useMemo(
    () =>
      [...findings].sort((a, b) => b.astra_score - a.astra_score)[0] ?? null,
    [findings],
  );

  if (loading) {
    return (
      <div className="p-6 lg:p-8">
        <div className="rounded-xl border border-slate-800 bg-surface p-12 text-center">
          <Activity className="mx-auto mb-3 animate-pulse text-cyan-400" size={24} />
          <p className="text-sm text-slate-400">
            Initialising ASTRA intelligence layer...
          </p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 lg:p-8">
        <div className="rounded-xl border border-red-500/20 bg-red-500/[0.04] p-10 text-center">
          <AlertTriangle className="mx-auto mb-3 text-red-400" size={26} />
          <p className="text-sm text-red-300">{error}</p>
        </div>
      </div>
    );
  }

  return (
    <PageContainer
      eyebrow="Security decision environment"
      icon={<Radar size={13} />}
      title="Command Center"
      description="Context-aware vulnerability prioritisation using technical, threat and environmental security signals."
      actions={
        <>
            <div className="rounded-lg border border-slate-800 bg-surface px-4 py-3">
              <div className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                Reasoning engine
              </div>
              <div className="mt-1 flex items-center gap-2 text-[11px] font-medium text-emerald-300">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                OPERATIONAL
              </div>
            </div>

            <div className="rounded-lg border border-cyan-400/10 bg-cyan-400/[0.03] px-4 py-3">
              <div className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                Decision model
              </div>
              <div className="mt-1 text-[11px] text-cyan-300">
                RULE-BASED · {modelVersion ? `MODEL ${modelVersion}` : "NOT ASSESSED"}
              </div>
            </div>
        </>
      }
    >
        <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            label="Total findings"
            value={findings.length}
            detail={`${highCount} high · ${mediumCount} medium · ${lowCount} low`}
            icon={<ShieldAlert size={16} />}
          />

          <StatCard
            label="Average ASTRA score"
            value={averageScore}
            detail="Contextual prioritisation score"
            icon={<Activity size={16} />}
            accent="amber"
          />

          <StatCard
            label="Threat signals"
            value={threatSignalCount}
            detail={`${internetFacing} internet-facing findings`}
            icon={<Zap size={16} />}
            accent="red"
          />

          <StatCard
            label="Assessment confidence"
            value={`${averageConfidence}%`}
            detail="Available intelligence coverage"
            icon={<Target size={16} />}
            accent="emerald"
          />
        </section>

        <section className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-surface">
          <div className="flex flex-col justify-between gap-2 border-b border-slate-800 px-6 py-5 md:flex-row md:items-center">
            <div>
              <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                <CircleDot size={13} />
                Decision intelligence
              </div>
              <h2 className="mt-2 text-lg font-medium text-white">
                Highest-priority assessment
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Signals contributing to ASTRA's current recommendation.
              </p>
            </div>

            {highest && <PriorityBadge priority={highest.priority} />}
          </div>

          {highest ? (
            <div className="grid lg:grid-cols-[1fr_0.9fr]">
              <div className="border-b border-slate-800 p-6 lg:border-b-0 lg:border-r">
                <div className="flex items-start justify-between gap-5">
                  <div className="min-w-0">
                    <div className="text-[10.5px] uppercase tracking-[0.18em] text-slate-600">
                      Vulnerability
                    </div>

                    <div className="mt-2 truncate text-xl font-semibold text-white">
                      {highest.cve_id ?? "Unidentified vulnerability"}
                    </div>

                    <div className="mt-2 text-xs text-slate-500">
                      {highest.asset_name}
                      {highest.asset_ip ? ` · ${highest.asset_ip}` : " · IP unavailable"}
                    </div>
                  </div>

                  <div className="shrink-0 text-right">
                    <div className="text-[10px] uppercase tracking-[0.18em] text-slate-600">
                      ASTRA score
                    </div>
                    <div className="mt-1 text-3xl font-semibold text-cyan-300">
                      {highest.astra_score}
                      <span className="text-sm font-normal text-slate-600">
                        /100
                      </span>
                    </div>
                  </div>
                </div>

                <div className="mt-7 grid grid-cols-2 gap-2">
                  <div className="rounded-lg border border-slate-800 bg-inset p-3">
                    <div className="text-[10px] uppercase tracking-[0.15em] text-slate-600">
                      CVSS
                    </div>
                    <div className="mt-1 text-sm font-medium text-white">
                      {highest.cvss_score ?? "N/A"}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-inset p-3">
                    <div className="text-[10px] uppercase tracking-[0.15em] text-slate-600">
                      EPSS
                    </div>
                    <div className="mt-1 text-sm font-medium text-white">
                      {epssLabel(highest.epss_score)}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-inset p-3">
                    <div className="text-[10px] uppercase tracking-[0.15em] text-slate-600">
                      KEV
                    </div>
                    <div
                      className={`mt-1 text-sm font-medium ${
                        highest.kev_listed
                          ? "text-red-300"
                          : "text-slate-400"
                      }`}
                    >
                      {kevLabel(highest.kev_listed)}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-inset p-3">
                    <div className="text-[10px] uppercase tracking-[0.15em] text-slate-600">
                      Exposure
                    </div>
                    <div className="mt-1 text-sm font-medium text-white">
                      {exposureLabel(highest.internet_facing)}
                    </div>
                  </div>
                </div>

                <button
                  onClick={() => onInvestigate(highest)}
                  className="mt-5 flex w-full items-center justify-between rounded-lg border border-cyan-400/15 bg-cyan-400/[0.04] px-4 py-3 text-xs font-medium text-cyan-300 transition hover:border-cyan-400/30 hover:bg-cyan-400/[0.08]"
                >
                  Open investigation
                  <ChevronRight size={15} />
                </button>
              </div>

              <div className="p-6">
                <div className="text-[10.5px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                  Assessment rationale
                </div>

                <div className="mt-4 space-y-2.5">
                  {highest.reasons.length ? (
                    highest.reasons.slice(0, 5).map((reason, index) => (
                      <div
                        key={`${reason}-${index}`}
                        className="flex gap-3 rounded-lg border border-slate-800 bg-inset p-3"
                      >
                        <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-cyan-400/[0.06] text-[10.5px] font-semibold text-cyan-400">
                          {String(index + 1).padStart(2, "0")}
                        </div>

                        <span className="text-xs leading-5 text-slate-400">
                          {reason}
                        </span>
                      </div>
                    ))
                  ) : (
                    <div className="rounded-lg border border-slate-800 p-4 text-xs text-slate-600">
                      No reasoning factors recorded.
                    </div>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="p-12 text-center text-sm text-slate-600">
              No findings available.
            </div>
          )}
        </section>

        <div className="mt-6 grid gap-6 xl:grid-cols-[1.4fr_0.6fr]">
          <section className="rounded-xl border border-slate-800 bg-surface">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-sm font-medium text-white">
                  Analyst attention queue
                </h2>
                <p className="mt-1 text-[11px] text-slate-600">
                  Current findings available for investigation
                </p>
              </div>

              <span className="rounded-md border border-slate-800 px-2 py-1 text-[10.5px] uppercase tracking-wider text-slate-600">
                {findings.length} findings
              </span>
            </div>

            <div className="divide-y divide-slate-800">
              {findings.length ? (
                findings.map((finding) => (
                  <button
                    key={finding.finding_id ?? `${finding.cve_id}-${finding.asset_name}`}
                    onClick={() => onInvestigate(finding)}
                    className="group flex w-full items-center gap-4 px-5 py-4 text-left transition hover:bg-white/[0.02]"
                  >
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-800 bg-inset">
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
                        <span className="truncate text-xs font-medium text-slate-200">
                          {finding.cve_id ?? finding.title ?? "Unidentified finding"}
                        </span>
                        <PriorityBadge priority={finding.priority} />
                      </div>

                      <div className="mt-1 truncate text-[11px] text-slate-600">
                        {finding.asset_name}
                        {finding.asset_ip ? ` · ${finding.asset_ip}` : ""}
                      </div>
                    </div>

                    <div className="hidden text-right sm:block">
                      <div className="text-[10px] uppercase tracking-wider text-slate-500">
                        Confidence
                      </div>
                      <div className="mt-1 text-xs text-slate-400">
                        {finding.confidence}%
                      </div>
                    </div>

                    <ChevronRight
                      size={14}
                      className="text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-slate-400"
                    />
                  </button>
                ))
              ) : (
                <div className="p-10 text-center text-xs text-slate-600">
                  No findings available.
                </div>
              )}
            </div>
          </section>

          <section className="rounded-xl border border-slate-800 bg-surface">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-medium text-white">
                Priority distribution
              </h2>
              <p className="mt-1 text-[11px] text-slate-600">
                Current ASTRA recommendations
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
                    <div className="mb-2 flex justify-between text-[10.5px] uppercase tracking-[0.15em]">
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
                <Activity size={15} className="mt-0.5 shrink-0 text-cyan-400" />
                <p className="text-[11px] leading-5 text-slate-500">
                  ASTRA separates technical severity from contextual priority
                  and records the evidence supporting each recommendation.
                </p>
              </div>
            </div>
          </section>
        </div>
    </PageContainer>
  );
}

const GUIDE_DONE_KEY = "astra-guide-done";

const PAGE_TITLES: Record<Page, string> = {
  dashboard: "Command Center",
  "risk-audit": "Risk Register Audit",
  findings: "Findings",
  assets: "Asset Intelligence",
  "add-finding": "Add Finding",
  "threat-intelligence": "Threat Intelligence",
  analysis: "Analysis",
  "decision-center": "Decision Center",
  "decision-lab": "Decision Lab",
  "risk-operations": "Risk Operations",
  reports: "Reports",
  "engine-health": "Engine Health",
};

function App() {
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [page, setPage] = useState<Page>("dashboard");
  // Reloaded after anything that changes findings (new finding, upload,
  // review, intelligence refresh) so every page shows current data.
  const {
    data: findingsData,
    error,
    loading: findingsLoading,
    reload: reloadFindings,
  } = useAsyncData(() => getFindings(), [], "Unable to load findings");

  const findings = useMemo(() => findingsData?.findings ?? [], [findingsData]);
  const loading = findingsLoading && !findingsData;

  // Kept in a ref so `navigate` stays stable for the guide and alerts.
  const findingsRef = useRef<Finding[]>([]);
  useEffect(() => {
    findingsRef.current = findings;
  }, [findings]);

  const navigate = useCallback((nextPage: Page) => {
    if (nextPage === "risk-operations") {
      // Risk Operations works on one finding; default to the first.
      setSelectedFinding((current) => current ?? findingsRef.current[0] ?? null);
    } else {
      setSelectedFinding(null);
    }
    setPage(nextPage);
  }, []);

  // The guide opens by itself on the first visit.
  const [guideStep, setGuideStep] = useState<number | null>(() => {
    try {
      return localStorage.getItem(GUIDE_DONE_KEY) ? null : 0;
    } catch {
      return 0;
    }
  });

  const closeGuide = useCallback(() => {
    setGuideStep(null);
    try {
      localStorage.setItem(GUIDE_DONE_KEY, "1");
    } catch {
      // Without storage the guide simply shows again next time.
    }
  }, []);

  const openAlert = (alert: Alert) => {
    if (alert.target === "decision-center") {
      navigate("decision-center");
      return;
    }
    const finding = findings.find((item) => item.finding_id === alert.finding_id);
    if (finding) {
      setSelectedFinding(finding);
      setPage("findings");
    } else {
      // Not loaded yet: show the refreshed list instead.
      reloadFindings();
      navigate("findings");
    }
  };

  return (
    <div className="min-h-screen bg-canvas text-slate-200">
      <div className="flex min-h-screen">
        <aside className="hidden w-[260px] shrink-0 border-r border-slate-800/80 bg-sidebar lg:flex lg:flex-col">
          <div className="border-b border-slate-800/80 px-5 py-5">
            <div className="flex items-center gap-3">
              <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/[0.06]">
                <Shield className="text-cyan-300" size={20} />
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-cyan-300" />
              </div>

              <div>
                <div className="text-base font-semibold tracking-[0.16em] text-white">
                  ASTRA
                </div>
                <div className="mt-0.5 text-[10px] uppercase tracking-[0.17em] text-slate-600">
                  Security reasoning platform
                </div>
              </div>
            </div>

            <div className="mt-4 rounded-lg border border-slate-800 bg-canvas px-3 py-2.5">
              <div className="text-[10px] leading-4 uppercase tracking-[0.15em] text-slate-500">
                Adaptive Security Threat Reasoning and Assessment
              </div>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-4">
            <div className="mb-3 px-3 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-slate-500">
              Operations
            </div>

            <div className="space-y-1">
              <NavItem
                icon={<LayoutDashboard />}
                label="Command Center"
                active={page === "dashboard"}
                onClick={() => navigate("dashboard")}
              />

              <NavItem
                icon={<Siren />}
                label="Risk Audit"
                active={page === "risk-audit"}
                onClick={() => navigate("risk-audit")}
              />

              <NavItem
                icon={<Search />}
                label="Findings"
                active={page === "findings"}
                onClick={() => navigate("findings")}
              />

              <NavItem
                icon={<Database />}
                label="Asset Intelligence"
                active={page === "assets"}
                onClick={() => navigate("assets")}
              />

              <NavItem
                icon={<PlusCircle />}
                label="Add Finding"
                active={page === "add-finding"}
                onClick={() => navigate("add-finding")}
              />

              <NavItem
                icon={<Activity />}
                label="Threat Intelligence"
                active={page === "threat-intelligence"}
                onClick={() => navigate("threat-intelligence")}
              />
              <NavItem
  icon={<BarChart3 />}
  label="Analysis"
  active={page === "analysis"}
  onClick={() => {
    setPage("analysis");
    setSelectedFinding(null);
  }}
/>
            </div>

            <div className="mb-3 mt-8 px-3 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-slate-500">
              Governance
            </div>

            <div className="space-y-1">
              <NavItem
  icon={<Users />}
  label="Decision Center"
  active={page === "decision-center"}
  onClick={() => navigate("decision-center")}
/>
              <NavItem
                icon={<Activity />}
                label="Decision Lab"
                active={page === "decision-lab"}
                onClick={() => navigate("decision-lab")}
              />
              <NavItem
                icon={<Target />}
                label="Risk Operations"
                active={page === "risk-operations"}
                onClick={() => navigate("risk-operations")}
              />
              <NavItem icon={<FileText />} label="Reports"
                active={page === "reports"}
                onClick={() => navigate("reports")} />
              <NavItem icon={<Settings />} label="Engine Health" active={page === "engine-health"} onClick={() => navigate("engine-health")} />
            </div>
          </div>

          <div className="border-t border-slate-800/80 p-4">
            <div className="rounded-lg border border-slate-800 bg-canvas p-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                  <span className="text-[11px] font-medium text-slate-400">
                    Reasoning engine
                  </span>
                </div>
                <span className="text-[10px] font-medium text-emerald-400">
                  ONLINE
                </span>
              </div>

              <div className="mt-2 text-[10.5px] leading-4 text-slate-500">
                Transparent rule-based reasoning
                <br />
                Human-in-the-loop architecture
              </div>
            </div>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="relative z-40 flex h-14 shrink-0 items-center justify-between border-b border-slate-800/70 bg-field/95 px-5 backdrop-blur-xl lg:px-7">
            <div className="flex items-center gap-3 text-[10.5px] uppercase tracking-[0.18em]">
              <span className="text-slate-600">ASTRA</span>
              <ChevronRight size={11} className="text-slate-500" />
              <span className="text-slate-400">
                {PAGE_TITLES[page]}
              </span>
              {page === "findings" && selectedFinding && (
                <>
                  <ChevronRight size={11} className="text-slate-500" />
                  <span className="text-slate-400">Investigation</span>
                </>
              )}
            </div>

            <div className="flex items-center gap-4">
              <div className="hidden items-center gap-2 text-[10px] uppercase tracking-[0.16em] text-slate-500 sm:flex">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Local analysis
              </div>

              <div className="h-4 w-px bg-slate-800" />

              <div className="flex items-center gap-2 text-[10.5px] text-slate-600">
                <Shield size={13} />
                ASTRA v0.2.0
              </div>

              <button
                type="button"
                onClick={() => setGuideStep(0)}
                className="flex h-8 items-center gap-1.5 rounded-lg border border-slate-800 px-2.5 text-[11px] font-medium text-slate-400 transition hover:border-cyan-400/20 hover:text-cyan-300"
              >
                <BookOpen size={13} />
                Guide
              </button>

              <AlertBell onOpen={openAlert} onNewAlerts={reloadFindings} />

              <ThemeToggle />
            </div>
          </header>

          <main className="flex-1 overflow-auto">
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
          ) : page === "analysis" ? (
              <RiskMatrix
                findings={findings}
                onInvestigate={(finding) => {
                  setSelectedFinding(finding);
                  setPage("findings");
                }}
              />
          ) : page === "risk-audit" ? (
            <RiskAudit
              onOpenDecisions={() => navigate("decision-center")}
              onDataChanged={reloadFindings}
            />
          ) : page === "decision-center" ? (
              <DecisionCenter />
          ) : page === "decision-lab" ? (
            <DecisionLab findings={findings} />
          ) : page === "assets" ? (
              <Assets findings={findings} />
          ) : page === "risk-operations" ? (
            <PageContainer
              eyebrow="Remediation governance"
              icon={<Target size={13} />}
              title="Risk Operations"
              description="Record attack paths, remediation actions and SLA due dates for a finding."
              actions={
                findings.length > 0 && (
                  <select
                    value={selectedFinding?.finding_id ?? ""}
                    onChange={(event) =>
                      setSelectedFinding(
                        findings.find(
                          (finding) => finding.finding_id === event.target.value,
                        ) ?? null,
                      )
                    }
                    className="h-10 min-w-[280px] rounded-lg border border-slate-800 bg-field px-3 text-xs text-slate-300 outline-none focus:border-cyan-400/30"
                  >
                    {findings.map((finding) => (
                      <option key={finding.finding_id} value={finding.finding_id}>
                        {finding.title ?? finding.cve_id ?? finding.finding_id}
                      </option>
                    ))}
                  </select>
                )
              }
            >
              {selectedFinding ? (
                <RiskOperations
                  key={selectedFinding.finding_id}
                  findingId={selectedFinding.finding_id}
                  priority={selectedFinding.priority}
                />
              ) : (
                <div className="rounded-xl border border-slate-800 bg-surface p-6 text-sm text-slate-500">
                  Add a finding first to manage attack paths, remediation and SLA.
                </div>
              )}
            </PageContainer>
          ) : page === "add-finding" ? (
              <FindingIntake
                onInvestigate={() => {
                  reloadFindings();
                  setPage("findings");
                }}
              />
          ) : page === "threat-intelligence" ? (
              <ThreatIntelligence findings={findings} onDataChanged={reloadFindings} />
          ) : page === "reports" ? (
              <Reports findings={findings} />
          ) : page === "engine-health" ? (
            <EngineHealth />
          ) : selectedFinding ? (
                <Investigation
                  finding={selectedFinding}
                  onBack={() => {
                    setSelectedFinding(null);
                    reloadFindings();
                  }}
                />
              ) : (
                <Findings
                  findings={findings}
                  onInvestigate={(finding) => setSelectedFinding(finding)}
                />
          )}
          </main>
        </div>
      </div>

      {guideStep !== null && (
        <GuideTour
          step={guideStep}
          onStep={setGuideStep}
          onNavigate={navigate}
          onClose={closeGuide}
        />
      )}
    </div>
  );
}

export default App;













