import { useCallback, useEffect, useMemo, useState } from "react";
import { BookOpen, ChevronRight, Command, Menu, PlayCircle, RefreshCw, Target, Upload } from "lucide-react";

import { AstraMark } from "./components/AstraMark";

import { getFindings, getHealth, isActive } from "./api/findings";
import type { HealthReport } from "./api/findings";
import type { Alert } from "./api/alerts";
import { apiRequest } from "./lib/api";
import { PAGE_INFO } from "./lib/routes";
import type { Page } from "./lib/routes";
import { useAsyncData } from "./hooks/useAsyncData";
import { DATA_CHANGED } from "./api/deletion";
import { useRoute } from "./hooks/useRoute";

import CommandCenter from "./pages/CommandCenter";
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
import Users from "./pages/Users";
import SoftwareJourney from "./pages/SoftwareJourney";
import FixTracker from "./pages/FixTracker";
import Evidence from "./pages/Evidence";
import SignIn from "./components/SignIn";
import UserMenu from "./components/UserMenu";
import { authEnabled, getUser, onSignedOut, restoreSession, setUser } from "./lib/auth";
import type { User } from "./lib/auth";

import PageContainer from "./components/PageContainer";
import ThemeToggle from "./components/ThemeToggle";
import AlertBell from "./components/AlertBell";
import GuideTour from "./components/GuideTour";
import Sidebar from "./components/Sidebar";
import type { NavBadges } from "./components/Sidebar";
import CommandPalette from "./components/CommandPalette";
import AskAstra from "./components/AskAstra";
import type { PaletteAction } from "./components/CommandPalette";
import { ToastProvider, useToast } from "./components/Toast";

const GUIDE_DONE_KEY = "astra-guide-done";
const SIDEBAR_KEY = "astra-sidebar-collapsed";

function readFlag(key: string): boolean {
  try {
    return localStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}

function writeFlag(key: string, value: boolean) {
  try {
    localStorage.setItem(key, value ? "1" : "0");
  } catch {
    // Storage unavailable: the preference lasts for this session only.
  }
}

interface Governance {
  count: number;
  stale: number;
  decisions: {
    finding_id: string;
    title: string | null;
    cve_id: string | null;
    decision: string;
    decided_at: string;
    status: "stale" | "valid";
    explanation: string[];
  }[];
}

interface RefreshStatus {
  running: boolean;
  progress: { done: number; total: number } | null;
  last_result: { checked: number; changed: number; failed: number; decisions_flagged: number } | null;
}

function Shell() {
  const toast = useToast();
  const { route, go } = useRoute();
  const page = route.page;

  // Reloaded after anything that changes findings (new finding, upload,
  // review, intelligence refresh) so every page shows current data.
  const {
    data: findingsData,
    error,
    loading: findingsLoading,
    reload: reloadFindings,
  } = useAsyncData(() => getFindings(), [], "Unable to load findings");
  const findings = useMemo(() => findingsData?.findings ?? [], [findingsData]);
  const activeFindings = useMemo(() => findings.filter(isActive), [findings]);
  const loading = findingsLoading && !findingsData;

  const findingsVersion = useMemo(
    () => findings.map((finding) => `${finding.finding_id}:${finding.updated_at}`).join("|"),
    [findings],
  );
  // Deleting anything (a finding, an upload, everything) reloads the findings.
  useEffect(() => {
    const onChanged = () => reloadFindings();
    window.addEventListener(DATA_CHANGED, onChanged);
    return () => window.removeEventListener(DATA_CHANGED, onChanged);
  }, [reloadFindings]);

  const { data: governance } = useAsyncData<Governance>(
    (signal) => apiRequest<Governance>("/api/governance/decisions", { signal }),
    [findingsVersion],
  );

  // Set while a threat-intelligence refresh is running (see below).
  const [watching, setWatching] = useState(false);
  const [progress, setProgress] = useState<RefreshStatus["progress"]>(null);

  // Health is polled so the sidebar never shows a status it has not checked.
  const [health, setHealth] = useState<HealthReport | null>(null);
  const [healthError, setHealthError] = useState(false);
  useEffect(() => {
    let cancelled = false;
    const check = () =>
      getHealth().then(
        (report) => {
          if (!cancelled) {
            setHealth(report);
            setHealthError(false);
            // A refresh started elsewhere (schedule, CLI) is watched too.
            if (report.components.intelligence_refresh.status === "running") setWatching(true);
          }
        },
        () => {
          if (!cancelled) setHealthError(true);
        },
      );
    check();
    const timer = window.setInterval(check, 60_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [findingsVersion]);

  const [collapsed, setCollapsed] = useState(() => readFlag(SIDEBAR_KEY));
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [askOpen, setAskOpen] = useState(false);
  const [askSeed, setAskSeed] = useState<{ question: string; nonce: number } | null>(null);
  const openAsk = useCallback((question?: string) => {
    if (question) setAskSeed({ question, nonce: Date.now() });
    setAskOpen(true);
  }, []);
  const [demoLoading, setDemoLoading] = useState(false);

  // While a threat-intelligence refresh runs, findings are reloaded every few
  // seconds so scores visibly update, and a summary is shown at the end.
  useEffect(() => {
    if (!watching) return;
    let cancelled = false;
    const tick = async () => {
      try {
        const status = await apiRequest<RefreshStatus>("/api/intelligence/status");
        if (cancelled) return;
        reloadFindings();
        setProgress(status.progress);
        if (!status.running) {
          setWatching(false);
          setProgress(null);
          const result = status.last_result;
          if (result) {
            toast({
              tone: result.decisions_flagged ? "warning" : "success",
              title: "Threat intelligence refreshed",
              message: `${result.checked} findings checked, ${result.changed} re-prioritised${
                result.decisions_flagged ? `, ${result.decisions_flagged} risk decisions flagged for re-review` : ""
              }${result.failed ? `, ${result.failed} failed` : ""}.`,
              action: result.decisions_flagged
                ? { label: "Open Decision Center", onClick: () => window.location.assign("#/decision-center") }
                : undefined,
              duration: 9000,
            });
          }
        }
      } catch {
        if (!cancelled) setWatching(false);
      }
    };
    const timer = window.setInterval(tick, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [watching, reloadFindings, toast]);

  const [guideStep, setGuideStep] = useState<number | null>(() => (readFlag(GUIDE_DONE_KEY) ? null : 0));
  const closeGuide = useCallback(() => {
    setGuideStep(null);
    writeFlag(GUIDE_DONE_KEY, true);
  }, []);

  const navigate = useCallback(
    (next: Page, options?: { findingId?: string | null; view?: string | null }) => go(next, options),
    [go],
  );

  // Ctrl/Cmd+K anywhere, or "/" when not typing, opens the palette.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const typing = (event.target as HTMLElement | null)?.closest("input, textarea, select, [contenteditable]");
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "j") {
        event.preventDefault();
        setAskOpen((open) => !open);
      } else if (event.key === "/" && !typing) {
        event.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const loadDemo = useCallback(async () => {
    setDemoLoading(true);
    try {
      const result = await apiRequest<{ findings: number; assets: number; decisions: number }>("/api/demo/load", {
        method: "POST",
      });
      reloadFindings();
      setWatching(true);
      toast({
        tone: "success",
        title: "Demo environment loaded",
        message: `${result.findings} findings, ${result.assets} assets and ${result.decisions} risk decisions. Live threat intelligence is being fetched in the background.`,
        action: { label: "Open Threat Intelligence", onClick: () => navigate("threat-intelligence") },
        duration: 8000,
      });
    } catch (err) {
      toast({ tone: "error", title: "Demo data could not be loaded", message: err instanceof Error ? err.message : undefined });
    } finally {
      setDemoLoading(false);
    }
  }, [navigate, reloadFindings, toast]);

  const refreshIntel = useCallback(async () => {
    try {
      const result = await apiRequest<{ status: string }>("/api/intelligence/refresh", { method: "POST" });
      setWatching(true);
      toast({
        tone: "info",
        title: result.status === "already_running" ? "A refresh is already running" : "Threat intelligence refresh started",
        message: "NVD, EPSS and CISA KEV are re-checked for every open finding. Changes appear in the alert bell.",
        action: { label: "Watch progress", onClick: () => navigate("threat-intelligence") },
      });
    } catch (err) {
      toast({ tone: "error", title: "Refresh could not start", message: err instanceof Error ? err.message : undefined });
    }
  }, [navigate, toast]);

  const paletteActions = useMemo<PaletteAction[]>(
    () => [
      { id: "ask", label: "Ask ASTRA a question", hint: "Priorities, exploited CVEs, accepted risks", icon: <AstraMark size={14} />, run: () => openAsk() },
      { id: "add", label: "Upload a VAPT report or add a finding", hint: "Bring in new findings", icon: <Upload size={14} />, run: () => navigate("add-finding") },
      { id: "review", label: "Show findings awaiting review", hint: "Your review queue", icon: <Target size={14} />, run: () => navigate("findings", { view: "review" }) },
      { id: "refresh", label: "Refresh threat intelligence now", hint: "Re-check NVD, EPSS and CISA KEV", icon: <RefreshCw size={14} />, run: refreshIntel },
      { id: "demo", label: "Load demo environment", hint: "Fictional company, real CVEs", icon: <PlayCircle size={14} />, run: loadDemo },
      { id: "guide", label: "Open the guided tour", hint: "Walk through every page", icon: <BookOpen size={14} />, run: () => setGuideStep(0) },
    ],
    [loadDemo, navigate, openAsk, refreshIntel],
  );

  const badges = useMemo<NavBadges>(() => {
    const awaiting = activeFindings.filter((f) => f.review_status !== "reviewed" || f.requires_review).length;
    const assetsWithoutContext = new Set(
      activeFindings
        .filter((f) => f.internet_facing === null || !f.asset_criticality)
        .map((f) => f.asset_name.toLowerCase()),
    ).size;
    return {
      findings: { value: awaiting, tone: "warn", title: `${awaiting} awaiting review` },
      assets: { value: assetsWithoutContext, tone: "neutral", title: `${assetsWithoutContext} assets without context` },
      "decision-center": { value: governance?.stale ?? 0, tone: "alert", title: `${governance?.stale ?? 0} stale risk decisions` },
    };
  }, [activeFindings, governance]);

  const openAlert = (alert: Alert) => {
    if (alert.target === "decision-center") {
      navigate("decision-center");
      return;
    }
    reloadFindings();
    navigate("findings", { findingId: alert.finding_id });
  };

  const investigated = route.page === "findings" && route.findingId
    ? findings.find((finding) => finding.finding_id === route.findingId) ?? null
    : null;

  const riskOpsFinding = page === "risk-operations"
    ? findings.find((finding) => finding.finding_id === route.findingId) ?? activeFindings[0] ?? findings[0] ?? null
    : null;

  let content;
  switch (page) {
    case "dashboard":
      content = (
        <CommandCenter
          findings={findings}
          loading={loading}
          error={error}
          governance={governance}
          onNavigate={navigate}
          onOpenPalette={() => setPaletteOpen(true)}
          onAsk={openAsk}
          onLoadDemo={loadDemo}
          demoLoading={demoLoading}
        />
      );
      break;
    case "analysis":
      content = <RiskMatrix findings={activeFindings} onInvestigate={(f) => navigate("findings", { findingId: f.finding_id })} />;
      break;
    case "risk-audit":
      content = <RiskAudit onOpenDecisions={() => navigate("decision-center")} onDataChanged={reloadFindings} />;
      break;
    case "decision-center":
      content = <DecisionCenter />;
      break;
    case "decision-lab":
      content = <DecisionLab findings={activeFindings} />;
      break;
    case "assets":
      content = (
        <Assets
          findings={findings}
          onChanged={reloadFindings}
          onOpenFinding={(id) => navigate("findings", { findingId: id })}
        />
      );
      break;
    case "risk-operations":
      content = (
        <PageContainer
          eyebrow="Remediation governance"
          icon={<Target size={13} />}
          title="Risk Operations"
          description="Record attack paths, remediation actions and SLA due dates for a finding."
          actions={
            findings.length > 0 && (
              <select
                value={riskOpsFinding?.finding_id ?? ""}
                onChange={(event) => navigate("risk-operations", { findingId: event.target.value })}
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
          {riskOpsFinding ? (
            <RiskOperations key={riskOpsFinding.finding_id} findingId={riskOpsFinding.finding_id} priority={riskOpsFinding.priority} />
          ) : (
            <div className="rounded-xl border border-slate-800 bg-surface p-6 text-sm text-slate-500">
              Add a finding first to manage attack paths, remediation and SLA.
            </div>
          )}
        </PageContainer>
      );
      break;
    case "add-finding":
      content = (
        <FindingIntake
          onDataChanged={reloadFindings}
          onInvestigate={(findingId?: string) => {
            reloadFindings();
            navigate("findings", findingId ? { findingId } : undefined);
          }}
          onOpenReports={() => navigate("reports")}
          onOpenJourney={() => navigate("software")}
        />
      );
      break;
    case "threat-intelligence":
      content = <ThreatIntelligence findings={activeFindings} onDataChanged={reloadFindings} />;
      break;
    case "reports":
      content = (
        <Reports
          findings={findings}
          onInvestigate={(findingId) => navigate("findings", { findingId })}
        />
      );
      break;
    case "engine-health":
      content = <EngineHealth />;
      break;
    case "evidence":
      content = <Evidence onOpenFinding={(id) => navigate("findings", { findingId: id })} />;
      break;
    case "fix-tracker":
      content = (
        <FixTracker
          onOpenFinding={(id) => navigate("findings", { findingId: id })}
          onAddFindings={() => navigate("add-finding")}
        />
      );
      break;
    case "software":
      content = <SoftwareJourney onOpenFinding={(id) => navigate("findings", { findingId: id })} />;
      break;
    case "users":
      content = getUser()?.role === "admin" ? <Users /> : <CommandCenterFallback onHome={() => navigate("dashboard")} />;
      break;
    case "findings":
      content = route.findingId ? (
        investigated ? (
          <Investigation
            key={investigated.finding_id}
            finding={investigated}
            onBack={() => {
              reloadFindings();
              if (window.history.length > 1) window.history.back();
              else navigate("findings");
            }}
            onChanged={reloadFindings}
            onNavigate={navigate}
          />
        ) : loading ? null : (
          <PageContainer eyebrow="Investigation" icon={<Target size={13} />} title="Finding not found">
            <div className="rounded-xl border border-slate-800 bg-surface p-6 text-sm text-slate-400">
              No finding with ID <span className="font-mono text-slate-200">{route.findingId}</span> exists.{" "}
              <button type="button" className="text-cyan-300" onClick={() => navigate("findings")}>
                Back to findings
              </button>
            </div>
          </PageContainer>
        )
      ) : (
        <Findings
          findings={findings}
          view={route.view}
          onViewChange={(view) => navigate("findings", { view })}
          onInvestigate={(finding) => navigate("findings", { findingId: finding.finding_id })}
        />
      );
      break;
  }

  const crumb = PAGE_INFO[page];

  return (
    <div className="min-h-screen bg-canvas text-slate-200">
      <div className="flex h-screen">
        <Sidebar
          page={page}
          onNavigate={(next) => navigate(next)}
          badges={badges}
          health={health}
          healthError={healthError}
          collapsed={collapsed}
          onToggleCollapsed={() => {
            setCollapsed((value) => {
              writeFlag(SIDEBAR_KEY, !value);
              return !value;
            });
          }}
          mobileOpen={mobileOpen}
          onCloseMobile={() => setMobileOpen(false)}
        />

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="relative z-40 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-800/70 bg-field/90 px-4 backdrop-blur-xl lg:px-7">
            <div className="flex min-w-0 items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                className="rounded-lg p-1.5 text-slate-400 transition hover:text-slate-200 lg:hidden"
                aria-label="Open menu"
              >
                <Menu size={18} />
              </button>
              <div className="flex min-w-0 items-center gap-2 text-[10.5px] uppercase tracking-[0.18em]">
                <button type="button" onClick={() => navigate("dashboard")} className="hidden text-slate-600 transition hover:text-slate-300 sm:inline">
                  ASTRA
                </button>
                <ChevronRight size={11} className="hidden text-slate-600 sm:inline" />
                <button
                  type="button"
                  onClick={() => navigate(page)}
                  className="truncate text-slate-400 transition hover:text-slate-200"
                >
                  {crumb.title}
                </button>
                {investigated && (
                  <>
                    <ChevronRight size={11} className="text-slate-600" />
                    <span className="truncate font-mono normal-case tracking-normal text-slate-300">
                      {investigated.cve_id ?? investigated.finding_id}
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2 sm:gap-3">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="hidden h-8 items-center gap-2 rounded-lg border border-slate-800 px-2.5 text-[11px] text-slate-500 transition hover:border-slate-700 hover:text-slate-300 md:flex"
              >
                <Command size={12} />
                Search
                <kbd>Ctrl K</kbd>
              </button>
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="rounded-lg p-1.5 text-slate-400 md:hidden"
                aria-label="Search"
              >
                <Command size={16} />
              </button>
              <button
                type="button"
                onClick={() => openAsk()}
                className="flex h-8 items-center gap-2 rounded-lg bg-cyan-400 px-3 text-[12px] font-semibold text-[var(--on-brand)] shadow-sm transition hover:bg-cyan-300"
                title="Ask ASTRA (Ctrl J)"
              >
                <AstraMark size={14} />
                <span className="hidden sm:inline">Ask ASTRA</span>
              </button>
              <button
                type="button"
                onClick={() => setGuideStep(0)}
                className="hidden h-8 items-center gap-1.5 rounded-lg border border-slate-800 px-2.5 text-[11px] font-medium text-slate-400 transition hover:border-cyan-400/20 hover:text-cyan-300 sm:flex"
              >
                <BookOpen size={13} />
                Guide
              </button>
              <AlertBell onOpen={openAlert} onNewAlerts={reloadFindings} />
              <ThemeToggle />
              {getUser() && <UserMenu user={getUser()!} onManageUsers={() => navigate("users")} />}
            </div>
          </header>

          {watching && (
            <div className="relative h-0.5 shrink-0 overflow-hidden bg-slate-800/60" role="progressbar" aria-label="Refreshing threat intelligence">
              <div
                className="absolute inset-y-0 left-0 bg-cyan-400 transition-all duration-700"
                style={{ width: progress?.total ? `${Math.max((progress.done / progress.total) * 100, 4)}%` : "30%" }}
              />
              <div className="skeleton absolute inset-0 rounded-none opacity-30" />
            </div>
          )}

          <main className="flex-1 overflow-auto">
            <div key={`${page}/${route.findingId ?? ""}`} className="animate-enter">
              {content}
            </div>
          </main>
        </div>
      </div>

      <AskAstra
        open={askOpen}
        seed={askSeed}
        context={{ findings, decisions: governance?.decisions ?? [] }}
        onClose={() => setAskOpen(false)}
        onNavigate={(next, options) => {
          setAskOpen(false);
          navigate(next, options);
        }}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        findings={findings}
        actions={paletteActions}
        onNavigate={navigate}
      />

      {guideStep !== null && (
        <GuideTour step={guideStep} onStep={setGuideStep} onNavigate={(next) => navigate(next)} onClose={closeGuide} />
      )}
    </div>
  );
}

/** A page the signed-in user may not open (e.g. Users for a non-admin). */
function CommandCenterFallback({ onHome }: { onHome: () => void }) {
  return (
    <div className="mx-auto max-w-lg p-10 text-center">
      <h1 className="text-xl font-semibold text-white">This page is for admins</h1>
      <p className="mt-2 text-sm text-slate-500">Ask an ASTRA admin if you need access.</p>
      <button type="button" onClick={onHome} className="mt-5 rounded-lg border border-slate-800 px-4 py-2 text-xs text-slate-300">
        Go to Command Center
      </button>
    </div>
  );
}

type AuthState =
  | { phase: "checking" }
  | { phase: "open" } // sign-in is off: local install
  | { phase: "signed-out"; notice?: string }
  | { phase: "signed-in"; user: User }
  | { phase: "unreachable" };

/**
 * On a deployment with sign-in (ASTRA_AUTH=on), show the sign-in page until
 * the user has a valid session. On a local install, go straight in.
 */
function AuthGate() {
  const [state, setState] = useState<AuthState>({ phase: "checking" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        if (!(await authEnabled())) {
          if (!cancelled) setState({ phase: "open" });
          return;
        }
        const user = await restoreSession();
        if (!cancelled) setState(user ? { phase: "signed-in", user } : { phase: "signed-out" });
      } catch {
        if (!cancelled) setState({ phase: "unreachable" });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  useEffect(
    () =>
      onSignedOut(() =>
        setState((current) =>
          current.phase === "open" ? current : { phase: "signed-out", notice: "You have been signed out." },
        ),
      ),
    [],
  );

  if (state.phase === "checking" || state.phase === "unreachable") {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-canvas px-6 text-center">
        <AstraMark size={28} className="text-cyan-300" />
        {state.phase === "checking" ? (
          <p className="text-sm text-slate-500">Connecting to ASTRA… a server that was idle can take up to a minute to wake up.</p>
        ) : (
          <>
            <p className="text-sm text-slate-400">ASTRA's server could not be reached.</p>
            <button
              type="button"
              onClick={() => {
                setState({ phase: "checking" });
                setAttempt((value) => value + 1);
              }}
              className="rounded-lg border border-slate-800 px-4 py-2 text-xs text-slate-300 hover:border-slate-700"
            >
              Try again
            </button>
          </>
        )}
      </div>
    );
  }

  if (state.phase === "signed-out") {
    return (
      <SignIn
        notice={state.notice}
        onSignedIn={(user) => {
          setUser(user);
          setState({ phase: "signed-in", user });
        }}
      />
    );
  }

  // Remount the app per user so no data from a previous session lingers.
  return <Shell key={state.phase === "signed-in" ? state.user.id : "open"} />;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthGate />
    </ToastProvider>
  );
}
