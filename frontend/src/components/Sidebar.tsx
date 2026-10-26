import {
  Activity,
  BarChart3,
  ChevronsLeft,
  ChevronsRight,
  Database,
  FileCheck2,
  FileText,
  FlaskConical,
  GitBranch,
  LayoutDashboard,
  ListChecks,
  Scale,
  Search,
  Settings,
  Siren,
  Target,
  Upload,
  Users as UsersIcon,
  X,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import type { HealthReport } from "../api/findings";
import { AstraMark } from "./AstraMark";
import { STAGES, visiblePages } from "../lib/routes";
import { getUser } from "../lib/auth";
import type { Page } from "../lib/routes";
import { CountBubble } from "./Badges";

export const PAGE_ICONS: Record<Page, LucideIcon> = {
  dashboard: LayoutDashboard,
  "add-finding": Upload,
  software: GitBranch,
  "risk-audit": Siren,
  findings: Search,
  assets: Database,
  "threat-intelligence": Activity,
  analysis: BarChart3,
  "decision-center": Scale,
  "decision-lab": FlaskConical,
  "risk-operations": Target,
  "fix-tracker": ListChecks,
  evidence: FileCheck2,
  reports: FileText,
  "engine-health": Settings,
  users: UsersIcon,
};

export type NavBadges = Partial<Record<Page, { value: number; tone: "neutral" | "alert" | "warn"; title: string }>>;

interface Props {
  page: Page;
  onNavigate: (page: Page) => void;
  badges: NavBadges;
  health: HealthReport | null;
  healthError: boolean;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

function HealthFooter({
  health,
  healthError,
  collapsed,
  onOpen,
}: {
  health: HealthReport | null;
  healthError: boolean;
  collapsed: boolean;
  onOpen: () => void;
}) {
  // Only claim what the backend actually reported.
  const state = healthError
    ? { label: "Offline", dot: "bg-red-400", text: "text-red-300" }
    : !health
      ? { label: "Checking", dot: "bg-slate-500", text: "text-slate-400" }
      : health.status === "healthy"
        ? { label: "Online", dot: "bg-emerald-400", text: "text-emerald-300" }
        : { label: "Degraded", dot: "bg-amber-400", text: "text-amber-300" };

  const refresh = health?.components.intelligence_refresh;

  return (
    <button
      type="button"
      onClick={onOpen}
      title={`ASTRA backend: ${state.label}`}
      className="w-full rounded-lg border border-slate-800 bg-canvas p-3 text-left transition hover:border-slate-700"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${state.dot} ${health?.status === "healthy" ? "live-dot" : ""}`} />
          {!collapsed && <span className="text-[11px] font-medium text-slate-400">Engine</span>}
        </div>
        {!collapsed && <span className={`text-[10px] font-semibold uppercase tracking-wider ${state.text}`}>{state.label}</span>}
      </div>
      {!collapsed && health && (
        <div className="mt-2 space-y-0.5 text-[10.5px] leading-4 text-slate-500">
          <div>Scoring model {health.components.scoring_model.version}</div>
          <div>
            {refresh?.status === "running"
              ? "Refreshing threat intelligence…"
              : refresh?.last_finished
                ? `Intel refreshed ${new Date(refresh.last_finished).toLocaleString([], { dateStyle: "short", timeStyle: "short" })}`
                : refresh && refresh.schedule_hours > 0
                  ? `Auto-refresh every ${refresh.schedule_hours}h`
                  : "Auto-refresh off"}
          </div>
        </div>
      )}
    </button>
  );
}

function NavContent({
  page,
  onNavigate,
  badges,
  collapsed,
}: Pick<Props, "page" | "onNavigate" | "badges" | "collapsed">) {
  return (
    <nav className="flex-1 overflow-y-auto overflow-x-hidden px-3 py-4" aria-label="Main">
      {STAGES.map(({ stage, label, step }) => {
        const pages = visiblePages(getUser()?.role).filter((info) => info.stage === stage);
        return (
          <div key={stage} className="mb-5 last:mb-0">
            {!collapsed ? (
              <div className="mb-2 flex items-center gap-2 px-3 text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">
                {step && (
                  <span className="flex h-4 w-4 items-center justify-center rounded-full border border-slate-700 font-mono text-[9px] tracking-normal text-slate-400">
                    {step}
                  </span>
                )}
                {label}
              </div>
            ) : (
              <div className="mx-auto mb-2 h-px w-6 bg-slate-800" />
            )}

            <div className="space-y-0.5">
              {pages.map((info) => {
                const active = page === info.page;
                const badge = badges[info.page];
                const Icon = PAGE_ICONS[info.page];
                return (
                  <button
                    key={info.page}
                    type="button"
                    onClick={() => onNavigate(info.page)}
                    title={collapsed ? info.title : badge?.title}
                    aria-current={active ? "page" : undefined}
                    className={`group relative flex w-full items-center gap-3 rounded-lg px-3 py-2 text-[13px] transition ${
                      collapsed ? "justify-center" : ""
                    } ${
                      active
                        ? "bg-cyan-400/[0.08] text-cyan-200"
                        : "text-slate-500 hover:bg-white/[0.03] hover:text-slate-200"
                    }`}
                  >
                    {active && (
                      <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-cyan-300" />
                    )}
                    <span className="relative">
                      <Icon
                        size={16}
                        className={active ? "text-cyan-300" : "text-slate-600 transition group-hover:text-slate-300"}
                      />
                      {collapsed && badge && badge.value > 0 && (
                        <span
                          className={`absolute -right-1.5 -top-1.5 h-2 w-2 rounded-full ${
                            badge.tone === "alert" ? "bg-red-400" : badge.tone === "warn" ? "bg-amber-400" : "bg-slate-400"
                          }`}
                        />
                      )}
                    </span>
                    {!collapsed && (
                      <>
                        <span className="flex-1 truncate text-left">{info.title}</span>
                        {badge && <CountBubble value={badge.value} tone={badge.tone} />}
                      </>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </nav>
  );
}

function Brand({ collapsed }: { collapsed: boolean }) {
  return (
    <div className="flex items-center gap-3">
      <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-400/30 bg-cyan-400/10 text-cyan-300">
        <AstraMark size={20} />
      </div>
      {!collapsed && (
        <div className="min-w-0">
          <div className="font-display text-[17px] font-extrabold leading-none tracking-[0.18em] text-white">ASTRA</div>
          <div className="mt-1.5 truncate text-[9.5px] font-medium uppercase tracking-[0.1em] text-slate-500">Risk decision intelligence</div>
        </div>
      )}
    </div>
  );
}

export default function Sidebar(props: Props) {
  const { collapsed, onToggleCollapsed, mobileOpen, onCloseMobile, health, healthError, onNavigate } = props;

  return (
    <>
      {/* Desktop */}
      <aside
        className={`hidden shrink-0 border-r border-slate-800/80 bg-sidebar transition-[width] duration-200 lg:flex lg:flex-col ${
          collapsed ? "w-[72px]" : "w-[252px]"
        }`}
      >
        <div className={`flex h-16 items-center border-b border-slate-800/80 ${collapsed ? "justify-center px-2" : "justify-between px-5"}`}>
          <Brand collapsed={collapsed} />
        </div>
        <NavContent {...props} />
        <div className="space-y-2 border-t border-slate-800/80 p-3">
          <HealthFooter health={health} healthError={healthError} collapsed={collapsed} onOpen={() => onNavigate("engine-health")} />
          <button
            type="button"
            onClick={onToggleCollapsed}
            className="flex w-full items-center justify-center gap-2 rounded-lg py-1.5 text-[11px] text-slate-600 transition hover:text-slate-300"
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <ChevronsRight size={14} /> : <><ChevronsLeft size={14} /> Collapse</>}
          </button>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-[60] lg:hidden">
          <button
            type="button"
            aria-label="Close menu"
            className="animate-fade absolute inset-0 bg-black/50 backdrop-blur-sm"
            onClick={onCloseMobile}
          />
          <aside className="animate-sidebar relative flex h-full w-[280px] flex-col border-r border-slate-800 bg-sidebar">
            <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-5">
              <Brand collapsed={false} />
              <button type="button" onClick={onCloseMobile} className="rounded p-1.5 text-slate-500 hover:text-slate-200" aria-label="Close menu">
                <X size={16} />
              </button>
            </div>
            <NavContent {...props} collapsed={false} onNavigate={(page) => { onCloseMobile(); onNavigate(page); }} />
            <div className="border-t border-slate-800/80 p-3">
              <HealthFooter health={health} healthError={healthError} collapsed={false} onOpen={() => { onCloseMobile(); onNavigate("engine-health"); }} />
            </div>
          </aside>
        </div>
      )}
    </>
  );
}
