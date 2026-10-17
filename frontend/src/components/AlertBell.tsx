import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Bell, CheckCheck, Flame, TrendingUp } from "lucide-react";
import { getAlerts, type Alert, type AlertFeed } from "../api/alerts";

const POLL_MS = 60_000;
const SEEN_KEY = "astra-alerts-seen";

function readSeen(): number {
  try {
    return Number(localStorage.getItem(SEEN_KEY)) || 0;
  } catch {
    return 0;
  }
}

function writeSeen(id: number) {
  try {
    localStorage.setItem(SEEN_KEY, String(id));
  } catch {
    // Storage unavailable (private mode): the count resets on reload.
  }
}

function timeAgo(value: string, now: number): string {
  const time = Date.parse(value);
  if (Number.isNaN(time)) return "";
  const minutes = Math.max(0, Math.round((now - time) / 60_000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}

const ICONS: Record<Alert["type"], typeof Flame> = {
  newly_exploited: Flame,
  kev_confirmed: Flame,
  decision_stale: AlertTriangle,
  priority_raised: TrendingUp,
};

interface AlertBellProps {
  onOpen: (alert: Alert) => void;
  /** Called when new alerts arrive, so pages can reload changed data. */
  onNewAlerts?: () => void;
}

/**
 * Top-bar alerts. The backend decides what is an alert
 * (app/governance/alerts.py); this component polls, counts unread alerts
 * and routes each one to the page where the analyst can act on it.
 */
export default function AlertBell({ onOpen, onNewAlerts }: AlertBellProps) {
  const [feed, setFeed] = useState<AlertFeed | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [seen, setSeen] = useState(readSeen);
  const [seenWhenOpened, setSeenWhenOpened] = useState(seen);
  const [now, setNow] = useState(() => Date.now());
  const latestRef = useRef<number | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const newAlertsRef = useRef(onNewAlerts);

  useEffect(() => {
    newAlertsRef.current = onNewAlerts;
  }, [onNewAlerts]);

  useEffect(() => {
    let controller = new AbortController();

    async function poll() {
      controller.abort();
      controller = new AbortController();
      try {
        const next = await getAlerts(controller.signal);
        setFeed(next);
        setError(null);
        setNow(Date.now());
        if (latestRef.current !== null && next.latest_id > latestRef.current) {
          newAlertsRef.current?.();
        }
        latestRef.current = next.latest_id;
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        // Keep the last good feed; only report the problem.
        setError(err instanceof Error ? err.message : "Alerts unavailable.");
      }
    }

    void poll();
    const timer = window.setInterval(() => void poll(), POLL_MS);
    return () => {
      window.clearInterval(timer);
      controller.abort();
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    function onClick(event: MouseEvent) {
      if (!panelRef.current?.contains(event.target as Node)) setOpen(false);
    }
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") setOpen(false);
    }
    document.addEventListener("mousedown", onClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const alerts = feed?.alerts ?? [];
  const unread = alerts.filter((alert) => alert.id > seen).length;
  const critical = alerts.some((alert) => alert.id > seen && alert.severity === "critical");

  function toggle() {
    if (!open && feed) {
      // Opening the panel marks everything as read, but keeps the
      // highlight on what was new until it closes.
      setSeenWhenOpened(seen);
      setSeen(feed.latest_id);
      writeSeen(feed.latest_id);
      setNow(Date.now());
    }
    setOpen(!open);
  }

  return (
    <div ref={panelRef} className="relative">
      <button
        type="button"
        onClick={toggle}
        aria-label={unread ? `${unread} new alerts` : "Alerts"}
        className="relative flex h-8 w-8 items-center justify-center rounded-lg border border-slate-800 text-slate-400 transition hover:border-cyan-400/20 hover:text-cyan-300"
      >
        <Bell size={15} />
        {unread > 0 && (
          <span
            className={`absolute -right-1.5 -top-1.5 flex h-[18px] min-w-[18px] items-center justify-center rounded-full px-1 text-[10px] font-bold text-white ${
              critical ? "animate-pulse bg-red-500" : "bg-amber-500"
            }`}
          >
            {unread > 9 ? "9+" : unread}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 top-10 z-50 w-[min(420px,calc(100vw-2rem))] overflow-hidden rounded-xl border border-slate-800 bg-surface shadow-2xl shadow-black/40">
          <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
            <div>
              <div className="text-sm font-semibold text-white">Alerts</div>
              <div className="text-[11px] text-slate-500">
                Found by the automatic intelligence refresh
              </div>
            </div>
            {alerts.length > 0 && (
              <span className="flex items-center gap-1 text-[11px] text-slate-500">
                <CheckCheck size={13} /> All read
              </span>
            )}
          </div>

          {error && (
            <div className="border-b border-slate-800 px-4 py-2 text-[11px] text-amber-400">{error}</div>
          )}

          {alerts.length === 0 ? (
            <div className="px-4 py-10 text-center">
              <Bell size={18} className="mx-auto mb-2 text-slate-600" />
              <p className="text-xs text-slate-400">No alerts yet.</p>
              <p className="mt-1 text-[11px] leading-5 text-slate-600">
                ASTRA re-checks every CVE daily and tells you here when one becomes
                exploited, rises in priority, or makes a risk decision stale.
              </p>
            </div>
          ) : (
            <ul className="max-h-[420px] divide-y divide-slate-800 overflow-y-auto">
              {alerts.map((alert) => {
                const Icon = ICONS[alert.type];
                const isNew = alert.id > seenWhenOpened;
                return (
                  <li key={alert.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setOpen(false);
                        onOpen(alert);
                      }}
                      className={`flex w-full gap-3 px-4 py-3 text-left transition hover:bg-white/[0.03] ${
                        isNew ? "bg-cyan-400/[0.04]" : ""
                      }`}
                    >
                      <Icon
                        size={15}
                        className={`mt-0.5 shrink-0 ${alert.severity === "critical" ? "text-red-400" : "text-amber-400"}`}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-start justify-between gap-2">
                          <span className="text-xs font-medium text-slate-200">{alert.title}</span>
                          {isNew && (
                            <span className="shrink-0 rounded bg-cyan-400/10 px-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-cyan-300">
                              New
                            </span>
                          )}
                        </span>
                        <span className="mt-0.5 block text-[11px] leading-4 text-slate-500">{alert.message}</span>
                        <span className="mt-1 block text-[10.5px] text-slate-600">
                          {timeAgo(alert.created_at, now)} ·{" "}
                          {alert.target === "finding" ? "Open finding" : "Open Decision Center"} →
                        </span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
