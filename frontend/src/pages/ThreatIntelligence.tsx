import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import type { Finding } from "../api/findings";
import {
  getRefreshStatus,
  startRefresh,
  type RefreshStatus,
} from "../api/riskOperations";
import PageContainer from "../components/PageContainer";
import { availabilityLabel, kevLabel } from "../lib/format";

interface ThreatIntelligenceProps {
  findings: Finding[];
  onDataChanged?: () => void;
}

const POLL_INTERVAL_MS = 3000;

function formatTimestamp(value: string | null): string {
  if (!value) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function RefreshPanel({ onDataChanged }: { onDataChanged?: () => void }) {
  const [status, setStatus] = useState<RefreshStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const wasRunning = useRef(false);

  const running = starting || Boolean(status?.running);

  useEffect(() => {
    let cancelled = false;
    let timer: number | undefined;

    async function poll() {
      try {
        const next = await getRefreshStatus();
        if (cancelled) return;
        setStatus(next);
        setError(null);

        if (wasRunning.current && !next.running) {
          onDataChanged?.();
        }
        wasRunning.current = next.running;

        if (next.running) {
          timer = window.setTimeout(poll, POLL_INTERVAL_MS);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Status unavailable.");
        }
      }
    }

    void poll();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
    // Re-arm polling whenever a run is started from this page.
  }, [starting, onDataChanged]);

  async function handleRefresh() {
    setStarting(true);
    setError(null);
    try {
      await startRefresh();
      wasRunning.current = true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Refresh could not start.");
    } finally {
      setStarting(false);
    }
  }

  const result = status?.last_result;
  const schedule =
    status && status.schedule_hours > 0
      ? `Every ${status.schedule_hours} h`
      : "Manual only";

  return (
    <section className="mb-6 rounded-xl border border-slate-800 bg-surface p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <RefreshCw
            size={16}
            className={running ? "animate-spin text-cyan-400" : "text-cyan-400"}
          />
          <h2 className="text-sm font-semibold text-white">
            Intelligence Refresh
          </h2>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={running}
          className="inline-flex items-center gap-2 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-400/20 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshCw size={13} />
          {running ? "Refreshing…" : "Refresh now"}
        </button>
      </div>

      <p className="mb-4 text-xs leading-5 text-slate-500">
        Re-checks NVD, EPSS and CISA KEV for every finding with a CVE and
        re-scores it. Changes are recorded in the prioritisation history; a
        source outage keeps the existing evidence. Requests are rate-limited,
        so large inventories take a few minutes.
      </p>

      {error && (
        <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-inset p-4">
          <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
            Schedule
          </div>
          <div className="mt-2 text-sm text-slate-200">
            {status ? schedule : "Unknown"}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-inset p-4">
          <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
            Last completed
          </div>
          <div className="mt-2 text-sm text-slate-200">
            {running ? "Running now" : formatTimestamp(status?.last_finished ?? null)}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-inset p-4">
          <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
            Checked
          </div>
          <div className="mt-2 font-mono text-sm text-slate-200">
            {result ? result.checked : "—"}
            {result && result.skipped_no_cve > 0 && (
              <span className="ml-2 font-sans text-xs text-slate-500">
                ({result.skipped_no_cve} without CVE)
              </span>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-inset p-4">
          <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
            Re-prioritised
          </div>
          <div className="mt-2 font-mono text-sm text-slate-200">
            {result ? result.changed : "—"}
            {result && result.failed > 0 && (
              <span className="ml-2 font-sans text-xs text-amber-400">
                ({result.failed} failed)
              </span>
            )}
            {result && (result.decisions_flagged ?? 0) > 0 && (
              <span className="ml-2 font-sans text-xs text-amber-400">
                ({result.decisions_flagged} risk decision(s) need re-review)
              </span>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

function ThreatBadge({
  label,
  value,
  active,
}: {
  label: string;
  value: string;
  active: boolean;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-inset p-4">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-500">
          {label}
        </span>

        {active ? (
          <CheckCircle2 size={14} className="text-emerald-400" />
        ) : (
          <AlertTriangle size={14} className="text-slate-600" />
        )}
      </div>

      <div className={active ? "text-sm text-slate-200" : "text-sm text-slate-600"}>
        {value}
      </div>
    </div>
  );
}

export default function ThreatIntelligence({
  findings,
  onDataChanged,
}: ThreatIntelligenceProps) {
  const epssCount = findings.filter(
    (finding) => finding.epss_score !== null,
  ).length;

  const kevCount = findings.filter(
    (finding) => finding.kev_listed,
  ).length;

  const certinCount = findings.filter((finding) => finding.report.certin).length;
  const certinExploited = findings.filter((finding) => finding.report.certin?.exploited).length;

  const mitreCount = findings.filter(
    (finding) => Boolean(finding.attack_technique),
  ).length;

  const threatFindings = [...findings]
    .filter(
      (finding) =>
        finding.epss_score !== null ||
        finding.kev_listed ||
        finding.cti_available ||
        Boolean(finding.attack_technique),
    )
    .sort((a, b) => {
      const aScore = Math.max(
        a.epss_score ?? 0,
        a.kev_listed ? 1 : 0,
        a.cti_available ? 0.5 : 0,
        a.attack_technique ? 0.5 : 0,
      );

      const bScore = Math.max(
        b.epss_score ?? 0,
        b.kev_listed ? 1 : 0,
        b.cti_available ? 0.5 : 0,
        b.attack_technique ? 0.5 : 0,
      );

      return bScore - aScore;
    });

  return (
    <PageContainer
      eyebrow="Threat evidence"
      icon={<Activity size={13} />}
      title="Threat Intelligence"
      description="EPSS, CISA KEV, CTI availability and MITRE ATT&CK evidence available to ASTRA. Authoritative vulnerability scores are not changed."
    >
        <RefreshPanel onDataChanged={onDataChanged} />

        <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <ThreatBadge
            label="EPSS Evidence"
            value={`${epssCount} of ${findings.length} findings`}
            active={epssCount > 0}
          />

          <ThreatBadge
            label="CISA KEV"
            value={`${kevCount} listed findings`}
            active={kevCount > 0}
          />

          <ThreatBadge
            label="CERT-In (India)"
            value={`${certinCount} with a note · ${certinExploited} exploited`}
            active={certinCount > 0}
          />

          <ThreatBadge
            label="MITRE ATT&CK"
            value={`${mitreCount} mapped findings`}
            active={mitreCount > 0}
          />
        </section>

        <section className="mb-6 rounded-xl border border-cyan-400/10 bg-surface p-5">
          <div className="mb-4 flex items-center gap-2">
            <ShieldAlert size={16} className="text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              Threat Evidence
            </h2>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <div className="rounded-lg border border-slate-800 bg-inset p-4">
              <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
                EPSS
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                Exploitation probability evidence used as an input to ASTRA
                reasoning.
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-inset p-4">
              <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
                CISA KEV
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                Known Exploited Vulnerabilities listing status is preserved as
                threat evidence.
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-inset p-4">
              <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
                CERT-In (India)
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                India's Computer Emergency Response Team. Its vulnerability notes give a severity and say when a
                CVE is being actively exploited; that counts as real-attack evidence, like the CISA list.
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-inset p-4">
              <div className="text-[11px] uppercase tracking-[0.16em] text-slate-500">
                MITRE ATT&amp;CK
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                ATT&amp;CK mappings are shown only when evidence-backed
                mappings are present.
              </p>
            </div>
          </div>
        </section>

        <section className="overflow-hidden rounded-xl border border-slate-800 bg-surface">
          <div className="border-b border-slate-800 px-5 py-4">
            <h2 className="text-sm font-semibold text-white">
              Findings with Threat Evidence
            </h2>
          </div>

          {threatFindings.length === 0 ? (
            <div className="px-5 py-12 text-center">
              <AlertTriangle
                size={20}
                className="mx-auto mb-3 text-slate-600"
              />

              <p className="text-sm text-slate-400">
                No threat intelligence evidence is currently available.
              </p>

              <p className="mt-1 text-xs text-slate-600">
                ASTRA will display evidence when it is present in the finding
                data.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800">
              {threatFindings.map((finding) => (
                <div
                  key={finding.finding_id}
                  className="grid gap-4 px-5 py-4 lg:grid-cols-[1.5fr_1fr_1fr_1fr]"
                >
                  <div>
                    <div className="text-sm font-medium text-slate-200">
                      {finding.title || finding.finding_id || "Unnamed finding"}
                    </div>

                    <div className="mt-1 text-xs text-slate-600">
                      {finding.finding_id || "No finding ID"}
                      {finding.cve_id ? ` · ${finding.cve_id}` : ""}
                    </div>
                  </div>

                  <div>
                    <div className="text-[10.5px] uppercase tracking-[0.16em] text-slate-600">
                      EPSS
                    </div>

                    <div className="mt-1 text-sm text-slate-300">
                      {finding.epss_score !== null
                        ? finding.epss_score.toFixed(4)
                        : "Unavailable"}
                    </div>
                  </div>

                  <div>
                    <div className="text-[10.5px] uppercase tracking-[0.16em] text-slate-600">
                      KEV / CTI
                    </div>

                    <div className="mt-1 text-sm text-slate-300">
                      {`KEV ${kevLabel(finding.kev_listed).toLowerCase()}`}
                      {" · "}
                      {`CTI ${availabilityLabel(finding.cti_available).toLowerCase()}`}
                    </div>
                  </div>

                  <div>
                    <div className="text-[10.5px] uppercase tracking-[0.16em] text-slate-600">
                      MITRE ATT&amp;CK
                    </div>

                    <div className="mt-1 text-sm text-slate-300">
                      {finding.attack_technique || "No mapping"}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
    </PageContainer>
  );
}
