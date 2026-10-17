import { useRef, useState } from "react";
import type { DragEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileSpreadsheet,
  Flame,
  Lock,
  ShieldCheck,
  Siren,
  Upload,
} from "lucide-react";
import {
  auditRegister,
  getSampleRegister,
  importEntries,
  type AuditEntry,
  type AuditResult,
  type ImportResult,
  type Verdict,
} from "../api/audit";
import PageContainer from "../components/PageContainer";
import { ui } from "../components/ui";

interface RiskAuditProps {
  onOpenDecisions?: () => void;
  onDataChanged?: () => void;
}

const VERDICTS: Record<Verdict, { label: string; tone: string }> = {
  accepted_while_exploited: {
    label: "Accepted while exploited",
    tone: "border-red-500/30 bg-red-500/10 text-red-300",
  },
  exploited_after_decision: {
    label: "Exploited after acceptance",
    tone: "border-red-500/30 bg-red-500/10 text-red-300",
  },
  exploited: {
    label: "Known exploited",
    tone: "border-red-500/30 bg-red-500/10 text-red-300",
  },
  elevated_likelihood: {
    label: "Elevated likelihood",
    tone: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  },
  unknown: {
    label: "Unknown",
    tone: "border-slate-700 bg-inset text-slate-400",
  },
  no_known_exploitation: {
    label: "No known exploitation",
    tone: "border-slate-700 bg-inset text-slate-400",
  },
  closed: {
    label: "Closed",
    tone: "border-slate-800 bg-inset text-slate-600",
  },
};

const TRACKABLE: Verdict[] = [
  "accepted_while_exploited",
  "exploited_after_decision",
  "exploited",
  "elevated_likelihood",
];

const DAY_MS = 86_400_000;

function toTime(value: string | null): number | null {
  if (!value) return null;
  const time = Date.parse(`${value}T00:00:00Z`);
  return Number.isNaN(time) ? null : time;
}

function formatDate(value: string | null): string {
  const time = toTime(value);
  if (time === null) return "Unknown";
  return new Date(time).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

/** EPSS is a probability; never round 0.99999 up to "100%". */
function formatEpss(score: number): string {
  return score >= 0.999 ? ">99.9%" : `${(score * 100).toFixed(1)}%`;
}

function plural(count: number, word: string): string {
  if (count === 1) return `1 ${word}`;
  const many = /[^aeiou]y$/.test(word) ? `${word.slice(0, -1)}ies` : `${word}s`;
  return `${count.toLocaleString()} ${many}`;
}

/** "was" / "were" style agreement. */
function agree(count: number, one: string, many: string): string {
  return count === 1 ? one : many;
}

function csvCell(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  // Neutralise spreadsheet formulas (CSV injection) and quote every cell.
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadCsv(result: AuditResult) {
  const columns: (keyof AuditEntry)[] = [
    "cve_id", "asset", "decision", "decision_date", "expiry_date", "verdict",
    "kev_listed", "kev_date_added", "known_ransomware_use", "kev_due_date",
    "past_cisa_due_date", "epss_score", "epss_percentile", "exposed_since",
    "days_exposed", "accepted_after_listing_days", "kev_required_action",
  ];
  const lines = [
    columns.join(","),
    ...result.entries.map((entry) => columns.map((c) => csvCell(entry[c])).join(",")),
  ];
  const blob = new Blob([lines.join("\r\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `astra-risk-audit-${result.audited_on}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

/* ------------------------------------------------------------------ */

function Verdict({ verdict }: { verdict: Verdict }) {
  const { label, tone } = VERDICTS[verdict];
  return (
    <span className={`inline-flex whitespace-nowrap rounded-md border px-2 py-1 text-[10.5px] font-semibold uppercase tracking-[0.08em] ${tone}`}>
      {label}
    </span>
  );
}

function Headline({ result }: { result: AuditResult }) {
  const s = result.summary;

  if (!result.sources.kev.available) {
    return (
      <section className="mb-6 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-6">
        <div className="flex items-center gap-3 text-amber-300">
          <AlertTriangle size={20} />
          <h2 className="text-lg font-semibold">
            CISA KEV could not be reached, so exploitation status is unknown.
          </h2>
        </div>
        <p className="mt-2 text-sm text-slate-500">
          Nothing has been assumed. Run the audit again when the catalogue is
          reachable.
        </p>
      </section>
    );
  }

  if (s.known_exploited === 0) {
    return (
      <section className="mb-6 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.05] p-6">
        <div className="flex items-center gap-3 text-emerald-400">
          <ShieldCheck size={22} />
          <h2 className="text-xl font-semibold">
            None of your {plural(s.open_risks, "open risk")} is in CISA KEV today.
          </h2>
        </div>
        <p className="mt-2 text-sm text-slate-500">
          {s.elevated_likelihood > 0
            ? `${plural(s.elevated_likelihood, "entry")} ${agree(s.elevated_likelihood, "has", "have")} an EPSS score of 10% or more. Track them so ASTRA re-checks every day.`
            : "Track the register in ASTRA to be told the day that changes."}
        </p>
      </section>
    );
  }

  const parts: string[] = [];
  if (s.exploited_after_decision > 0) {
    const n = s.exploited_after_decision;
    parts.push(
      `${plural(n, "risk")} became known-exploited after ${agree(n, "it was", "they were")} accepted, and ${agree(n, "the decision was", "the decisions were")} never revisited.`,
    );
  }
  if (s.accepted_while_exploited > 0) {
    const n = s.accepted_while_exploited;
    parts.push(
      `${plural(n, "risk")} ${agree(n, "was", "were")} accepted while CISA already listed ${agree(n, "it", "them")} as exploited.`,
    );
  }

  return (
    <section className="relative mb-6 overflow-hidden rounded-xl border border-red-500/30 bg-red-500/[0.07] p-6 lg:p-8">
      <div className="flex items-start gap-4">
        <div className="mt-1 flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-red-500/30 bg-red-500/10">
          <Siren size={22} className="text-red-400" />
        </div>
        <div>
          <div className="text-[10.5px] font-semibold uppercase tracking-[0.22em] text-red-400">
            Audit result · {formatDate(result.audited_on)}
          </div>
          <h2 className="mt-2 text-2xl font-semibold leading-tight text-white lg:text-3xl">
            <span className="text-red-400">{s.known_exploited}</span> of{" "}
            {plural(s.open_risks, "risk")} your organisation chose not to fix{" "}
            {s.known_exploited === 1 ? "is" : "are"} being exploited in the wild.
          </h2>
          <p className="mt-3 max-w-4xl text-sm leading-6 text-slate-400">
            {parts.join(" ")}
            {s.ransomware_linked > 0 && (
              <>
                {" "}
                <span className="font-semibold text-red-300">
                  {s.ransomware_linked} of them {agree(s.ransomware_linked, "is", "are")} used in ransomware campaigns.
                </span>
              </>
            )}
            {s.longest_exposure_days !== null && (
              <>
                {" "}
                The longest, {s.longest_exposure_cve}, has been exploitable by
                known attackers for{" "}
                <span className="font-semibold text-white">
                  {plural(s.longest_exposure_days, "day")}
                </span>
                .
              </>
            )}
          </p>
        </div>
      </div>
    </section>
  );
}

function Stat({
  label,
  value,
  detail,
  danger,
}: {
  label: string;
  value: string;
  detail: string;
  danger?: boolean;
}) {
  return (
    <div className={`${ui.inset} p-4`}>
      <div className={ui.label}>{label}</div>
      <div className={`mt-2 font-mono text-2xl font-semibold ${danger ? "text-red-400" : "text-slate-200"}`}>
        {value}
      </div>
      <div className="mt-1 text-xs leading-5 text-slate-600">{detail}</div>
    </div>
  );
}

function Timeline({ entries, auditedOn }: { entries: AuditEntry[]; auditedOn: string }) {
  const rows = entries
    .filter((e) => e.kev_listed && e.days_exposed !== null)
    .slice(0, 8);
  if (rows.length === 0) return null;

  const starts = rows.flatMap((e) =>
    [toTime(e.decision_date), toTime(e.kev_date_added)].filter((t): t is number => t !== null),
  );
  const start = Math.min(...starts);
  // The backend always sends the audit date; the fallback keeps render pure.
  const end = toTime(auditedOn) ?? Math.max(...starts);
  const span = Math.max(end - start, DAY_MS);
  const pct = (time: number) => `${((time - start) / span) * 100}%`;

  return (
    <section className={`${ui.panel} mb-6`}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>Exposure timeline</div>
        <h2 className={ui.sectionTitle}>How long each decision has stood while attackers used it</h2>
        <div className="mt-3 flex flex-wrap gap-4 text-xs text-slate-500">
          <span className="flex items-center gap-2">
            <span className="h-2 w-6 rounded-sm bg-slate-600/60" /> Accepted, not yet known-exploited
          </span>
          <span className="flex items-center gap-2">
            <span className="h-2 w-6 rounded-sm bg-red-500/80" /> Known exploited (CISA KEV)
          </span>
        </div>
      </div>
      <div className="space-y-4 p-6">
        {rows.map((entry) => {
          const decided = toTime(entry.decision_date);
          const listed = toTime(entry.kev_date_added);
          const redFrom = toTime(entry.exposed_since) ?? listed ?? end;
          return (
            <div key={`${entry.cve_id}-${entry.line}`} className="grid items-center gap-3 md:grid-cols-[220px_1fr_90px]">
              <div className="min-w-0">
                <div className="truncate font-mono text-xs text-slate-200">{entry.cve_id}</div>
                <div className="truncate text-[11px] text-slate-600">{entry.asset ?? "Asset not stated"}</div>
              </div>
              <div className="relative h-3 rounded-sm bg-inset">
                {decided !== null && decided < redFrom && (
                  <div
                    className="absolute inset-y-0 rounded-l-sm bg-slate-600/60"
                    style={{ left: pct(decided), width: `calc(${pct(redFrom)} - ${pct(decided)})` }}
                    title={`Accepted ${formatDate(entry.decision_date)}`}
                  />
                )}
                <div
                  className="absolute inset-y-0 rounded-r-sm bg-red-500/80"
                  style={{ left: pct(redFrom), right: 0 }}
                  title={`Known exploited since ${formatDate(entry.exposed_since)}`}
                />
                {listed !== null && listed < redFrom && (
                  <div
                    className="absolute -top-1 h-5 w-0.5 bg-red-400"
                    style={{ left: pct(listed) }}
                    title={`CISA listed ${formatDate(entry.kev_date_added)}, before the decision`}
                  />
                )}
              </div>
              <div className="text-right font-mono text-xs text-red-400">
                {plural(entry.days_exposed ?? 0, "day")}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function EntryTable({ entries }: { entries: AuditEntry[] }) {
  return (
    <section className={`${ui.panel} mb-6 overflow-hidden`}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>Every entry</div>
        <h2 className={ui.sectionTitle}>Register entries, most serious first</h2>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[980px] text-left text-xs">
          <thead className="border-b border-slate-800 text-[10.5px] uppercase tracking-[0.14em] text-slate-600">
            <tr>
              <th className="px-6 py-3 font-semibold">Verdict</th>
              <th className="px-3 py-3 font-semibold">CVE / asset</th>
              <th className="px-3 py-3 font-semibold">Decision</th>
              <th className="px-3 py-3 font-semibold">CISA KEV</th>
              <th className="px-3 py-3 font-semibold">EPSS</th>
              <th className="px-6 py-3 text-right font-semibold">Exposed</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {entries.map((entry) => (
              <tr key={`${entry.cve_id}-${entry.line}`} className="align-top">
                <td className="px-6 py-4"><Verdict verdict={entry.verdict} /></td>
                <td className="px-3 py-4">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${entry.cve_id}`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-slate-200 hover:text-cyan-300"
                  >
                    {entry.cve_id} <ExternalLink size={11} />
                  </a>
                  <div className="mt-1 text-slate-500">
                    {entry.title ?? entry.kev_vulnerability_name ?? "Untitled"}
                  </div>
                  <div className="text-slate-600">{entry.asset ?? "Asset not stated"}</div>
                </td>
                <td className="px-3 py-4 text-slate-400">
                  <div className="capitalize">{entry.decision === "unknown" ? entry.decision_raw ?? "Not stated" : entry.decision}</div>
                  <div className="text-slate-600">{formatDate(entry.decision_date)}</div>
                  {entry.expired && <div className="text-amber-400">Expired {formatDate(entry.expiry_date)}</div>}
                </td>
                <td className="px-3 py-4 text-slate-400">
                  {entry.kev_listed === null ? (
                    "Unknown"
                  ) : entry.kev_listed ? (
                    <>
                      <div className="text-red-300">Listed {formatDate(entry.kev_date_added)}</div>
                      {entry.known_ransomware_use && (
                        <div className="mt-1 inline-flex items-center gap-1 text-red-300">
                          <Flame size={12} /> Ransomware campaigns
                        </div>
                      )}
                      {entry.accepted_after_listing_days !== null && (
                        <div className="mt-1 text-red-300">
                          Accepted {plural(entry.accepted_after_listing_days, "day")} after listing
                        </div>
                      )}
                      {entry.past_cisa_due_date && (
                        <div className="mt-1 text-amber-400">
                          CISA deadline {formatDate(entry.kev_due_date)} passed
                        </div>
                      )}
                    </>
                  ) : (
                    <span className="text-slate-600">Not listed</span>
                  )}
                </td>
                <td className="px-3 py-4 font-mono text-slate-400">
                  {entry.epss_score === null ? (
                    <span className="font-sans">Unknown</span>
                  ) : (
                    <>
                      {formatEpss(entry.epss_score)}
                      {entry.epss_percentile !== null && (
                        <div className="font-sans text-slate-600">
                          top {Math.max(0.1, (1 - entry.epss_percentile) * 100).toFixed(1)}%
                        </div>
                      )}
                    </>
                  )}
                </td>
                <td className="px-6 py-4 text-right font-mono">
                  {entry.days_exposed === null ? (
                    <span className="text-slate-600">—</span>
                  ) : (
                    <span className="text-red-400">{plural(entry.days_exposed, "day")}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */

export default function RiskAudit({ onOpenDecisions, onDataChanged }: RiskAuditProps) {
  const [result, setResult] = useState<AuditResult | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [importing, setImporting] = useState(false);
  const [imported, setImported] = useState<ImportResult | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  async function run(file: File) {
    setRunning(true);
    setError(null);
    setImported(null);
    setFileName(file.name);
    try {
      setResult(await auditRegister(file));
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "The audit failed.");
    } finally {
      setRunning(false);
    }
  }

  async function runSample() {
    setError(null);
    try {
      await run(await getSampleRegister());
    } catch (err) {
      setError(err instanceof Error ? err.message : "The sample could not be loaded.");
    }
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) void run(file);
  }

  const trackable = (result?.entries ?? []).filter((e) => TRACKABLE.includes(e.verdict)).slice(0, 50);

  async function track() {
    if (trackable.length === 0) return;
    setImporting(true);
    setError(null);
    try {
      setImported(await importEntries(trackable));
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Import failed.");
    } finally {
      setImporting(false);
    }
  }

  const s = result?.summary;

  return (
    <PageContainer
      eyebrow="Exposure audit"
      icon={<Siren size={13} />}
      title="Risk Register Audit"
      description="Upload the vulnerabilities your organisation accepted or deferred. ASTRA checks every one against the live CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS, and shows which decisions attackers have already overtaken."
      actions={
        result && (
          <>
            <button type="button" className={ui.buttonSecondary} onClick={() => downloadCsv(result)}>
              <Download size={13} /> Download audit
            </button>
            <button type="button" className={ui.buttonSecondary} onClick={() => { setResult(null); setImported(null); }}>
              <Upload size={13} /> New audit
            </button>
          </>
        )
      }
    >
      {error && <div className={`${ui.error} mb-6`}>{error}</div>}

      {!result && (
        <section className={`${ui.panel} mb-6`}>
          <div
            onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={`m-6 flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-14 text-center transition ${
              dragging ? "border-cyan-400/50 bg-cyan-400/[0.04]" : "border-slate-700"
            }`}
          >
            <FileSpreadsheet size={30} className="mb-4 text-cyan-400" />
            <h2 className="text-lg font-medium text-white">
              {running ? `Checking ${fileName ?? "register"} against CISA KEV and EPSS…` : "Drop your risk register here"}
            </h2>
            <p className="mt-2 max-w-xl text-xs leading-5 text-slate-500">
              A CSV export from a spreadsheet, Jira, ServiceNow or your scanner.
              ASTRA needs a <span className="text-slate-300">CVE</span> column; a{" "}
              <span className="text-slate-300">decision date</span> column shows
              whether each CVE was exploited before or after it was accepted.
              Asset, status, expiry and justification columns are used when present.
            </p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <button type="button" className={ui.buttonPrimary} disabled={running} onClick={() => inputRef.current?.click()}>
                <Upload size={13} /> Choose CSV
              </button>
              <button type="button" className={ui.buttonSecondary} disabled={running} onClick={() => void runSample()}>
                <FileSpreadsheet size={13} /> Try the sample register
              </button>
            </div>
            <input
              ref={inputRef}
              type="file"
              accept=".csv,text/csv,.txt"
              className="hidden"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (file) void run(file);
              }}
            />
            <p className="mt-6 flex items-center gap-2 text-[11px] text-slate-600">
              <Lock size={12} /> The file is not stored. Only CVE identifiers are
              compared with the public feeds. The sample is a fictional
              organisation with real CVEs.
            </p>
          </div>
        </section>
      )}

      {result && s && (
        <>
          <Headline result={result} />

          <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-6">
            <Stat
              label="Exploited after acceptance"
              value={String(s.exploited_after_decision)}
              detail="CISA listed it after the decision was made"
              danger={s.exploited_after_decision > 0}
            />
            <Stat
              label="Accepted while exploited"
              value={String(s.accepted_while_exploited)}
              detail="Already in CISA KEV on the decision date"
              danger={s.accepted_while_exploited > 0}
            />
            <Stat
              label="Ransomware-linked"
              value={String(s.ransomware_linked)}
              detail="CISA: known use in ransomware campaigns"
              danger={s.ransomware_linked > 0}
            />
            <Stat
              label="Exposure"
              value={s.total_exposure_days.toLocaleString()}
              detail={`Risk-days of known exploitation${s.median_exposure_days !== null ? ` · median ${s.median_exposure_days} days` : ""}`}
              danger={s.total_exposure_days > 0}
            />
            <Stat
              label="Past CISA deadline"
              value={String(s.past_cisa_due_date)}
              detail="Deadline CISA set for US federal agencies"
            />
            <Stat
              label="Expired decisions"
              value={String(s.expired_decisions)}
              detail="Acceptance past its own expiry date"
            />
          </section>

          {trackable.length > 0 && (
            <section className={`${ui.panel} mb-6 flex flex-col gap-4 p-6 lg:flex-row lg:items-center lg:justify-between`}>
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Stop this from happening silently again
                </h2>
                <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-500">
                  Track the {plural(trackable.length, "exploited or high-likelihood entry")} in
                  ASTRA. Each becomes a scored finding with its original decision; ASTRA
                  re-checks the evidence daily and returns any decision that no longer holds
                  to Decision Center.
                </p>
                {imported && (
                  <div className={`${ui.success} mt-3 flex flex-wrap items-center gap-x-3 gap-y-1`}>
                    <CheckCircle2 size={14} />
                    {plural(imported.imported, "entry")} tracked
                    {imported.already_tracked > 0 && `, ${imported.already_tracked} already tracked`}
                    {imported.decisions_flagged > 0 &&
                      `, ${plural(imported.decisions_flagged, "decision")} flagged for re-review`}
                    .
                    {onOpenDecisions && (
                      <button type="button" onClick={onOpenDecisions} className="font-semibold underline underline-offset-2">
                        Open Decision Center
                      </button>
                    )}
                  </div>
                )}
              </div>
              <button type="button" className={ui.buttonPrimary} disabled={importing} onClick={() => void track()}>
                <ShieldCheck size={13} />
                {importing ? "Tracking… (enriching from NVD)" : "Track in ASTRA"}
              </button>
            </section>
          )}

          <Timeline entries={result.entries} auditedOn={result.audited_on} />
          <EntryTable entries={result.entries} />

          <section className={`${ui.inset} p-5 text-xs leading-5 text-slate-500`}>
            <div className={ui.label}>Evidence sources</div>
            <ul className="mt-2 space-y-1">
              <li>
                {result.sources.kev.name}:{" "}
                {result.sources.kev.available
                  ? `catalogue ${result.sources.kev.catalog_version ?? "version unknown"}, released ${formatDate(result.sources.kev.date_released?.slice(0, 10) ?? null)}, retrieved ${result.sources.kev.retrieved_at ?? "unknown"}`
                  : "unavailable"}{" "}
                <a className="text-cyan-400 hover:underline" href={result.sources.kev.url} target="_blank" rel="noreferrer">source</a>
              </li>
              <li>
                {result.sources.epss.name}:{" "}
                {result.sources.epss.score_date ? `scores of ${formatDate(result.sources.epss.score_date)}` : "unavailable"}{" "}
                <a className="text-cyan-400 hover:underline" href="https://www.first.org/epss/" target="_blank" rel="noreferrer">source</a>
              </li>
              <li>
                Exposure counts days since a CVE entered CISA KEV (or since the decision,
                if it was already listed). KEV is a lower bound: CVEs not listed may
                still be exploited.
              </li>
            </ul>
            {[...result.warnings, ...result.source_errors].map((warning) => (
              <div key={warning} className="mt-2 flex items-start gap-2 text-amber-400">
                <AlertTriangle size={13} className="mt-0.5 shrink-0" /> {warning}
              </div>
            ))}
          </section>
        </>
      )}
    </PageContainer>
  );
}
