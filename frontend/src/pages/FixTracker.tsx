import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  CalendarDays,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Download,
  GitCompareArrows,
  ListChecks,
  PlayCircle,
  RefreshCw,
  TriangleAlert,
  Users,
} from "lucide-react";

import PageContainer from "../components/PageContainer";
import ConfirmDialog from "../components/ConfirmDialog";
import { ui } from "../components/ui";
import { useAsyncData } from "../hooks/useAsyncData";
import { getUploads } from "../api/uploads";
import type { UploadRecord } from "../api/uploads";
import { setFindingStatus } from "../api/findings";
import { DATA_CHANGED } from "../api/deletion";
import { applyRetest, compareRetest, downloadExport, getWorkPackages } from "../api/tracker";
import type { RetestComparison, RetestRow, TrackerAction, WorkPackage, WorkPackages } from "../api/tracker";

const SCOPE_KEY = "astra-tracker-scope";
const ALL = "all";

const URGENCY_TONE: Record<string, string> = {
  CRITICAL: "border-red-400/40 bg-red-400/10 text-red-300",
  HIGH: "border-orange-400/40 bg-orange-400/10 text-orange-300",
  MEDIUM: "border-amber-400/40 bg-amber-400/10 text-amber-300",
  LOW: "border-emerald-400/40 bg-emerald-400/10 text-emerald-300",
};

const URGENCY_LABEL: Record<string, string> = {
  CRITICAL: "Immediately",
  HIGH: "This week",
  MEDIUM: "This month",
  LOW: "This quarter",
};

function remembered(): string {
  try {
    return localStorage.getItem(SCOPE_KEY) ?? ALL;
  } catch {
    return ALL;
  }
}

function dataChanged() {
  window.dispatchEvent(new CustomEvent(DATA_CHANGED, { detail: {} }));
}

function uploadLabel(upload: UploadRecord): string {
  const when = new Date(upload.uploaded_at).toLocaleDateString();
  return `${upload.filename}${upload.organisation ? ` · ${upload.organisation}` : ""} · ${when}`;
}

export default function FixTracker({
  onOpenFinding,
  onAddFindings,
}: {
  onOpenFinding: (findingId: string) => void;
  onAddFindings: () => void;
}) {
  const [scope, setScope] = useState<string>(remembered());
  const [version, setVersion] = useState(0);

  const uploads = useAsyncData(
    (signal) => getUploads(undefined, signal).then((r) => r.uploads.filter((u) => u.status === "completed")),
    [version],
    "Unable to load uploads.",
  );
  const list = useMemo(
    () => [...(uploads.data ?? [])].sort((a, b) => b.uploaded_at.localeCompare(a.uploaded_at)),
    [uploads.data],
  );
  const documentId = scope !== ALL && list.some((u) => u.document_id === scope) ? scope : null;

  const plan = useAsyncData(
    (signal) => getWorkPackages(documentId, signal),
    [documentId, version],
    "Unable to load the work packages.",
  );

  const choose = (value: string) => {
    setScope(value);
    try {
      localStorage.setItem(SCOPE_KEY, value);
    } catch {
      // Remembering the choice is a convenience only.
    }
  };
  const reload = () => setVersion((n) => n + 1);

  return (
    <PageContainer
      eyebrow="Act"
      icon={<ListChecks size={13} />}
      title="Fix Tracker"
      description="Turn the plan into work for each team, send it to your ticket system and calendar, and check a re-test report against the original automatically, so nobody copies fixes out of a PDF or compares two reports by hand."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={documentId ?? ALL}
            onChange={(event) => choose(event.target.value)}
            className={`${ui.input} w-auto min-w-[260px]`}
            aria-label="Which findings"
          >
            <option value={ALL}>All findings in ASTRA</option>
            {list.map((upload) => (
              <option key={upload.document_id} value={upload.document_id}>
                {uploadLabel(upload)}
              </option>
            ))}
          </select>
          <button onClick={reload} className={ui.buttonSecondary} disabled={plan.loading}>
            <RefreshCw size={13} className={plan.loading ? "animate-spin" : ""} />
            Refresh
          </button>
        </div>
      }
    >
      {(uploads.error || plan.error) && <div className={`${ui.error} mb-6`}>{uploads.error ?? plan.error}</div>}

      {plan.data && plan.data.progress.findings === 0 ? (
        <section className={`${ui.panel} p-10 text-center`}>
          <ListChecks size={22} className="mx-auto text-slate-600" />
          <p className="mt-3 text-sm text-slate-300">No findings yet.</p>
          <p className={`${ui.muted} mt-1`}>Upload a VAPT report or a scanner export, and its fix plan appears here.</p>
          <button onClick={onAddFindings} className={`${ui.buttonPrimary} mt-5`}>
            Add findings
          </button>
        </section>
      ) : plan.data ? (
        <div className="space-y-6">
          <Progress data={plan.data} />
          <SendOut documentId={documentId} actions={plan.data.summary.actions} />
          <section className="space-y-4">
            {plan.data.packages.length === 0 ? (
              <div className={ui.success}>Every finding here is fixed or closed. Nothing is left to do.</div>
            ) : (
              plan.data.packages.map((pkg) => (
                <Package key={pkg.owner} pkg={pkg} onOpenFinding={onOpenFinding} onChanged={() => { reload(); dataChanged(); }} />
              ))
            )}
          </section>
          <RetestCheck
            uploads={list}
            preferredOriginal={documentId}
            onOpenFinding={onOpenFinding}
            onApplied={() => { reload(); dataChanged(); }}
          />
        </div>
      ) : (
        <div className={`${ui.panel} p-10 text-center text-xs text-slate-600`}>Loading the plan…</div>
      )}
    </PageContainer>
  );
}

// ============================================================
// Progress
// ============================================================

function Progress({ data }: { data: WorkPackages }) {
  const p = data.progress;
  const items: { label: string; value: ReactNode; hint: string; tone?: string }[] = [
    { label: "Findings", value: p.findings, hint: data.upload ? data.upload.filename : "all uploads" },
    { label: "Fixed", value: `${p.fixed}`, hint: `${p.fixed_percent}% of real findings`, tone: "text-emerald-300" },
    { label: "In progress", value: p.in_progress, hint: "work started" },
    { label: "Still open", value: p.open, hint: "not started" },
    { label: "Risk removed", value: `${p.risk_removed_percent}%`, hint: "share of ASTRA risk fixed", tone: "text-emerald-300" },
    {
      label: "Overdue actions",
      value: data.overdue,
      hint: data.overdue ? "past their deadline" : "none past deadline",
      tone: data.overdue ? "text-red-300" : undefined,
    },
  ];
  return (
    <section className={ui.panel}>
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl bg-slate-800 sm:grid-cols-3 xl:grid-cols-6">
        {items.map((item) => (
          <div key={item.label} className="bg-surface px-5 py-4">
            <div className={ui.label}>{item.label}</div>
            <div className={`mt-2 text-2xl font-semibold ${item.tone ?? "text-white"}`}>{item.value}</div>
            <div className="mt-1 truncate text-[11px] text-slate-500">{item.hint}</div>
          </div>
        ))}
      </div>
      <div className="px-5 pb-5 pt-4">
        <div className="h-2 overflow-hidden rounded-full bg-slate-800" aria-label={`${p.risk_removed_percent}% of the risk removed`}>
          <div className="h-full rounded-full bg-emerald-400 transition-all" style={{ width: `${p.risk_removed_percent}%` }} />
        </div>
      </div>
    </section>
  );
}

// ============================================================
// Send the work out
// ============================================================

function SendOut({ documentId, actions }: { documentId: string | null; actions: number }) {
  const [busy, setBusy] = useState<"csv" | "ics" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const download = async (format: "csv" | "ics") => {
    setBusy(format);
    setError(null);
    try {
      await downloadExport(documentId, format);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The download did not work.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className={ui.panel}>
      <div className="flex flex-col gap-4 px-6 py-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className={ui.eyebrow}>
            <Download size={12} />
            Send the work out
          </div>
          <h2 className={ui.sectionTitle}>
            {actions} action{actions === 1 ? "" : "s"}, ready for your ticket system
          </h2>
          <p className={ui.sectionDescription}>
            One task per action, in fix order, with the steps, the check that proves the fix, the hosts and a due date.
            Jira, Azure DevOps and ServiceNow import the CSV directly. The calendar file adds every deadline.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className={ui.buttonPrimary} onClick={() => void download("csv")} disabled={busy !== null || actions === 0}>
            <Download size={13} />
            {busy === "csv" ? "Preparing…" : "Tasks (CSV)"}
          </button>
          <button className={ui.buttonSecondary} onClick={() => void download("ics")} disabled={busy !== null || actions === 0}>
            <CalendarDays size={13} />
            {busy === "ics" ? "Preparing…" : "Deadlines (.ics)"}
          </button>
        </div>
      </div>
      {error && <div className={`${ui.error} mx-6 mb-5`}>{error}</div>}
    </section>
  );
}

// ============================================================
// Work packages
// ============================================================

function Package({
  pkg,
  onOpenFinding,
  onChanged,
}: {
  pkg: WorkPackage;
  onOpenFinding: (id: string) => void;
  onChanged: () => void;
}) {
  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between`}>
        <div>
          <div className={ui.eyebrow}>
            <Users size={12} />
            Work package
          </div>
          <h2 className={ui.sectionTitle}>{pkg.owner}</h2>
          <p className={ui.sectionDescription}>
            {pkg.actions.length} action{pkg.actions.length === 1 ? "" : "s"} · {pkg.findings} finding{pkg.findings === 1 ? "" : "s"} ·{" "}
            {pkg.risk_percent}% of the open risk · first deadline {formatDate(pkg.next_deadline)}
            {!pkg.from_inventory && " · set the real owner in Asset Inventory"}
          </p>
        </div>
      </div>
      <ol className="divide-y divide-slate-800">
        {pkg.actions.map((action) => (
          <ActionRow key={action.key} action={action} onOpenFinding={onOpenFinding} onChanged={onChanged} />
        ))}
      </ol>
    </section>
  );
}

function ActionRow({
  action,
  onOpenFinding,
  onChanged,
}: {
  action: TrackerAction;
  onOpenFinding: (id: string) => void;
  onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const overdue = action.deadline < new Date().toISOString().slice(0, 10);

  const setAll = async (status: "in_progress" | "remediated", note: string) => {
    setBusy(true);
    setError(null);
    try {
      for (const finding of action.findings) {
        await setFindingStatus(finding.finding_id, status, note);
      }
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That did not work.");
      throw err;
    } finally {
      setBusy(false);
    }
  };

  return (
    <li className="px-6 py-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
        <button
          onClick={() => setOpen((v) => !v)}
          className="flex min-w-0 flex-1 items-start gap-3 text-left"
          aria-expanded={open}
        >
          <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-slate-700 text-[11px] font-semibold text-slate-300">
            {action.order}
          </span>
          <span className="min-w-0">
            <span className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-white">{action.title}</span>
              <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${URGENCY_TONE[action.urgency]}`}>
                {URGENCY_LABEL[action.urgency]}
              </span>
              {action.breaks_chains.length > 0 && (
                <span className="rounded border border-violet-400/40 bg-violet-400/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-violet-300">
                  Breaks attack chain
                </span>
              )}
            </span>
            <span className="mt-1 block text-[11.5px] text-slate-500">
              <span className={overdue ? "font-semibold text-red-300" : ""}>
                {overdue ? "Overdue since" : "Due"} {formatDate(action.deadline)}
              </span>{" "}
              · {action.effort_label} · closes {action.findings.length} finding{action.findings.length === 1 ? "" : "s"} · {action.risk_percent}% of the risk
            </span>
          </span>
          {open ? <ChevronDown size={14} className="mt-1 shrink-0 text-slate-500" /> : <ChevronRight size={14} className="mt-1 shrink-0 text-slate-500" />}
        </button>
        <div className="flex shrink-0 gap-2">
          <button
            className={`${ui.buttonSecondary} px-3 py-2`}
            disabled={busy}
            onClick={() => void setAll("in_progress", `Work started on "${action.title}" (Fix Tracker).`).catch(() => undefined)}
          >
            <PlayCircle size={13} />
            Started
          </button>
          <button className={`${ui.buttonPrimary} px-3 py-2`} disabled={busy} onClick={() => setConfirm(true)}>
            <CheckCircle2 size={13} />
            Fixed
          </button>
        </div>
      </div>
      {error && <div className={`${ui.error} mt-3`}>{error}</div>}

      {open && (
        <div className="mt-4 grid gap-4 pl-9 lg:grid-cols-2">
          <div className={`${ui.inset} p-4`}>
            <div className={ui.label}>Why now</div>
            <p className="mt-1.5 text-xs leading-5 text-slate-300">{action.why_now}</p>
            <div className={`${ui.label} mt-4`}>What to do</div>
            <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-xs leading-5 text-slate-300">
              {action.steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
          <div className={`${ui.inset} p-4`}>
            <div className={ui.label}>How to check the fix worked</div>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-5 text-slate-300">
              {action.verify.length ? action.verify.map((check) => <li key={check}>{check}</li>) : <li>Re-test the finding.</li>}
            </ul>
            <div className={`${ui.label} mt-4`}>Findings</div>
            <ul className="mt-1.5 space-y-1 text-xs">
              {action.findings.map((finding) => (
                <li key={finding.finding_id}>
                  <button className="text-left text-cyan-300 hover:underline" onClick={() => onOpenFinding(finding.finding_id)}>
                    {finding.title}
                  </button>
                  <span className="text-slate-500"> · score {finding.score}</span>
                </li>
              ))}
            </ul>
            {action.hosts.length > 0 && (
              <p className="mt-3 text-[11px] text-slate-500">
                Hosts: {action.hosts.join(", ")}
                {action.more_hosts ? ` and ${action.more_hosts} more` : ""}
              </p>
            )}
          </div>
        </div>
      )}

      {confirm && (
        <ConfirmDialog
          title="Mark this action as fixed?"
          onClose={() => setConfirm(false)}
          choices={[
            {
              label: "Yes, the check passed: mark fixed",
              onChoose: () =>
                setAll("remediated", `Fixed and checked: "${action.title}" (Fix Tracker).`),
            },
          ]}
        >
          <p>
            This closes the {action.findings.length} finding{action.findings.length === 1 ? "" : "s"} of{" "}
            <b className="text-slate-200">{action.title}</b>. Run the check first:
          </p>
          <ul className="list-disc space-y-1 pl-4">
            {(action.verify.length ? action.verify : ["Re-test the finding."]).map((check) => (
              <li key={check}>{check}</li>
            ))}
          </ul>
          <p>A later re-test that still reports it re-opens it automatically.</p>
        </ConfirmDialog>
      )}
    </li>
  );
}

// ============================================================
// Re-test check
// ============================================================

function RetestCheck({
  uploads,
  preferredOriginal,
  onOpenFinding,
  onApplied,
}: {
  uploads: UploadRecord[];
  preferredOriginal: string | null;
  onOpenFinding: (id: string) => void;
  onApplied: () => void;
}) {
  // Newest first: default to "the chosen (or second newest) upload, re-tested by the newest later one".
  const defaultOriginal = preferredOriginal ?? uploads[1]?.document_id ?? "";
  const [originalId, setOriginalId] = useState<string>(defaultOriginal);
  const [retestId, setRetestId] = useState<string>("");
  const [result, setResult] = useState<RetestComparison | null>(null);
  const [includeNotFound, setIncludeNotFound] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const original = originalId || defaultOriginal;
  const originalUpload = uploads.find((u) => u.document_id === original);
  const candidates = uploads.filter(
    (u) => u.document_id !== original && (!originalUpload || u.uploaded_at > originalUpload.uploaded_at),
  );
  const retest = retestId && candidates.some((u) => u.document_id === retestId) ? retestId : (candidates.at(-1)?.document_id ?? "");

  const run = async () => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setResult(await compareRetest(original, retest));
    } catch (err) {
      setError(err instanceof Error ? err.message : "The comparison did not work.");
    } finally {
      setBusy(false);
    }
  };

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      const outcome = await applyRetest(original, retest, includeNotFound);
      setResult(outcome.comparison);
      setDone(
        `${outcome.closed.length} finding${outcome.closed.length === 1 ? "" : "s"} closed as fixed` +
          (outcome.reopened.length ? `, ${outcome.reopened.length} re-opened because the re-test still found them` : "") +
          ". Each change is in the finding's history.",
      );
      onApplied();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  };

  const toClose = result ? result.fixed.filter(open).length + (includeNotFound ? result.not_found.filter(open).length : 0) : 0;
  const toReopen = result ? result.still_open.filter((r) => r.status === "remediated").length : 0;

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <GitCompareArrows size={12} />
          Re-test check
        </div>
        <h2 className={ui.sectionTitle}>Did the fixes work?</h2>
        <p className={ui.sectionDescription}>
          Upload the re-test report or scan on Add Findings like any other report, then compare it here with the original.
          ASTRA matches every issue on every host and tells you what was fixed, what is still open and what is new.
        </p>
      </div>
      <div className="space-y-5 p-6">
        {uploads.length < 2 ? (
          <p className={ui.muted}>Two uploads are needed: the original report and its re-test.</p>
        ) : (
          <div className="grid gap-3 lg:grid-cols-[1fr_1fr_auto] lg:items-end">
            <label className="block">
              <span className={ui.label}>Original report</span>
              <select
                className={`${ui.input} mt-1.5`}
                value={original}
                onChange={(event) => {
                  setOriginalId(event.target.value);
                  setResult(null);
                }}
              >
                {uploads.map((u) => (
                  <option key={u.document_id} value={u.document_id}>
                    {uploadLabel(u)}
                  </option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className={ui.label}>Re-test report</span>
              <select
                className={`${ui.input} mt-1.5`}
                value={retest}
                onChange={(event) => {
                  setRetestId(event.target.value);
                  setResult(null);
                }}
                disabled={candidates.length === 0}
              >
                {candidates.length === 0 && <option value="">No later upload yet</option>}
                {candidates.map((u) => (
                  <option key={u.document_id} value={u.document_id}>
                    {uploadLabel(u)}
                  </option>
                ))}
              </select>
            </label>
            <button className={ui.buttonPrimary} disabled={busy || !original || !retest} onClick={() => void run()}>
              <GitCompareArrows size={13} />
              {busy && !result ? "Comparing…" : "Compare"}
            </button>
          </div>
        )}

        {error && <div className={ui.error}>{error}</div>}
        {done && <div className={ui.success}>{done}</div>}

        {result && (
          <>
            {result.warnings.map((warning) => (
              <div key={warning} className="flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-4 py-3 text-xs text-amber-300">
                <TriangleAlert size={14} className="mt-0.5 shrink-0" />
                {warning}
              </div>
            ))}
            <p className="text-sm text-slate-300">
              <b className="text-emerald-300">{result.fix_rate_percent}%</b> of the original findings are confirmed fixed
              {result.counts.not_found > 0 && (
                <>
                  {" "}
                  (up to <b className="text-slate-200">{result.likely_fix_rate_percent}%</b> if the hosts with nothing reported
                  were really re-tested)
                </>
              )}
              .
            </p>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
              <Group title="Fixed" tone="text-emerald-300" hint="Not reported again; the host was re-tested." rows={result.fixed} onOpenFinding={onOpenFinding} />
              <Group title="Not found again" tone="text-amber-300" hint="Nothing at all was reported on this host. Confirm it was in the re-test's scope." rows={result.not_found} onOpenFinding={onOpenFinding} />
              <Group title="Still open" tone="text-red-300" hint="Reported again: the fix did not work or was not made." rows={result.still_open} onOpenFinding={onOpenFinding} />
              <Group title="New" tone="text-violet-300" hint="Only in the re-test. It is now in the plan above." rows={result.new} onOpenFinding={onOpenFinding} />
            </div>
            <div className={`${ui.inset} flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between`}>
              <div className="space-y-2 text-xs text-slate-400">
                <p>
                  Apply the result: close the confirmed fixes
                  {toReopen > 0 ? `, and re-open ${toReopen} finding${toReopen === 1 ? "" : "s"} that were marked fixed but came back` : ""}.
                </p>
                {result.not_found.length > 0 && (
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={includeNotFound} onChange={(e) => setIncludeNotFound(e.target.checked)} />
                    Also close the {result.not_found.length} not found again (I confirmed those hosts were re-tested)
                  </label>
                )}
              </div>
              <button className={ui.buttonPrimary} disabled={busy || (toClose === 0 && toReopen === 0)} onClick={() => void apply()}>
                <ClipboardCheck size={13} />
                {toClose === 0 && toReopen === 0 ? "Nothing to change" : `Close ${toClose} as fixed`}
              </button>
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function open(row: RetestRow): boolean {
  return row.status === "open" || row.status === "in_progress";
}

function Group({
  title,
  tone,
  hint,
  rows,
  onOpenFinding,
}: {
  title: string;
  tone: string;
  hint: string;
  rows: RetestRow[];
  onOpenFinding: (id: string) => void;
}) {
  return (
    <div className={`${ui.inset} p-4`}>
      <div className="flex items-baseline justify-between">
        <span className={`text-sm font-semibold ${tone}`}>{title}</span>
        <span className={`text-2xl font-semibold ${tone}`}>{rows.length}</span>
      </div>
      <p className="mt-1 text-[11px] leading-4 text-slate-500">{hint}</p>
      <ul className="mt-3 space-y-1.5 text-xs">
        {rows.slice(0, 12).map((row) => (
          <li key={row.finding_id}>
            <button className="text-left text-slate-200 hover:text-cyan-300 hover:underline" onClick={() => onOpenFinding(row.finding_id)}>
              {row.title}
            </button>
            <span className="block text-[11px] text-slate-500">
              {row.host ?? "no host"}
              {row.priority ? ` · ${row.priority}` : ""}
              {row.status === "remediated" ? " · marked fixed" : ""}
            </span>
          </li>
        ))}
        {rows.length > 12 && <li className="text-[11px] text-slate-500">and {rows.length - 12} more</li>}
        {rows.length === 0 && <li className="text-[11px] text-slate-600">None</li>}
      </ul>
    </div>
  );
}

function formatDate(iso: string): string {
  const [y, m, d] = iso.split("-").map(Number);
  return new Date(y, m - 1, d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
