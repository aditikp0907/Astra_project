import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode, Ref } from "react";
import { Download, Eye, FileDown, FileSpreadsheet, FileText, Loader2, Network, PenLine, Printer, Workflow } from "lucide-react";

import { effectivePriority, isActive } from "../api/findings";
import type { Finding, Priority } from "../api/findings";
import PageContainer from "../components/PageContainer";
import RelationshipMap, { PRINT_PALETTE } from "../components/RelationshipMap";
import { ui } from "../components/ui";
import { epssLabel, exposureLabel, FACTOR_LABELS, kevLabel, levelLabel, UNKNOWN } from "../lib/format";
import { STATUS_LABELS } from "../lib/labels";
import { useAsyncData } from "../hooks/useAsyncData";
import { getRemediation } from "../api/remediation";
import type { DecisionStrategy, RemediationPlan, RemediationResponse } from "../api/remediation";

interface ReportsProps {
  findings: Finding[];
  onInvestigate?: (findingId: string) => void;
}

const SETTINGS_KEY = "astra-report-settings";

interface ReportSettings {
  client: string;
  assessor: string;
  title: string;
}

function loadSettings(): ReportSettings {
  const fallback = { client: "", assessor: "", title: "Remediation Decision Plan" };
  try {
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null");
    if (stored && typeof stored === "object") {
      // The old default title is replaced; a title someone typed is kept.
      if (stored.title === "Vulnerability Risk Assessment") stored.title = fallback.title;
      return { ...fallback, ...stored };
    }
    return fallback;
  } catch {
    return fallback;
  }
}

function saveSettings(settings: ReportSettings) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    // Storage unavailable: settings last for this session.
  }
}

const PRIORITY_ORDER: Record<Priority, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

/** Report rating on ASTRA's three tiers, for comparing the two. */
function reportTier(severity: string | null): Priority | null {
  switch ((severity ?? "").toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "HIGH";
    case "MEDIUM":
      return "MEDIUM";
    case "LOW":
    case "INFO":
      return "LOW";
    default:
      return null;
  }
}

function titleOf(finding: Finding) {
  return finding.title || finding.cve_id || finding.finding_id;
}

function severityLabel(value: string | null) {
  if (!value) return "Not rated";
  return value === "INFO" ? "Informational" : levelLabel(value);
}

/** One report a person can open or download: an uploaded file, or combined findings. */
interface ReportEntry {
  key: string;
  kind: "upload" | "manual" | "organisation" | "all";
  title: string;
  organisation: string | null;
  engagement: string | null;
  recordedBy: string | null;
  recordedAt: string | null;
  findings: Finding[];
}

/** Uploaded reports first (newest first), then manual findings per organisation. */
function buildEntries(findings: Finding[]): { separate: ReportEntry[]; combined: ReportEntry[] } {
  const groups = new Map<string, ReportEntry>();
  for (const finding of findings) {
    const fromUpload = finding.source_name === "VAPT_REPORT" && finding.source_document;
    const organisation = finding.report.organisation;
    const key = fromUpload
      ? `doc:${finding.source_document}|${organisation ?? ""}`
      : `manual:${organisation ?? ""}`;
    let entry = groups.get(key);
    if (!entry) {
      entry = {
        key,
        kind: fromUpload ? "upload" : "manual",
        title: fromUpload ? finding.source_document! : `Manual findings${organisation ? ` · ${organisation}` : ""}`,
        organisation,
        engagement: finding.report.engagement,
        recordedBy: null,
        recordedAt: null,
        findings: [],
      };
      groups.set(key, entry);
    }
    entry.findings.push(finding);
    const at = finding.report.uploaded_at ?? finding.report.entered_at ?? finding.created_at;
    if (at && (!entry.recordedAt || at > entry.recordedAt)) {
      entry.recordedAt = at;
      entry.recordedBy = finding.report.uploaded_by ?? finding.report.entered_by;
    }
    entry.engagement ??= finding.report.engagement;
  }

  const separate = [...groups.values()].sort(
    (a, b) =>
      Number(b.kind === "upload") - Number(a.kind === "upload") ||
      (b.recordedAt ?? "").localeCompare(a.recordedAt ?? ""),
  );

  const organisations = [...new Set(findings.map((finding) => finding.report.organisation).filter(Boolean))].sort() as string[];
  const combined: ReportEntry[] = organisations.map((organisation) => ({
    key: `org:${organisation}`,
    kind: "organisation",
    title: `All findings · ${organisation}`,
    organisation,
    engagement: null,
    recordedBy: null,
    recordedAt: null,
    findings: findings.filter((finding) => finding.report.organisation === organisation),
  }));
  combined.push({
    key: "all",
    kind: "all",
    title: "Everything in ASTRA",
    organisation: null,
    engagement: null,
    recordedBy: null,
    recordedAt: null,
    findings,
  });
  return { separate, combined };
}

export default function Reports({ findings, onInvestigate }: ReportsProps) {
  const [settings, setSettings] = useState<ReportSettings>(loadSettings);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [includeClosed, setIncludeClosed] = useState(false);
  const [mapMode, setMapMode] = useState<"mindmap" | "flow">("mindmap");
  const [downloading, setDownloading] = useState<string | null>(null);
  const [pendingDownload, setPendingDownload] = useState<string | null>(null);
  const reportRef = useRef<HTMLDivElement>(null);

  const { separate, combined } = useMemo(() => buildEntries(findings), [findings]);
  const entries = useMemo(() => [...separate, ...combined], [separate, combined]);
  // The newest uploaded report is open by default.
  const selected = entries.find((entry) => entry.key === selectedKey) ?? separate[0] ?? combined[combined.length - 1];

  const scoped = useMemo(
    () =>
      (selected?.findings ?? [])
        .filter((finding) => includeClosed || isActive(finding))
        .sort(
          (a, b) =>
            PRIORITY_ORDER[effectivePriority(a)] - PRIORITY_ORDER[effectivePriority(b)] ||
            b.astra_score - a.astra_score,
        ),
    [selected, includeClosed],
  );

  // Specific remediation plans and the crisis plan for the findings in scope.
  const scopedIds = scoped.map((finding) => finding.finding_id).join(",");
  const remediation = useAsyncData<RemediationResponse | null>(
    (signal) => (scopedIds ? getRemediation(scopedIds.split(","), signal) : Promise.resolve(null)),
    [scopedIds],
    "Unable to build the remediation plan.",
  );

  // The organisation the report is for: typed in, else the report's own.
  const client = settings.client || selected?.organisation || "";
  const reportSettings = { ...settings, client };

  const update = (patch: Partial<ReportSettings>) => {
    const next = { ...settings, ...patch };
    setSettings(next);
    saveSettings(next);
  };

  const fileBase = [
    "ASTRA",
    (client || "Assessment").replace(/[^\w-]+/g, "-"),
    selected?.kind === "upload" ? selected.title.replace(/\.pdf$/i, "").replace(/[^\w-]+/g, "-") : null,
    new Date().toISOString().slice(0, 10),
  ]
    .filter(Boolean)
    .join("-");

  const standaloneHtml = () => {
    const body = reportRef.current?.outerHTML ?? "";
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(
      settings.title,
    )}</title><style>${REPORT_CSS}</style></head><body class="ar-standalone">${body}</body></html>`;
  };

  const downloadPdf = async () => {
    const element = reportRef.current;
    if (!element || downloading) return;
    setDownloading(selected?.key ?? "report");
    element.classList.add("ar-exporting");
    try {
      // Loaded on demand: the PDF library is only needed here.
      const html2pdf = (await import("html2pdf.js")).default;
      // "pagebreak" is supported by html2pdf.js but missing from its types.
      const options = {
          margin: [10, 10, 12, 10] as [number, number, number, number],
          filename: `${fileBase}.pdf`,
          image: { type: "jpeg" as const, quality: 0.95 },
          html2canvas: { scale: 2, useCORS: true, backgroundColor: "#ffffff" },
          jsPDF: { unit: "mm", format: "a4", orientation: "portrait" as const },
          // Breaks are placed by paginate(); html2pdf only slices pages.
          pagebreak: { mode: ["legacy"] },
        };
      // html2pdf renders a copy of the report in its own container. The
      // page breaks are measured on that copy, the exact layout that is
      // captured, so a moved block never leaves a sliver on the page before.
      // Let the browser lay out the export width before measuring.
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      // A long report is one canvas taller than browsers allow (it comes
      // out blank), so it is rendered in chunks appended to one PDF. Each
      // chunk starts on a new page; page breaks inside it are measured on
      // html2pdf's own copy, the exact layout that is captured.
      const chunks = reportChunks(element);
      let worker = html2pdf().set(options) as unknown as PdfWorker;
      chunks.forEach((chunk, index) => {
        if (index > 0) worker = worker.get("pdf").then((pdf) => (pdf as unknown as { addPage(): void }).addPage());
        worker = worker
          .from(chunk)
          .toContainer()
          .get("container")
          .then((container: HTMLElement) => {
            const copy = container.querySelector<HTMLElement>(".astra-report") ?? container;
            paginate(copy);
          })
          .toCanvas()
          .toPdf();
      });
      await worker.save();
    } finally {
      element.classList.remove("ar-exporting");
      setDownloading(null);
    }
  };

  // "Download PDF" on a card opens that report first, then saves it once
  // it has rendered.
  useEffect(() => {
    if (!pendingDownload || selected?.key !== pendingDownload) return;
    const timer = window.setTimeout(() => {
      setPendingDownload(null);
      void downloadPdf();
    }, 250);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingDownload, selected?.key]);

  const printReport = () => {
    // A separate document, so the printout has no app chrome and paginates.
    const frame = document.createElement("iframe");
    frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
    document.body.appendChild(frame);
    const doc = frame.contentDocument;
    if (!doc || !frame.contentWindow) return;
    doc.open();
    doc.write(standaloneHtml());
    doc.close();
    frame.contentWindow.document.title = fileBase;
    setTimeout(() => {
      frame.contentWindow?.focus();
      frame.contentWindow?.print();
      setTimeout(() => frame.remove(), 1000);
    }, 300);
  };

  const downloadHtml = () => download(`${fileBase}.html`, standaloneHtml(), "text/html");

  const downloadCsv = () => {
    const header = [
      "Finding ID", "Title", "Asset", "IP", "Port", "Report severity", "CVSS", "CVE", "CWE",
      "EPSS", "CISA KEV", "Exploited in test", "ASTRA score", "ASTRA priority",
      "Analyst priority", "Confidence", "Status", "Source document", "Remediation",
    ];
    const rows = scoped.map((f) => [
      f.finding_id, titleOf(f), f.asset_name, f.asset_ip ?? "", f.port ?? "",
      f.report.severity ?? "", f.cvss_score ?? "", f.cve_id ?? "", f.cwe_id ?? "",
      f.epss_score ?? "", kevLabel(f.kev_listed), f.report.exploitation_demonstrated ? "Yes" : "No",
      f.astra_score, f.priority, f.analyst_priority ?? "", `${f.confidence}%`,
      STATUS_LABELS[f.status], f.source_document ?? "", f.report.remediation ?? "",
    ]);
    const csv = [header, ...rows]
      .map((row) => row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(","))
      .join("\r\n");
    // Byte-order mark so Excel opens the UTF-8 file correctly.
    download(`${fileBase}.csv`, String.fromCharCode(0xfeff) + csv, "text/csv");
  };

  const open = (key: string) => setSelectedKey(key);
  const openAndDownload = (key: string) => {
    setSelectedKey(key);
    setPendingDownload(key);
  };

  return (
    <PageContainer
      eyebrow="Act · Reporting"
      icon={<FileText size={13} />}
      title="Reports"
      description="Every uploaded VAPT report becomes its own client-ready assessment: executive summary, relationship map, prioritised findings with evidence, and the method. Open one to preview it, or download it as a PDF."
    >
      {findings.length === 0 ? (
        <div className={`${ui.panel} p-12 text-center text-sm text-slate-500`}>
          No reports yet. Upload a VAPT report in Add Findings, and its assessment report appears here.
        </div>
      ) : (
        <>
          <section className="mb-6">
            <div className="mb-3 flex items-end justify-between gap-3">
              <div>
                <div className={ui.label}>Your reports</div>
                <p className="mt-1 text-xs text-slate-500">One report per uploaded file, newest first.</p>
              </div>
            </div>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {separate.map((entry) => (
                <ReportCard
                  key={entry.key}
                  entry={entry}
                  active={selected?.key === entry.key}
                  busy={downloading === entry.key || pendingDownload === entry.key}
                  onOpen={() => open(entry.key)}
                  onDownload={() => openAndDownload(entry.key)}
                />
              ))}
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="mr-1">Combined reports:</span>
              {combined.map((entry) => (
                <button
                  key={entry.key}
                  type="button"
                  onClick={() => open(entry.key)}
                  className={`rounded-full border px-3 py-1.5 transition ${
                    selected?.key === entry.key
                      ? "border-cyan-400/30 bg-cyan-400/[0.08] text-cyan-300"
                      : "border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {entry.title} ({entry.findings.length})
                </button>
              ))}
            </div>
          </section>

          {selected && (
            <section className={`${ui.panel} mb-4`}>
              <div className="flex flex-col gap-4 border-b border-slate-800 p-5 xl:flex-row xl:items-end xl:justify-between">
                <div className="min-w-0">
                  <div className={ui.label}>Open report</div>
                  <h2 className="mt-1 truncate text-lg font-semibold text-white">{selected.title}</h2>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {scoped.length} finding{scoped.length === 1 ? "" : "s"} in this report
                    {!includeClosed && selected.findings.length !== scoped.length
                      ? ` (${selected.findings.length - scoped.length} closed hidden)`
                      : ""}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void downloadPdf()}
                    disabled={!scoped.length || Boolean(downloading)}
                    className={ui.buttonPrimary}
                  >
                    {downloading ? <Loader2 size={13} className="animate-spin" /> : <FileDown size={13} />}
                    {downloading ? "Making PDF…" : "Download PDF"}
                  </button>
                  <button type="button" onClick={printReport} disabled={!scoped.length} className={ui.buttonSecondary}>
                    <Printer size={13} />
                    Print
                  </button>
                  <button type="button" onClick={downloadHtml} disabled={!scoped.length} className={ui.buttonSecondary}>
                    <Download size={13} />
                    HTML
                  </button>
                  <button type="button" onClick={downloadCsv} disabled={!scoped.length} className={ui.buttonSecondary}>
                    <FileSpreadsheet size={13} />
                    CSV
                  </button>
                </div>
              </div>

              <div className="grid gap-4 p-5 md:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_auto]">
                <label className="block">
                  <span className={ui.label}>Report title</span>
                  <input className={`${ui.input} mt-2`} value={settings.title} onChange={(e) => update({ title: e.target.value })} />
                </label>
                <label className="block">
                  <span className={ui.label}>Prepared for</span>
                  <input
                    className={`${ui.input} mt-2`}
                    placeholder={selected.organisation ?? "Organisation name"}
                    value={settings.client}
                    onChange={(e) => update({ client: e.target.value })}
                  />
                </label>
                <label className="block">
                  <span className={ui.label}>Prepared by</span>
                  <input
                    className={`${ui.input} mt-2`}
                    placeholder="Analyst or team"
                    value={settings.assessor}
                    onChange={(e) => update({ assessor: e.target.value })}
                  />
                </label>
                <div className="flex flex-col justify-end gap-2">
                  <label className="flex items-center gap-2 text-xs text-slate-400">
                    <input type="checkbox" checked={includeClosed} onChange={(e) => setIncludeClosed(e.target.checked)} />
                    Include closed findings
                  </label>
                  <div className="flex rounded-lg border border-slate-800 bg-inset p-0.5">
                    {(
                      [
                        ["mindmap", "Mind map", Network],
                        ["flow", "Flow", Workflow],
                      ] as const
                    ).map(([mode, label, Icon]) => (
                      <button
                        key={mode}
                        type="button"
                        onClick={() => setMapMode(mode)}
                        className={`flex flex-1 items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-[11px] font-semibold transition ${
                          mapMode === mode ? "bg-surface text-cyan-300 shadow-sm" : "text-slate-500 hover:text-slate-200"
                        }`}
                      >
                        <Icon size={12} />
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </section>
          )}

          {scoped.length === 0 ? (
            <div className={`${ui.panel} p-12 text-center text-sm text-slate-500`}>
              Every finding in this report is closed. Tick "Include closed findings" to show them.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-inset p-4 sm:p-8">
              <style>{REPORT_CSS}</style>
              <ReportDocument
                ref={reportRef}
                findings={scoped}
                settings={reportSettings}
                mapMode={mapMode}
                sources={[...new Set(scoped.map((finding) => finding.source_document).filter(Boolean))] as string[]}
                onInvestigate={onInvestigate}
                remediation={remediation.data}
              />
            </div>
          )}
        </>
      )}
    </PageContainer>
  );
}

function ReportCard({
  entry,
  active,
  busy,
  onOpen,
  onDownload,
}: {
  entry: ReportEntry;
  active: boolean;
  busy: boolean;
  onOpen: () => void;
  onDownload: () => void;
}) {
  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 } as Record<Priority, number>;
  for (const finding of entry.findings) if (isActive(finding)) counts[effectivePriority(finding)] += 1;
  const when = entry.recordedAt ? new Date(entry.recordedAt).toLocaleDateString() : null;

  return (
    <div
      className={`flex flex-col rounded-xl border bg-surface p-4 transition ${
        active ? "border-cyan-400/40 ring-1 ring-cyan-400/20" : "border-slate-800 hover:border-slate-700"
      }`}
    >
      <div className="flex items-start gap-3">
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-400/15 bg-cyan-400/[0.06] text-cyan-300">
          {entry.kind === "upload" ? <FileText size={16} /> : <PenLine size={16} />}
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-semibold text-slate-200" title={entry.title}>
            {entry.title}
          </div>
          <div className="truncate text-[11px] text-slate-500">
            {[entry.organisation, entry.engagement].filter(Boolean).join(" · ") || "No organisation recorded"}
          </div>
          <div className="truncate text-[11px] text-slate-600">
            {[entry.recordedBy ? `by ${entry.recordedBy}` : null, when].filter(Boolean).join(" · ")}
          </div>
        </div>
      </div>
      <div className="mt-3 flex items-center gap-3 text-[11px]">
        <span className="font-mono text-slate-300">{entry.findings.length} findings</span>
        <span className="text-red-300">{counts.HIGH} high</span>
        <span className="text-amber-300">{counts.MEDIUM} medium</span>
        <span className="text-emerald-300">{counts.LOW} low</span>
      </div>
      <div className="mt-4 grid grid-cols-2 gap-2">
        <button type="button" onClick={onOpen} className={`${ui.buttonSecondary} py-2`}>
          <Eye size={13} />
          {active ? "Open" : "View"}
        </button>
        <button type="button" onClick={onDownload} disabled={busy} className={`${ui.buttonPrimary} py-2`}>
          {busy ? <Loader2 size={13} className="animate-spin" /> : <FileDown size={13} />}
          {busy ? "Making…" : "PDF"}
        </button>
      </div>
    </div>
  );
}

// ============================================================
// The report document
// ============================================================

interface DocumentProps {
  ref: Ref<HTMLDivElement>;
  findings: Finding[];
  settings: ReportSettings;
  mapMode: "mindmap" | "flow";
  sources: string[];
  onInvestigate?: (findingId: string) => void;
  remediation?: RemediationResponse | null;
}

function ReportDocument({ ref, findings, settings, mapMode, sources, onInvestigate, remediation }: DocumentProps) {
  const generated = new Date();
  const dateText = generated.toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });

  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 } as Record<Priority, number>;
  for (const finding of findings) counts[effectivePriority(finding)] += 1;

  const assets = new Set(findings.map((finding) => finding.asset_name));
  const exposedAssets = new Set(
    findings.filter((finding) => finding.internet_facing === true).map((finding) => finding.asset_name),
  );
  const kev = findings.filter((finding) => finding.kev_listed === true);
  const exploited = findings.filter((finding) => finding.report.exploitation_demonstrated);
  const reviewed = findings.filter((finding) => finding.review_status === "reviewed");
  const lowConfidence = findings.filter((finding) => finding.confidence < 50);

  const changed = findings
    .map((finding) => ({ finding, reported: reportTier(finding.report.severity), astra: effectivePriority(finding) }))
    .filter((item) => item.reported && item.reported !== item.astra);
  const raised = changed.filter((item) => PRIORITY_ORDER[item.astra] < PRIORITY_ORDER[item.reported!]);
  const lowered = changed.filter((item) => PRIORITY_ORDER[item.astra] > PRIORITY_ORDER[item.reported!]);

  const top = findings.slice(0, 5);
  const total = findings.length;
  const strategy = remediation?.strategy ?? null;
  // Sections are numbered in order; the appendix is lettered.
  let sectionNumber = 0;
  const next = () => String(++sectionNumber);

  return (
    <div ref={ref} className="astra-report">
      {/* Cover */}
      <section className="ar-cover ar-page">
        <div className="ar-brand">
          <svg width="30" height="30" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4.5 20 12 4.5 19.5 20M8 13h8" stroke="#2145d6" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" opacity="0.6" />
            <circle cx="4.5" cy="20" r="1.9" fill="#2145d6" />
            <circle cx="19.5" cy="20" r="1.9" fill="#2145d6" />
            <circle cx="8" cy="13" r="1.5" fill="#2145d6" />
            <circle cx="16" cy="13" r="1.5" fill="#2145d6" />
            <path d="M12 1.2 13.1 3.4 15.3 4.5 13.1 5.6 12 7.8 10.9 5.6 8.7 4.5 10.9 3.4Z" fill="#2145d6" />
          </svg>
          <div>
            <div className="ar-brand-name">ASTRA</div>
            <div className="ar-brand-sub">Adaptive Security Threat Reasoning and Assessment</div>
          </div>
        </div>

        <div className="ar-cover-main">
          <div className="ar-kicker">Confidential · Remediation decision plan</div>
          <h1 className="ar-title">{settings.title || "Remediation Decision Plan"}</h1>
          {settings.client && <div className="ar-client">Prepared for {settings.client}</div>}
          <p className="ar-cover-note">
            Built from {sources.length ? sources.join(", ") : "the findings recorded in ASTRA"}. The testers' report
            says what is wrong; this plan says what to do first, how the findings combine, and what to check before
            acting.
          </p>

          <div className="ar-cover-stats">
            <CoverStat label="Findings in the report" value={total} />
            {strategy ? (
              <>
                <CoverStat label="Actions to fix them" value={strategy.summary.actions} />
                <CoverStat
                  label="Risk removed by the first 3 actions"
                  value={`${100 - strategy.summary.risk_after_first_three}%`}
                  tone="high"
                />
                <CoverStat label="Attack chains" value={strategy.summary.chains} tone={strategy.summary.chains ? "high" : undefined} />
              </>
            ) : (
              <>
                <CoverStat label="High priority" value={counts.HIGH} tone="high" />
                <CoverStat label="Assets" value={assets.size} />
                <CoverStat label="Known exploited (KEV)" value={kev.length} tone={kev.length ? "high" : undefined} />
              </>
            )}
          </div>
        </div>

        <table className="ar-meta">
          <tbody>
            <tr>
              <th>Date</th>
              <td>{dateText}</td>
            </tr>
            {settings.assessor && (
              <tr>
                <th>Prepared by</th>
                <td>{settings.assessor}</td>
              </tr>
            )}
            {metaRows(findings).map(([label, value]) => (
              <tr key={label}>
                <th>{label}</th>
                <td>{value}</td>
              </tr>
            ))}
            <tr>
              <th>Source</th>
              <td>{sources.length ? sources.join(", ") : "Findings recorded in ASTRA"}</td>
            </tr>
            <tr>
              <th>Method</th>
              <td>ASTRA scoring model {findings[0]?.model_version ?? "2.2"} · CVSS, FIRST EPSS, CISA KEV, CERT-In, asset context</td>
            </tr>
          </tbody>
        </table>
      </section>

      {strategy && <DecisionBrief strategy={strategy} total={total} number={next()} />}
      {strategy && <FixSequence strategy={strategy} number={next()} />}
      {strategy && strategy.chains.length > 0 && <AttackChains strategy={strategy} number={next()} />}
      {strategy && <VerifyFirst strategy={strategy} number={next()} />}
      {strategy && <PlanCheck strategy={strategy} number={next()} />}

      {/* What ASTRA adds to the testers' report */}
      <section className="ar-section ar-page">
        <SectionTitle number={next()} title={strategy ? "What ASTRA adds to the testers' report" : "Executive summary"} />
        {strategy && <AddsSummary strategy={strategy} total={total} />}
        <p className="ar-lead">
          This assessment covers <b>{total}</b> finding{total === 1 ? "" : "s"} across <b>{assets.size}</b> asset
          {assets.size === 1 ? "" : "s"}
          {exposedAssets.size ? (
            <>
              , <b>{exposedAssets.size}</b> of them internet-facing
            </>
          ) : null}
          . ASTRA rates <b className="ar-high">{counts.HIGH} as high priority</b>, {counts.MEDIUM} as medium and{" "}
          {counts.LOW} as low, combining technical severity with evidence of exploitation, exposure and business
          impact.
          {kev.length > 0 && (
            <>
              {" "}
              <b>{kev.length}</b> finding{kev.length === 1 ? " involves a vulnerability" : "s involve vulnerabilities"}{" "}
              that CISA lists as known to be exploited by attackers; these warrant immediate remediation.
            </>
          )}
          {exploited.length > 0 && (
            <>
              {" "}
              The assessors exploited <b>{exploited.length}</b> finding{exploited.length === 1 ? "" : "s"} during the
              test, confirming they are exploitable in this environment.
            </>
          )}
        </p>

        <div className="ar-distribution" aria-label="Priority distribution">
          {(["HIGH", "MEDIUM", "LOW"] as Priority[]).map((priority) =>
            counts[priority] ? (
              <div
                key={priority}
                className={`ar-dist-${priority.toLowerCase()}`}
                style={{ flexGrow: counts[priority] }}
                title={`${priority}: ${counts[priority]}`}
              >
                {priority} · {counts[priority]}
              </div>
            ) : null,
          )}
        </div>

        <div className="ar-kpis">
          <Kpi label="High" value={counts.HIGH} tone="high" />
          <Kpi label="Medium" value={counts.MEDIUM} tone="medium" />
          <Kpi label="Low" value={counts.LOW} tone="low" />
          <Kpi label="In CISA KEV" value={kev.length} />
          <Kpi label="Exploited in test" value={exploited.length} />
          <Kpi label="Analyst-reviewed" value={`${reviewed.length}/${total}`} />
        </div>

        <h3 className="ar-h3">Top priorities</h3>
        <ol className="ar-top">
          {top.map((finding) => (
            <li key={finding.finding_id}>
              <div className="ar-top-head">
                <PriorityTag priority={effectivePriority(finding)} />
                <b>{titleOf(finding)}</b>
                <span className="ar-muted">
                  {" "}
                  · {finding.asset_name} · score {finding.astra_score}
                </span>
              </div>
              <div className="ar-top-why">{whyLine(finding)}</div>
            </li>
          ))}
        </ol>

        {(raised.length > 0 || lowered.length > 0) && (
          <>
            <h3 className="ar-h3">Where ASTRA differs from the report's severity</h3>
            <p className="ar-small">
              The report's own ratings measure technical severity. ASTRA adds evidence of real-world exploitation and
              organisational context, so some findings move.
            </p>
            <table className="ar-table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Report</th>
                  <th>ASTRA</th>
                  <th>Main reason</th>
                </tr>
              </thead>
              <tbody>
                {[...raised, ...lowered].slice(0, 10).map(({ finding, astra, reported }) => (
                  <tr key={finding.finding_id}>
                    <td>{titleOf(finding)}</td>
                    <td>{severityLabel(finding.report.severity)}</td>
                    <td>
                      <PriorityTag priority={effectivePriority(finding)} />
                    </td>
                    <td>
                      {PRIORITY_ORDER[astra] < PRIORITY_ORDER[reported!] ? whyLine(finding) : whyLower(finding)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}

        {lowConfidence.length > 0 && (
          <p className="ar-note">
            {lowConfidence.length} finding{lowConfidence.length === 1 ? " rests" : "s rest"} mostly on default values
            (confidence below 50%). Adding asset context in ASTRA's inventory will make those priorities more precise.
          </p>
        )}
      </section>

      {/* 2. Relationship map */}
      <section className="ar-section ar-page">
        <SectionTitle number={next()} title={mapMode === "mindmap" ? "Relationship mind map" : "Relationship flow"} />
        <p className="ar-small">
          {mapMode === "mindmap"
            ? "Each branch is an asset and its findings, coloured by priority. Dashed arcs join findings that share a weakness (CWE) or vulnerability (CVE): fixing the root cause once can close several findings."
            : "How assets, findings, weaknesses and threat evidence connect. Shared weaknesses and threat signals are drawn once, so common root causes stand out."}
        </p>
        <div className="ar-map">
          <RelationshipMap
            findings={findings}
            mode={mapMode}
            palette={PRINT_PALETTE}
            centreLabel={settings.client || "Assessment"}
            oneSided
            onOpen={onInvestigate}
          />
        </div>
      </section>

      {/* 3. Summary table */}
      <section className="ar-section ar-page">
        <SectionTitle number={next()} title="Findings overview" />
        <table className="ar-table ar-overview">
          <colgroup>
            <col style={{ width: "4%" }} />
            <col style={{ width: "37%" }} />
            <col style={{ width: "14%" }} />
            <col style={{ width: "7%" }} />
            <col style={{ width: "9%" }} />
            <col style={{ width: "6%" }} />
            <col style={{ width: "12%" }} />
            <col style={{ width: "11%" }} />
          </colgroup>
          <thead>
            <tr>
              <th>#</th>
              <th>Finding · asset · CVE</th>
              <th>Report</th>
              <th>CVSS</th>
              <th>EPSS</th>
              <th>KEV</th>
              <th>ASTRA</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((finding, index) => (
              <tr key={finding.finding_id}>
                <td>{index + 1}</td>
                <td>
                  <a href={`#f-${finding.finding_id}`}>{titleOf(finding)}</a>
                  <div className="ar-cell-sub">
                    {finding.asset_name}
                    {finding.cve_id && <span className="ar-mono"> · {finding.cve_id}</span>}
                  </div>
                </td>
                <td>{severityLabel(finding.report.severity)}</td>
                <td>{finding.cvss_score?.toFixed(1) ?? "-"}</td>
                <td>{finding.epss_score != null ? epssLabel(finding.epss_score) : "-"}</td>
                <td>{finding.kev_listed === true ? <b className="ar-high">Yes</b> : finding.kev_listed === false ? "No" : "-"}</td>
                <td>
                  <PriorityTag priority={effectivePriority(finding)} />
                  <div className="ar-cell-sub">score {finding.astra_score}</div>
                </td>
                <td>{STATUS_LABELS[finding.status]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* 4. Detailed findings */}
      <section className="ar-section ar-page">
        <SectionTitle number={next()} title="Detailed findings" />
        {findings.map((finding, index) => (
          <FindingDetail
            key={finding.finding_id}
            finding={finding}
            index={index + 1}
            plan={remediation?.plans[finding.finding_id]}
          />
        ))}
      </section>

      {/* 5. Risk treatment and crisis plan */}
      {remediation && <RiskPlan programme={remediation.programme} number={next()} />}

      {/* 6. Method */}
      <section className="ar-section ar-page">
        <SectionTitle number={next()} title="Methodology" />
        <p className="ar-small">
          ASTRA is a deterministic, explainable scoring model. Every score is the weighted sum of four factors, each
          normalised to 0–1. CVSS is used as an input and never modified. Values a source did not provide are shown
          as unknown and use documented neutral defaults; they are never assumed safe.
        </p>
        <table className="ar-table">
          <thead>
            <tr>
              <th>Factor</th>
              <th>Weight</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Technical severity</td>
              <td>30%</td>
              <td>CVSS base score; the report's severity rating when no CVSS score exists</td>
            </tr>
            <tr>
              <td>Exploitation likelihood</td>
              <td>35%</td>
              <td>CISA KEV (US) or CERT-In (India) reports of active exploitation; otherwise FIRST EPSS and exploitation demonstrated in the test</td>
            </tr>
            <tr>
              <td>Exposure</td>
              <td>15%</td>
              <td>Internet-facing or internal asset</td>
            </tr>
            <tr>
              <td>Business impact</td>
              <td>20%</td>
              <td>Highest of asset criticality, data sensitivity and CIA impact</td>
            </tr>
          </tbody>
        </table>
        <p className="ar-small">
          <b>Priority tiers:</b> High ≥ 70, Medium 57–69, Low &lt; 57. A vulnerability listed in CISA KEV is always at
          least High, in line with CISA Binding Operational Directive 22-01. <b>Confidence</b> is the share of the
          score that rests on observed evidence rather than defaults, and is reported separately from priority.
        </p>
        <p className="ar-small">
          <b>Sources:</b> NIST NVD (CVSS, CWE), FIRST EPSS (exploitation probability, refreshed daily), CISA Known
          Exploited Vulnerabilities catalogue (US), CERT-In vulnerability notes (India), the VAPT report, and the organisation's asset inventory. Every value
          retains its source and retrieval time in ASTRA.
        </p>
        <p className="ar-small">
          <b>Limitations:</b> KEV is a lower bound on exploitation. Findings without a CVE cannot be enriched with
          EPSS or KEV and rely on the report's evidence. Priorities support, but do not replace, the analyst's
          judgement; analyst decisions are recorded beside ASTRA's recommendation.
        </p>
      </section>

      <footer className="ar-footer">
        ASTRA · {settings.client || "Security assessment"} · Confidential · Generated {dateText}
      </footer>
    </div>
  );
}

// ============================================================
// Parts
// ============================================================

function FindingDetail({ finding, index, plan }: { finding: Finding; index: number; plan?: RemediationPlan }) {
  const priority = effectivePriority(finding);
  const related = finding.report.related_cves.filter((item) => !item.primary);
  const location = [
    finding.asset_ip,
    finding.hostname && finding.hostname !== finding.asset_name ? finding.hostname : null,
    finding.port ? `port ${finding.port}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <article id={`f-${finding.finding_id}`} className={`ar-finding ar-border-${priority.toLowerCase()}`}>
      <header className="ar-finding-head">
        <div>
          <div className="ar-finding-num">Finding {index}</div>
          <h3 className="ar-finding-title">{titleOf(finding)}</h3>
          <div className="ar-muted">
            {finding.asset_name}
            {location ? ` · ${location}` : ""}
          </div>
        </div>
        <div className="ar-score">
          <PriorityTag priority={priority} />
          <div className="ar-score-num">{finding.astra_score}</div>
          <div className="ar-score-label">ASTRA score</div>
          {finding.analyst_priority && finding.analyst_priority !== finding.priority && (
            <div className="ar-score-label">ASTRA recommended {finding.priority}; analyst set {finding.analyst_priority}</div>
          )}
        </div>
      </header>

      <div className="ar-grid">
        <Field label="Report severity" value={severityLabel(finding.report.severity)} />
        <Field
          label="CVSS"
          value={
            finding.cvss_score != null
              ? `${finding.cvss_score.toFixed(1)}${finding.report.cvss_source === "computed from report vector" ? " (from vector)" : ""}`
              : UNKNOWN
          }
        />
        <Field label="CVE" value={finding.cve_id ?? "None stated"} mono />
        <Field label="CWE" value={finding.cwe_id ?? UNKNOWN} mono />
        <Field label="EPSS" value={epssLabel(finding.epss_score)} />
        <Field label="CISA KEV (US)" value={kevLabel(finding.kev_listed)} />
        <Field
          label="CERT-In (India)"
          value={
            finding.report.certin
              ? `${finding.report.certin.code}${finding.report.certin.exploited ? " · exploited" : ""}`
              : "No note"
          }
        />
        <Field label="Exposure" value={exposureLabel(finding.internet_facing)} />
        <Field label="Asset criticality" value={levelLabel(finding.asset_criticality)} />
        <Field label="Exploited in test" value={finding.report.exploitation_demonstrated ? "Yes" : "Not stated"} />
        <Field label="Confidence" value={`${finding.confidence}%`} />
        <Field label="Status" value={STATUS_LABELS[finding.status]} />
        <Field label="Review" value={finding.review_status === "reviewed" ? "Reviewed" : "Pending"} />
      </div>

      <AddedByAstra finding={finding} />

      {related.length > 0 && finding.report.cve_source !== "version_match" && (
        <p className="ar-small">
          <b>Also listed:</b>{" "}
          {related
            .map(
              (item) =>
                `${item.cve_id}${item.kev_listed ? " (KEV)" : ""}${
                  item.epss_score != null ? ` EPSS ${epssLabel(item.epss_score)}` : ""
                }`,
            )
            .join(", ")}
          . The finding is scored on {finding.cve_id}, the CVE with the strongest exploitation evidence.
        </p>
      )}

      {finding.description && (
        <>
          <h4 className="ar-h4">Description</h4>
          <p className="ar-body">{finding.description}</p>
        </>
      )}

      {finding.report.impact && finding.report.impact !== finding.description && (
        <>
          <h4 className="ar-h4">Impact</h4>
          <p className="ar-body">{finding.report.impact}</p>
        </>
      )}

      <h4 className="ar-h4">Why ASTRA prioritised it</h4>
      <div className="ar-factors">
        {finding.factors.map((factor) => (
          <div key={factor.name} className="ar-factor">
            <span>{FACTOR_LABELS[factor.name] ?? factor.name}</span>
            <span className="ar-bar">
              <span
                className={factor.source === "default" ? "ar-bar-default" : "ar-bar-fill"}
                style={{ width: `${Math.round(factor.value * 100)}%` }}
              />
            </span>
            <span className="ar-factor-val">
              +{factor.contribution.toFixed(1)}
              {factor.source === "default" ? " · default" : factor.source === "reported" ? " · report" : ""}
            </span>
          </div>
        ))}
      </div>
      <ul className="ar-reasons">
        {finding.reasons.slice(0, 6).map((reason, index) => (
          <li key={index}>{reason}</li>
        ))}
      </ul>

      {plan ? (
        <PlanBlock plan={plan} />
      ) : (
        <>
          <h4 className="ar-h4">Recommendation</h4>
          <p className="ar-body">
            {finding.report.remediation ??
              (finding.kev_listed
                ? "Apply the vendor's fix or CISA's required action for this KEV entry as a priority."
                : "No recommendation was stated in the report. Apply the vendor's fix or a compensating control.")}
          </p>
        </>
      )}

      {finding.analyst_notes && (
        <>
          <h4 className="ar-h4">Analyst notes</h4>
          <p className="ar-body">{finding.analyst_notes}</p>
        </>
      )}
    </article>
  );
}

/** Text with `code` spans, for commands and configuration lines in plans. */
function Rich({ text }: { text: string }) {
  const parts = text.split(/(`[^`]+`)/g);
  return (
    <>
      {parts.map((part, index) =>
        part.startsWith("`") && part.endsWith("`") && part.length > 2 ? (
          <code key={index} className="ar-code">
            {part.slice(1, -1)}
          </code>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

function day(value: string): string {
  return new Date(`${value}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

/** The specific remediation plan inside a detailed finding. */
function PlanBlock({ plan }: { plan: RemediationPlan }) {
  const steps: [string, string[]][] = [
    ["Fix", plan.fix],
    ["Until it is fixed", plan.until_fixed],
    ["Check the fix worked", plan.verify],
    ["Watch for", plan.watch_for.filter((item) => item !== "—")],
  ];
  return (
    <>
      <h4 className="ar-h4">Remediation plan</h4>
      <div className={`ar-plan-due ar-due-${plan.urgency.toLowerCase()}`}>
        <span>
          <b>Fix by {day(plan.deadline)}</b> · {plan.deadline_reason}
        </span>
        <span className="ar-muted">Owner: {plan.owner}</span>
      </div>
      {steps.map(([title, items], stepIndex) =>
        items.length ? (
          <div key={title} className="ar-plan-step">
            <div className="ar-plan-step-title">
              {stepIndex + 1}. {title}
            </div>
            <ol className="ar-plan-list">
              {items.map((item, index) => (
                <li key={index}>
                  <Rich text={item} />
                </li>
              ))}
            </ol>
          </div>
        ) : null,
      )}
      <p className="ar-plan-basis">
        <b>CISA SSVC decision: {plan.ssvc.decision}</b> — {plan.ssvc.meaning}
        {plan.ssvc.assumed.length > 0 && <> Assumed: {plan.ssvc.assumed.join(", ").toLowerCase()}.</>}
        {plan.ssvc.flips[0] && <> {plan.ssvc.flips[0].text}</>}
      </p>
      {plan.basis.length > 0 && <p className="ar-plan-basis">Based on: {plan.basis.join(" · ")}</p>}
    </>
  );
}

const URGENCY_LABEL: Record<string, string> = { CRITICAL: "Immediately", HIGH: "This week", MEDIUM: "This month", LOW: "This quarter" };

/** Risk left after each action, as a percentage of the total. */
function BurnDown({ strategy }: { strategy: DecisionStrategy }) {
  const actions = strategy.actions;
  const W = 640, H = 190, left = 34, bottom = 28, top = 14;
  const plotH = H - bottom - top;
  const slot = (W - left) / (actions.length + 1);
  const bar = Math.min(34, slot * 0.62);
  const y = (pct: number) => top + plotH * (1 - pct / 100);
  const points = [{ order: 0, residual: 100, title: "Today" }, ...actions.map((a) => ({ order: a.order, residual: a.residual_percent, title: a.title }))];
  const labelled = new Set([0, Math.min(3, actions.length), actions.length]);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="ar-burn" role="img" aria-label="Risk remaining after each action">
      {[0, 50, 100].map((g) => (
        <g key={g}>
          <line x1={left} x2={W} y1={y(g)} y2={y(g)} stroke="#e6e9ef" strokeWidth={1} />
          <text x={left - 6} y={y(g) + 3} textAnchor="end" fontSize={9} fill="#616d85">
            {g}%
          </text>
        </g>
      ))}
      {points.map((point, index) => {
        const x = left + slot * (index + 0.5) - bar / 2;
        const h = Math.max(0, y(0) - y(point.residual));
        return (
          <g key={point.order}>
            <rect x={x} y={y(point.residual)} width={bar} height={h} rx={3} fill={index === 0 ? "#9aa7c2" : "#2145d6"} opacity={index === 0 ? 0.7 : 0.9}>
              <title>{`${index === 0 ? "Today" : `After action ${point.order}: ${point.title}`} — ${point.residual}% of the risk left`}</title>
            </rect>
            {labelled.has(index) && (
              <text x={x + bar / 2} y={y(point.residual) - 4} textAnchor="middle" fontSize={10} fontWeight={700} fill="#141b2d">
                {point.residual}%
              </text>
            )}
            <text x={x + bar / 2} y={H - 12} textAnchor="middle" fontSize={9.5} fill="#616d85">
              {index === 0 ? "Now" : `#${point.order}`}
            </text>
          </g>
        );
      })}
      <line x1={left} x2={W} y1={y(0)} y2={y(0)} stroke="#9aa7c2" strokeWidth={1} />
    </svg>
  );
}

/** One page: what to do first, what to answer first, and why. */
function DecisionBrief({ strategy, total, number }: { strategy: DecisionStrategy; total: number; number: string }) {
  const first = strategy.actions.slice(0, 5);
  const removed = 100 - strategy.summary.risk_after_first_three;
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="Decision brief" />
      <p className="ar-lead">
        The testers reported <b>{total} findings</b>. Many share a root cause, so they are fixed by{" "}
        <b>{strategy.summary.actions} actions</b>. Doing the first three removes{" "}
        <b className="ar-high">{removed}% of the risk</b>
        {strategy.summary.chains > 0 && (
          <>
            {" "}
            and breaks {strategy.chains.filter((c) => strategy.actions.slice(0, 3).some((a) => a.breaks_chains.includes(c.name))).length} of
            the {strategy.summary.chains} attack chains ASTRA found
          </>
        )}
        .
      </p>

      <h3 className="ar-h3">Do these first</h3>
      <table className="ar-table ar-brief-table">
        <colgroup>
          <col style={{ width: "6%" }} />
          <col style={{ width: "46%" }} />
          <col style={{ width: "17%" }} />
          <col style={{ width: "15%" }} />
          <col style={{ width: "16%" }} />
        </colgroup>
        <thead>
          <tr>
            <th>#</th>
            <th>Action · why now</th>
            <th>When</th>
            <th>Effort</th>
            <th>Risk left after</th>
          </tr>
        </thead>
        <tbody>
          {first.map((action) => (
            <tr key={action.key}>
              <td>
                <b>{action.order}</b>
              </td>
              <td>
                <b>{action.title}</b>
                <div className="ar-cell-sub">{action.why_now}</div>
              </td>
              <td>
                {URGENCY_LABEL[action.urgency]}
                <div className="ar-cell-sub">by {day(action.deadline)}</div>
              </td>
              <td>{action.effort_label}</td>
              <td>
                <b>{action.residual_percent}%</b>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <h3 className="ar-h3">Risk remaining after each action</h3>
      <BurnDown strategy={strategy} />

      {strategy.verify_first.questions.length > 0 && (
        <>
          <h3 className="ar-h3">Answer these before you start</h3>
          <ul className="ar-reasons">
            {strategy.verify_first.questions.slice(0, 3).map((q) => (
              <li key={q.question}>
                <b>{q.question}</b> If not: {q.if_no.toLowerCase()} If yes: {q.if_yes.toLowerCase()}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

/** Every action in order: steps, findings closed, how to confirm it worked. */
function FixSequence({ strategy, number }: { strategy: DecisionStrategy; number: string }) {
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="Fix sequence" />
      <p className="ar-small">
        Ordered by urgency (anything known to be exploited first, whatever the effort), then by risk removed per unit
        of effort, with extra weight for actions that break an attack chain. Each action closes all the findings
        listed under it.
      </p>
      {strategy.actions.map((action) => (
        <div key={action.key} className={`ar-action ar-border-${action.urgency === "CRITICAL" ? "high" : action.urgency.toLowerCase()}`}>
          <div className="ar-action-head">
            <div>
              <div className="ar-finding-num">Action {action.order}</div>
              <div className="ar-action-title">{action.title}</div>
              <div className="ar-cell-sub">{action.why_now}</div>
            </div>
            <div className="ar-action-meta">
              <div>
                <b>{URGENCY_LABEL[action.urgency]}</b> · by {day(action.deadline)}
              </div>
              <div className="ar-muted">Effort: {action.effort_label}</div>
              <div className="ar-muted">Risk left after: {action.residual_percent}%</div>
            </div>
          </div>
          <div className="ar-plan-step-title">Closes</div>
          <div className="ar-chips">
            {action.findings.map((f) => (
              <span key={f.finding_id} className="ar-chip">
                {f.title}
              </span>
            ))}
          </div>
          <div className="ar-plan-step-title">Do</div>
          <ol className="ar-plan-list">
            {action.steps.map((step, index) => (
              <li key={index}>
                <Rich text={step} />
              </li>
            ))}
          </ol>
          <div className="ar-plan-step-title">Done when</div>
          <ul className="ar-plan-list">
            {action.verify.map((step, index) => (
              <li key={index}>
                <Rich text={step} />
              </li>
            ))}
          </ul>
          <p className="ar-plan-basis">
            Where: {action.hosts.join(", ")}
            {action.more_hosts ? ` and ${action.more_hosts} more` : ""} · Owner: {action.owner}
          </p>
        </div>
      ))}
    </section>
  );
}

/** How findings combine into attacks, and the cheapest place to break each. */
function AttackChains({ strategy, number }: { strategy: DecisionStrategy; number: string }) {
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="Attack chains" />
      <p className="ar-small">
        A VAPT report lists findings one by one. An attacker uses them together. Each chain below is made only of
        findings in this report, in the order an attacker would use them. Closing every finding in one step breaks
        the whole chain.
      </p>
      {strategy.chains.map((chain) => (
        <div key={`${chain.name}-${chain.where}`} className="ar-chain">
          <div className="ar-action-title">
            {chain.name} <span className="ar-muted">· {chain.where}</span>
          </div>
          <div className="ar-cell-sub">{chain.story}</div>
          <div className="ar-chain-steps">
            {chain.steps.map((step, index) => (
              <div key={step.label} className={`ar-chain-step${step.label === chain.break_at ? " ar-chain-cut" : ""}`}>
                <div className="ar-chain-label">
                  {index + 1}. {step.label}
                  {step.label === chain.break_at && <span className="ar-cut-tag">break here</span>}
                </div>
                {step.findings.map((f) => (
                  <div key={f.finding_id} className="ar-chain-finding">
                    {f.title}
                  </div>
                ))}
              </div>
            ))}
          </div>
          <p className="ar-chain-advice">{chain.break_advice}</p>
        </div>
      ))}
    </section>
  );
}

/** The facts that would change the plan, and the order to re-test. */
function VerifyFirst({ strategy, number }: { strategy: DecisionStrategy; number: string }) {
  const { questions, confirm } = strategy.verify_first;
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="Verify first, then re-test in this order" />
      {questions.length > 0 && (
        <>
          <p className="ar-small">
            ASTRA re-scored every finding with each unknown fact set to its best and worst case. These are the facts
            whose answer changes priorities. Until they are answered, the plan assumes the worse case.
          </p>
          <table className="ar-table ar-plan-table">
            <colgroup>
              <col style={{ width: "30%" }} />
              <col style={{ width: "22%" }} />
              <col style={{ width: "18%" }} />
              <col style={{ width: "30%" }} />
            </colgroup>
            <thead>
              <tr>
                <th>Question</th>
                <th>If not</th>
                <th>If yes</th>
                <th>How to answer</th>
              </tr>
            </thead>
            <tbody>
              {questions.map((q) => (
                <tr key={q.question}>
                  <td>
                    <b>{q.question}</b>
                  </td>
                  <td>{q.if_no}</td>
                  <td>{q.if_yes}</td>
                  <td>{q.how}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {confirm.length > 0 && (
        <>
          <h3 className="ar-h3">Confirm before a large fix</h3>
          <p className="ar-small">High-priority findings whose priority rests mostly on the testers' word: reproduce them first.</p>
          <ul className="ar-plan-list">
            {confirm.map((c) => (
              <li key={c.finding_id}>
                <b>{c.title}</b> — {c.why} <Rich text={c.how} />
              </li>
            ))}
          </ul>
        </>
      )}
      <h3 className="ar-h3">Re-test order for the next build</h3>
      <p className="ar-small">Re-test in the same order as the fixes; a finding is closed only when its check passes.</p>
      <table className="ar-table ar-plan-table">
        <colgroup>
          <col style={{ width: "6%" }} />
          <col style={{ width: "30%" }} />
          <col style={{ width: "64%" }} />
        </colgroup>
        <thead>
          <tr>
            <th>#</th>
            <th>Action</th>
            <th>Check</th>
          </tr>
        </thead>
        <tbody>
          {strategy.actions.map((action) => (
            <tr key={action.key}>
              <td>{action.order}</td>
              <td>
                <b>{action.title}</b>
                <div className="ar-cell-sub">{action.findings.length} finding{action.findings.length === 1 ? "" : "s"}</div>
              </td>
              <td>
                <Rich text={action.verify[0] ?? "Repeat the testers' check."} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Two independent checks on the plan: the fix order and the SSVC decisions. */
function PlanCheck({ strategy, number }: { strategy: DecisionStrategy; number: string }) {
  const evaluation = strategy.evaluation;
  const ssvc = strategy.ssvc;
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="How this plan was checked" />
      <p className="ar-small">
        A plan is only useful if it is better than the obvious alternative. ASTRA checks its own work with CISA's
        Stakeholder-Specific Vulnerability Categorization (SSVC), a decision method that does not use ASTRA's score.
      </p>

      {evaluation && (
        <>
          <h3 className="ar-h3">Is this order better than fixing by severity?</h3>
          <table className="ar-table">
            <thead>
              <tr>
                <th>Fix order</th>
                <th>Average risk still open while fixing</th>
                <th>Risk removed in the first quarter of the work</th>
              </tr>
            </thead>
            <tbody>
              {evaluation.orders.map((order, index) => (
                <tr key={order.name}>
                  <td>{index === 0 ? <b>{order.name}</b> : order.name}</td>
                  <td>{index === 0 ? <b>{order.open_risk_percent}%</b> : `${order.open_risk_percent}%`}</td>
                  <td>{index === 0 ? <b>{order.removed_in_first_quarter}%</b> : `${order.removed_in_first_quarter}%`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="ar-small">
            {evaluation.astra_vs_best_baseline > 0
              ? `ASTRA's order leaves ${evaluation.astra_vs_best_baseline} percentage points less risk open than the best alternative (${evaluation.baseline.toLowerCase()}).`
              : "For this report the orders perform the same; with few actions, there is little to reorder."}{" "}
            Lower is better in the middle column. {evaluation.note}
          </p>
        </>
      )}

      <h3 className="ar-h3">CISA SSVC decisions</h3>
      <div className="ar-kpis">
        {(["Act", "Attend", "Track*", "Track"] as const).map((decision) => (
          <Kpi key={decision} label={decision} value={ssvc.counts[decision]} tone={decision === "Act" ? "high" : decision === "Attend" ? "medium" : undefined} />
        ))}
        <Kpi label="Rest on assumptions" value={ssvc.unstable_count} />
        <Kpi label="Disagree with ASTRA" value={ssvc.disagree_count} />
      </div>
      {ssvc.disagree.length > 0 && (
        <>
          <h3 className="ar-h3">Where the two methods disagree (review these)</h3>
          <table className="ar-table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>ASTRA</th>
                <th>SSVC</th>
              </tr>
            </thead>
            <tbody>
              {ssvc.disagree.map((row) => (
                <tr key={row.title}>
                  <td>
                    {row.title}
                    {row.count > 1 && <span className="ar-muted"> · {row.count} hosts</span>}
                  </td>
                  <td>{row.astra}</td>
                  <td>{row.ssvc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {ssvc.unstable.length > 0 && (
        <>
          <h3 className="ar-h3">Decisions that depend on an assumption</h3>
          <p className="ar-small">
            SSVC never allows "unknown"; it assumes the most reasonable value. ASTRA shows those assumptions and what
            would change if they are wrong.
          </p>
          <ul className="ar-reasons">
            {ssvc.unstable.slice(0, 6).map((row) => (
              <li key={row.title}>
                <b>{row.title}</b> ({row.decision}){row.count > 1 && ` · ${row.count} hosts`}: {row.flip}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

/** The counts of what ASTRA added on top of the report. */
function AddsSummary({ strategy, total }: { strategy: DecisionStrategy; total: number }) {
  const a = strategy.adds.added;
  const rows: [string, string][] = [
    ["Grouped into actions", `${total} findings → ${strategy.summary.actions} actions with an order, owner, deadline and a check that proves each fix`],
    ["Attack chains", strategy.summary.chains ? `${strategy.summary.chains} ways the findings combine, with where to break each` : "None found"],
    ["Decision-relevant questions", strategy.summary.questions ? `${strategy.summary.questions} facts that would change priorities if answered` : "None"],
    ["Weakness type (CWE)", `${a.cwe} finding${a.cwe === 1 ? "" : "s"} classified from their own words`],
    ["CVE from versions", `${a.cve} finding${a.cve === 1 ? "" : "s"} matched to CVEs in NIST NVD`],
    ["Exploitation evidence", `${a.epss} with FIRST EPSS, ${a.kev} on the CISA KEV list`],
    ["MITRE ATT&CK", `${a.attack} finding${a.attack === 1 ? "" : "s"} mapped to techniques`],
    ["Fixed versions", `${a.fixed_version} finding${a.fixed_version === 1 ? "" : "s"} with the version that fixes them (NVD)`],
  ];
  return (
    <>
      <p className="ar-small">
        Everything the testers wrote is kept as given. ASTRA adds the following, each with its source.
      </p>
      <table className="ar-table">
        <tbody>
          {rows.map(([label, value]) => (
            <tr key={label}>
              <td style={{ width: "28%" }}>
                <b>{label}</b>
              </td>
              <td>{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

/** Section: time-boxed waves of fixes and the crisis plan. */
function RiskPlan({ programme, number }: { programme: RemediationResponse["programme"]; number: string }) {
  const { summary, waves, crisis } = programme;
  return (
    <section className="ar-section ar-page">
      <SectionTitle number={number} title="Deadlines per finding and crisis plan" />
      <p className="ar-lead">
        Every open finding has an owner, a deadline and a test that proves it is fixed.{" "}
        {summary.immediate > 0 && (
          <>
            <b className="ar-high">{summary.immediate} must be fixed within 48 hours</b> (known exploited or exploited in
            the test),{" "}
          </>
        )}
        {summary.this_week} within 7 days, {summary.this_month} within 30 days and {summary.this_quarter} within 90 days.
        Deadlines run from {day(programme.generated_on)}.
      </p>

      {waves.map((wave) => (
        <div key={wave.urgency} className="ar-wave">
          <h3 className="ar-h3">
            <span className={`ar-wave-dot ar-dot-${wave.urgency.toLowerCase()}`} />
            {wave.label} — {wave.window} ({wave.items.length})
          </h3>
          <table className="ar-table ar-plan-table">
            <colgroup>
              <col style={{ width: "23%" }} />
              <col style={{ width: "37%" }} />
              <col style={{ width: "28%" }} />
              <col style={{ width: "12%" }} />
            </colgroup>
            <thead>
              <tr>
                <th>Finding · where</th>
                <th>Action</th>
                <th>Done when</th>
                <th>Deadline</th>
              </tr>
            </thead>
            <tbody>
              {wave.items.map((item) => (
                <tr key={item.finding_id}>
                  <td>
                    <b>{item.title}</b>
                    <div className="ar-cell-sub">{item.where}</div>
                  </td>
                  <td>
                    <Rich text={item.action} />
                    <div className="ar-cell-sub">Owner: {item.owner}</div>
                  </td>
                  <td>
                    <Rich text={item.verify} />
                  </td>
                  <td>{day(item.deadline)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}

      <h3 className="ar-h3">If an attacker gets in first: crisis plan</h3>
      <p className="ar-small">
        The findings below are the ones attackers are most likely to use. If any of the signs listed appears before the
        fix is in place, treat it as an incident and follow these steps.
      </p>
      <table className="ar-table">
        <thead>
          <tr>
            <th style={{ width: "20%" }}>When</th>
            <th>What to do</th>
          </tr>
        </thead>
        <tbody>
          {crisis.timeline.map((row) => (
            <tr key={row.when}>
              <td>
                <b>{row.when}</b>
              </td>
              <td>{row.do}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <table className="ar-table">
        <thead>
          <tr>
            <th style={{ width: "20%" }}>Role</th>
            <th>Responsibility</th>
          </tr>
        </thead>
        <tbody>
          {crisis.roles.map((row) => (
            <tr key={row.role}>
              <td>
                <b>{row.role}</b>
              </td>
              <td>{row.does}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {crisis.scenarios.map((scenario, index) => (
        <div key={scenario.finding_id} className="ar-scenario">
          <div className="ar-scenario-title">
            Scenario {index + 1}: {scenario.title}
          </div>
          <div className="ar-cell-sub">
            {scenario.where} · {scenario.why}
          </div>
          <div className="ar-scenario-grid">
            {(
              [
                ["Signs to watch for", scenario.detect],
                ["Contain", scenario.contain],
                ["Preserve evidence", scenario.evidence],
              ] as [string, string[]][]
            ).map(([title, items]) => (
              <div key={title}>
                <div className="ar-plan-step-title">{title}</div>
                <ul className="ar-plan-list">
                  {items.map((item, itemIndex) => (
                    <li key={itemIndex}>
                      <Rich text={item} />
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      ))}

      <h3 className="ar-h3">Rules</h3>
      <ul className="ar-reasons">
        {crisis.decision_rules.map((rule, index) => (
          <li key={index}>{rule}</li>
        ))}
      </ul>
    </section>
  );
}

/** Engagement, testing firm, test date and uploaders of the findings in scope. */
function metaRows(findings: Finding[]): [string, string][] {
  const distinct = (pick: (finding: Finding) => string | null) =>
    [...new Set(findings.map(pick).filter(Boolean))] as string[];
  const rows: [string, string][] = [];
  const engagements = distinct((finding) => finding.report.engagement);
  const firms = distinct((finding) => finding.report.assessor);
  const dates = distinct((finding) => finding.report.test_date).sort();
  const uploaders = distinct((finding) => finding.report.uploaded_by ?? finding.report.entered_by);
  if (engagements.length) rows.push([engagements.length > 1 ? "Engagements" : "Engagement", engagements.join(", ")]);
  if (firms.length) rows.push(["Tested by", firms.join(", ")]);
  if (dates.length) rows.push(["Test date", dates.length > 1 ? `${dates[0]} to ${dates[dates.length - 1]}` : dates[0]]);
  if (uploaders.length) rows.push(["Recorded by", uploaders.join(", ")]);
  return rows;
}

/** What ASTRA found beyond the report: version CVEs, weakness type, ATT&CK. */
function AddedByAstra({ finding }: { finding: Finding }) {
  const report = finding.report;
  const version = report.version_match;
  const lines: ReactNode[] = [];

  if (version && version.cve_count) {
    const exploited = version.kev_count ? `, ${version.kev_count} actively exploited (CISA KEV)` : "";
    lines.push(
      version.scored ? (
        <>
          The report names <b>{version.product} {version.version}</b> but no CVE. NVD lists {version.cve_count} CVEs for this
          version{exploited}; the finding is scored on <b>{finding.cve_id}</b>, the one with the strongest exploitation
          evidence. Confirm the installed patch level.
        </>
      ) : (
        <>
          Also observed: {version.product} {version.version} has {version.cve_count} known CVEs{exploited}. They are not part
          of this finding's score; consider a separate finding.
        </>
      ),
    );
  }
  if (report.cwe_source && finding.cwe_id) {
    lines.push(
      <>
        Weakness type <b>{finding.cwe_id}</b>
        {report.weakness_name ? ` (${report.weakness_name})` : ""}, {report.cwe_source}.
      </>,
    );
  }

  const techniques = report.attack_mappings;
  if (!lines.length && !techniques.length) return null;

  return (
    <>
      {lines.length > 0 && (
        <>
          <h4 className="ar-h4">Added by ASTRA</h4>
          <ul className="ar-reasons">
            {lines.map((line, index) => (
              <li key={index}>{line}</li>
            ))}
          </ul>
        </>
      )}
      {techniques.length > 0 && (
        <>
          <h4 className="ar-h4">MITRE ATT&amp;CK techniques</h4>
          <table className="ar-table ar-attack">
            <tbody>
              {techniques.map((mapping) => (
                <tr key={mapping.technique_id}>
                  <td className="ar-mono">{mapping.technique_id}</td>
                  <td>
                    <b>{mapping.name}</b>
                    <div className="ar-muted">
                      {mapping.role === "exploitation_technique"
                        ? "How it is exploited"
                        : mapping.role === "primary_impact"
                          ? "What it gives an attacker"
                          : "What attackers did next"}
                    </div>
                  </td>
                  <td className="ar-muted">
                    {mapping.basis === "cve"
                      ? `MITRE CTID mapping of ${mapping.cve}`
                      : mapping.basis === "definition"
                        ? "ATT&CK definition of this weakness"
                        : "Typical for this weakness type (suggestion)"}
                    {finding.attack_technique === mapping.technique_id ? " · confirmed by analyst" : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </>
  );
}

function whyLine(finding: Finding): string {
  const parts: string[] = [];
  if (finding.kev_listed) parts.push("listed in CISA KEV");
  if (finding.report.exploitation_demonstrated) parts.push("exploited during the test");
  if ((finding.epss_score ?? 0) >= 0.1) parts.push(`EPSS ${epssLabel(finding.epss_score)}`);
  if (finding.internet_facing === true) parts.push("internet-facing");
  if (finding.cvss_score != null && finding.cvss_score >= 9) parts.push(`critical CVSS ${finding.cvss_score.toFixed(1)}`);
  else if (finding.cvss_score != null && finding.cvss_score >= 7) parts.push(`high CVSS ${finding.cvss_score.toFixed(1)}`);
  if (["high", "critical"].includes((finding.asset_criticality ?? "").toLowerCase()))
    parts.push(`${finding.asset_criticality?.toLowerCase()}-criticality asset`);
  if (!parts.length) {
    if ((finding.epss_score ?? 1) < 0.01 && finding.epss_score != null) parts.push("low exploitation likelihood");
    else if (finding.report.severity) parts.push(`${severityLabel(finding.report.severity).toLowerCase()} severity in the report`);
    else parts.push("limited evidence; review context");
  }
  const text = parts.join(", ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Why ASTRA rates a finding below the report: the evidence that is missing. */
function whyLower(finding: Finding): string {
  const parts: string[] = [];
  if (finding.kev_listed !== true && !finding.report.exploitation_demonstrated) {
    parts.push(
      finding.epss_score != null
        ? `low exploitation likelihood (EPSS ${epssLabel(finding.epss_score)}), not in CISA KEV`
        : "no evidence of exploitation",
    );
  }
  if (finding.internet_facing === false) parts.push("internal asset");
  if (["low", "none"].includes((finding.asset_criticality ?? "").toLowerCase())) parts.push("low-criticality asset");
  if (finding.cvss_score == null) parts.push("no CVSS score; rated from the report's severity");
  if (!finding.asset_criticality && !finding.data_sensitivity) parts.push("business impact unknown");
  const text = parts.join(", ") || "context lowers the risk";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function SectionTitle({ number, title }: { number: string; title: string }) {
  return (
    <h2 className="ar-h2">
      <span className="ar-h2-num">{number}</span>
      {title}
    </h2>
  );
}

function CoverStat({ label, value, tone }: { label: string; value: number | string; tone?: "high" }) {
  return (
    <div className="ar-cover-stat">
      <div className={`ar-cover-val ${tone === "high" ? "ar-high" : ""}`}>{value}</div>
      <div className="ar-cover-label">{label}</div>
    </div>
  );
}

function Kpi({ label, value, tone }: { label: string; value: number | string; tone?: "high" | "medium" | "low" }) {
  return (
    <div className={`ar-kpi ${tone ? `ar-kpi-${tone}` : ""}`}>
      <div className="ar-kpi-val">{value}</div>
      <div className="ar-kpi-label">{label}</div>
    </div>
  );
}

function PriorityTag({ priority }: { priority: Priority }) {
  return <span className={`ar-tag ar-tag-${priority.toLowerCase()}`}>{priority}</span>;
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="ar-field">
      <div className="ar-field-label">{label}</div>
      <div className={mono ? "ar-mono" : undefined}>{value}</div>
    </div>
  );
}

function download(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type: `${type};charset=utf-8` }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function escapeHtml(value: string) {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

// ============================================================
// PDF page breaks
// ============================================================

/** The part of html2pdf's worker chain used here (missing from its types). */
interface PdfWorker {
  from(source: HTMLElement): PdfWorker;
  toContainer(): PdfWorker;
  get(key: "container" | "pdf"): PdfWorker;
  then(callback: (value: HTMLElement) => void): PdfWorker;
  toCanvas(): PdfWorker;
  toPdf(): PdfWorker;
  save(): Promise<void>;
}

// Tallest chunk rendered at once (CSS px). At scale 2 the canvas is twice
// this; browsers refuse canvases above about 32,000 px.
const CHUNK_HEIGHT = 12000;

/**
 * The report split into detached copies no taller than CHUNK_HEIGHT, each
 * wrapped in the report's own classes so it is styled the same. Top-level
 * sections are packed together; a section taller than a chunk is split
 * between its children (a heading, a finding card, a table).
 */
function reportChunks(report: HTMLElement): HTMLElement[] {
  const units: { node: HTMLElement; height: number }[] = [];
  for (const child of Array.from(report.children) as HTMLElement[]) {
    if (child.offsetHeight <= CHUNK_HEIGHT || child.children.length < 2) {
      units.push({ node: child.cloneNode(true) as HTMLElement, height: child.offsetHeight });
      continue;
    }
    let shell = child.cloneNode(false) as HTMLElement;
    let height = 0;
    for (const part of Array.from(child.children) as HTMLElement[]) {
      if (height && height + part.offsetHeight > CHUNK_HEIGHT) {
        units.push({ node: shell, height });
        shell = child.cloneNode(false) as HTMLElement;
        height = 0;
      }
      shell.appendChild(part.cloneNode(true));
      height += part.offsetHeight;
    }
    if (height) units.push({ node: shell, height });
  }

  const chunks: HTMLElement[] = [];
  let current: HTMLElement | null = null;
  let height = 0;
  for (const unit of units) {
    if (!current || height + unit.height > CHUNK_HEIGHT) {
      current = document.createElement("div");
      current.className = report.className;
      chunks.push(current);
      height = 0;
    }
    current.appendChild(unit.node);
    height += unit.height;
  }
  return chunks;
}

// A4 printable area with the export margins [10, 10, 12, 10] mm.
const PAGE_WIDTH_MM = 190;
const PAGE_HEIGHT_MM = 275;
// Blocks that must not be split across pages, and headings kept with what follows.
const KEEP_TOGETHER = ".ar-finding, .ar-scenario, .ar-plan-due, .ar-action, .ar-chain, .ar-burn, .ar-map, .ar-table tr, .ar-kpis, .ar-top li, .ar-cover-stats, .ar-distribution, .ar-note, .ar-meta, .ar-factor";
// Inside a finding too tall for one page: break between these, never through them.
const FINE_BLOCKS = ".ar-finding-head, .ar-grid, .ar-body, .ar-small, .ar-reasons li, .ar-lead, .ar-finding p, .ar-finding li, .ar-plan-step-title, .ar-scenario li";
const KEEP_WITH_NEXT = ".ar-h2, .ar-h3, .ar-h4";
// Moved blocks start a little below the page edge: the PDF library rounds
// page heights, and a block starting exactly on the edge leaves a sliver.
const SAFETY = 30;

/**
 * Push every block that would cross a page boundary to the next page by
 * inserting a spacer before it, start each section on a new page, and keep
 * headings with the text under them. Measured on the laid-out report at the
 * PDF's exact width, so the spacers line up with html2pdf's page slices.
 * Returns the spacers it inserted.
 */
function paginate(root: HTMLElement): HTMLElement[] {
  const pageHeight = (root.getBoundingClientRect().width * PAGE_HEIGHT_MM) / PAGE_WIDTH_MM;
  const spacers: HTMLElement[] = [];
  const top = () => root.getBoundingClientRect().top;

  const insertBefore = (element: HTMLElement, height: number) => {
    let spacer: HTMLElement;
    if (element.tagName === "TR") {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 99;
      cell.className = "ar-pdf-spacer";
      cell.style.height = `${height}px`;
      row.appendChild(cell);
      spacer = row;
    } else {
      spacer = document.createElement("div");
      spacer.className = "ar-pdf-spacer";
      spacer.style.height = `${height}px`;
    }
    element.parentElement?.insertBefore(spacer, element);
    spacers.push(spacer);
  };

  const blocks = Array.from(
    root.querySelectorAll<HTMLElement>(`.ar-section.ar-page, ${KEEP_TOGETHER}, ${KEEP_WITH_NEXT}, ${FINE_BLOCKS}`),
  );
  // Blocks moved as a whole: whatever is inside them moves with them.
  const whole = new Set<HTMLElement>();
  for (const block of blocks) {
    let ancestor = block.parentElement;
    let inside = false;
    while (ancestor && ancestor !== root) {
      if (whole.has(ancestor)) {
        inside = true;
        break;
      }
      ancestor = ancestor.parentElement;
    }
    if (inside) continue;

    const rect = block.getBoundingClientRect();
    const start = rect.top - top();
    const end = rect.bottom - top();
    const offset = start % pageHeight;
    const room = pageHeight - offset;

    if (block.matches(".ar-section.ar-page")) {
      if (offset > 4) insertBefore(block, room + SAFETY);
      continue;
    }
    if (block.matches(KEEP_WITH_NEXT)) {
      // A heading needs its own height plus ~90px of what follows.
      if (rect.height + 90 > room && offset > 4) insertBefore(block, room + SAFETY);
      continue;
    }
    // Glyph descenders reach a few pixels below a line's box: a block that
    // ends just above the page edge would leave them on the next page.
    const crosses = Math.floor(start / pageHeight) !== Math.floor((end + 6) / pageHeight);
    const fits = rect.height <= pageHeight * 0.95;
    if (fits) whole.add(block);
    // Fits on a page: move it whole. Too tall: it splits between its
    // rows and paragraphs (handled as the loop reaches them); start it on
    // a fresh page only if little of it would fit here.
    if (crosses && offset > 4 && (fits || room < pageHeight * 0.3)) {
      insertBefore(block, room + SAFETY);
    }
  }
  return spacers;
}

// ============================================================
// Report stylesheet: used in the app preview and in the exported file,
// so both look the same. Always light "paper", whatever the app theme.
// ============================================================

const REPORT_CSS = `
.astra-report{--ink:#141b2d;--ink2:#2c374d;--muted:#616d85;--line:#dfe3ea;--soft:#f4f6fa;--brand:#2145d6;--high:#d92d20;--medium:#b76e00;--low:#0f8a50;
  background:#fff;color:var(--ink);font-family:Inter,"Inter Variable","Segoe UI",system-ui,sans-serif;font-size:13px;line-height:1.55;
  max-width:900px;margin:0 auto;padding:56px 64px;border-radius:6px;box-shadow:0 1px 3px rgba(20,27,45,.08),0 12px 40px -18px rgba(20,27,45,.25)}
.astra-report *{box-sizing:border-box}
.astra-report b{font-weight:650}
.ar-standalone{margin:0;background:#e9edf3;padding:24px}
/* Exactly the PDF's printable width (A4 minus 10 mm margins), so the page
   breaks measured on screen match the captured pages. */
.astra-report.ar-exporting{box-shadow:none;border-radius:0;width:190mm;max-width:190mm;margin:0;padding:0 6px;font-size:12px}
.ar-exporting .ar-cover{min-height:1020px}
.ar-exporting .ar-section{padding-top:8px}
.ar-brand{display:flex;align-items:center;gap:12px}
.ar-brand-name{font-family:Manrope,"Manrope Variable",Inter,sans-serif;font-weight:800;letter-spacing:.18em;font-size:15px;color:var(--brand)}
.ar-brand-sub{font-size:10.5px;color:var(--muted);letter-spacing:.02em}
.ar-cover{min-height:980px;display:flex;flex-direction:column;justify-content:space-between}
.ar-cover-main{padding:120px 0 60px;border-bottom:1px solid var(--line)}
.ar-kicker{font-size:11px;font-weight:700;letter-spacing:.18em;text-transform:uppercase;color:var(--brand)}
.ar-title{font-family:Manrope,"Manrope Variable",Inter,sans-serif;font-size:44px;line-height:1.1;font-weight:800;letter-spacing:-.02em;margin:18px 0 10px;color:var(--ink)}
.ar-client{font-size:18px;color:var(--ink2)}
.ar-cover-stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-top:64px}
.ar-cover-stat{border-top:3px solid var(--ink);padding-top:12px}
.ar-cover-val{font-family:Manrope,Inter,sans-serif;font-size:34px;font-weight:800}
.ar-cover-label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.1em}
.ar-meta{border-collapse:collapse;font-size:12px;margin-top:40px}
.ar-meta th{text-align:left;color:var(--muted);font-weight:600;padding:5px 24px 5px 0;vertical-align:top;white-space:nowrap}
.ar-meta td{padding:5px 0}
.ar-section{padding-top:48px}
.ar-h2{font-family:Manrope,Inter,sans-serif;font-size:22px;font-weight:800;margin:0 0 16px;display:flex;align-items:center;gap:12px;color:var(--ink)}
.ar-h2-num{display:inline-block;flex:none;width:30px;height:30px;line-height:30px;text-align:center;border-radius:8px;background:var(--brand);color:#fff;font-size:14px}
.ar-h3{font-size:14px;font-weight:700;margin:28px 0 10px;color:var(--ink)}
.ar-h4{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin:16px 0 6px}
.ar-lead{font-size:14.5px;line-height:1.7;color:var(--ink2);margin:0 0 20px}
.ar-small{font-size:12px;color:var(--ink2);margin:8px 0}
.ar-body{margin:0;color:var(--ink2);white-space:pre-line}
.ar-muted{color:var(--muted)}
.ar-mono{font-family:"JetBrains Mono",Consolas,monospace;font-size:11.5px}
.ar-high{color:var(--high)}
.ar-note{margin-top:20px;padding:10px 14px;background:#fff8eb;border-left:3px solid var(--medium);font-size:12px;color:#7a4106}
.ar-distribution{display:flex;border-radius:6px;overflow:hidden;margin:6px 0 18px;font-size:11px;font-weight:700;color:#fff}
.ar-distribution>div{display:block;min-width:84px;height:30px;line-height:30px;text-align:center;white-space:nowrap;padding:0 6px}
.ar-dist-high{background:var(--high)}.ar-dist-medium{background:#e19a0b}.ar-dist-low{background:var(--low)}
.ar-kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px}
.ar-kpi{background:var(--soft);border-radius:8px;padding:12px 14px;border-top:3px solid #c6cdd9}
.ar-kpi-high{border-top-color:var(--high)}.ar-kpi-medium{border-top-color:#e19a0b}.ar-kpi-low{border-top-color:var(--low)}
.ar-kpi-val{font-family:Manrope,Inter,sans-serif;font-size:22px;font-weight:800}
.ar-kpi-label{font-size:10.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
.ar-top{margin:0;padding-left:20px}
.ar-top li{margin:0 0 10px}
.ar-top-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.ar-top-why{font-size:12px;color:var(--muted);margin-top:2px}
.ar-tag{display:inline-block;line-height:normal;font-size:9.5px;font-weight:800;letter-spacing:.08em;padding:2px 8px;border-radius:4px;color:#fff;vertical-align:middle;white-space:nowrap;text-align:center}
.ar-tag-high{background:var(--high)}.ar-tag-medium{background:#e19a0b}.ar-tag-low{background:var(--low)}
.ar-table{width:100%;border-collapse:collapse;font-size:11.5px;margin:10px 0}
.ar-table th{background:var(--soft);text-align:left;font-weight:700;color:var(--ink2);padding:7px 8px;border-bottom:1px solid var(--line);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em}
.ar-table td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.ar-table td .ar-tag{margin-top:1px}
.ar-overview{table-layout:fixed}
.ar-overview td:nth-child(2){overflow-wrap:anywhere}
.ar-overview td,.ar-overview th{overflow-wrap:break-word;hyphens:auto}
.ar-cell-sub{font-size:10.5px;color:var(--muted);margin-top:2px}
.ar-cell-sub .ar-mono{font-size:10px}
.ar-kpi-label{overflow-wrap:anywhere}
.ar-pdf-spacer{display:block;width:100%;border:0;padding:0;margin:0}
.ar-cover-note{font-size:13px;line-height:1.6;color:var(--ink2);max-width:600px;margin:14px 0 0}
.ar-burn{width:100%;height:auto;margin:4px 0 8px}
.ar-brief-table td{font-size:11.5px}
.ar-action{border:1px solid var(--line);border-left:5px solid #c6cdd9;border-radius:8px;padding:14px 16px;margin:0 0 14px;break-inside:avoid}
.ar-action-head{display:flex;justify-content:space-between;gap:16px;border-bottom:1px solid var(--line);padding-bottom:8px;margin-bottom:6px}
.ar-action-title{font-size:15px;font-weight:750;color:var(--ink)}
.ar-action-meta{text-align:right;font-size:11.5px;min-width:170px}
.ar-chips{display:flex;flex-wrap:wrap;gap:4px 6px;margin:2px 0 4px}
.ar-chip{font-size:10.5px;border:1px solid var(--line);background:var(--soft);border-radius:4px;padding:1px 6px;color:var(--ink2)}
.ar-chain{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:12px 0;break-inside:avoid}
.ar-chain-steps{display:flex;gap:8px;margin-top:8px}
.ar-chain-step{flex:1;border:1px solid var(--line);border-radius:6px;padding:8px 10px;background:var(--soft);position:relative}
.ar-chain-step + .ar-chain-step::before{content:"→";position:absolute;left:-8px;top:50%;transform:translate(-50%,-50%);color:var(--muted);font-weight:700}
.ar-chain-cut{border:2px solid var(--high);background:#fff}
.ar-chain-label{font-size:11px;font-weight:700;color:var(--ink);margin-bottom:4px}
.ar-cut-tag{margin-left:6px;font-size:9px;font-weight:800;text-transform:uppercase;letter-spacing:.06em;color:#fff;background:var(--high);border-radius:3px;padding:1px 5px}
.ar-chain-finding{font-size:11px;color:var(--ink2);margin:2px 0}
.ar-chain-advice{font-size:12px;font-weight:600;color:var(--ink);margin:8px 0 0}
.ar-exporting .ar-map svg{max-height:200mm}
/* Plain coloured monospace: boxed inline code overlaps wrapped lines in the PDF. */
.ar-code{font-family:"JetBrains Mono",Consolas,monospace;font-size:10.5px;color:#1d3fae;overflow-wrap:anywhere}
.ar-plan-due{display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 16px;font-size:12px;padding:8px 12px;border-radius:6px;background:var(--soft);border-left:4px solid #c6cdd9;margin:4px 0 10px}
.ar-due-critical{border-left-color:var(--high);background:#fdf1f0}.ar-due-high{border-left-color:var(--high)}.ar-due-medium{border-left-color:#e19a0b}.ar-due-low{border-left-color:var(--low)}
.ar-plan-step{margin:0 0 8px}
.ar-plan-step-title{font-size:11px;font-weight:700;color:var(--ink);margin:6px 0 2px}
.ar-plan-list{margin:0;padding-left:20px;font-size:12px;color:var(--ink2)}
.ar-plan-list li{margin:0 0 3px}
.ar-plan-basis{font-size:10.5px;color:var(--muted);margin:6px 0 0}
.ar-plan-table{table-layout:fixed}
.ar-plan-table td{font-size:11px;overflow-wrap:break-word}
.ar-wave-dot{display:inline-block;width:10px;height:10px;border-radius:99px;margin-right:8px;background:#c6cdd9}
.ar-dot-critical,.ar-dot-high{background:var(--high)}.ar-dot-medium{background:#e19a0b}.ar-dot-low{background:var(--low)}
.ar-scenario{border:1px solid var(--line);border-left:4px solid var(--high);border-radius:8px;padding:12px 14px;margin:12px 0}
.ar-scenario-title{font-size:13px;font-weight:700;color:var(--ink)}
.ar-scenario-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:6px}
@media (max-width:760px){.ar-scenario-grid{grid-template-columns:1fr}}
/* html2canvas draws text in small coloured boxes a few pixels low; in the
   PDF the boxes reach further down so the text sits inside them. */
.ar-exporting .ar-tag{line-height:11px;padding:1px 8px 8px}
.ar-exporting .ar-h2-num{line-height:22px;height:30px}
.ar-exporting .ar-distribution>div{line-height:22px}
.ar-exporting .ar-cut-tag{display:inline-block;line-height:9px;padding:1px 5px 6px}
.ar-table a{color:var(--ink);text-decoration:none;font-weight:600}
.ar-table td.ar-mono{white-space:nowrap;font-size:10.5px}
.ar-attack td{padding:5px 8px}
.ar-map{border:1px solid var(--line);border-radius:10px;padding:12px;margin-top:12px}
.ar-finding{border:1px solid var(--line);border-left:5px solid #c6cdd9;border-radius:8px;padding:20px 22px;margin:0 0 18px;break-inside:avoid}
.ar-border-high{border-left-color:var(--high)}.ar-border-medium{border-left-color:#e19a0b}.ar-border-low{border-left-color:var(--low)}
.ar-finding-head{display:flex;justify-content:space-between;gap:20px;border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:12px}
.ar-finding-num{font-size:10.5px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--brand)}
.ar-finding-title{font-size:17px;font-weight:750;margin:3px 0;color:var(--ink)}
.ar-score{text-align:right;min-width:120px}
.ar-score-num{font-family:Manrope,Inter,sans-serif;font-size:30px;font-weight:800;line-height:1.1;margin-top:4px}
.ar-score-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
.ar-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px 16px;margin-bottom:6px}
.ar-field{font-size:12px}
.ar-field-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
.ar-factors{display:grid;gap:5px;margin:4px 0 8px}
.ar-factor{display:grid;grid-template-columns:170px 1fr 110px;align-items:center;gap:10px;font-size:11.5px}
.ar-bar{position:relative;display:block;height:8px;background:#e8ecf3;border-radius:99px}
.ar-bar-fill,.ar-bar-default{position:absolute;left:0;top:0;display:block;height:8px;max-width:100%;border-radius:99px;background:var(--brand)}
.ar-bar-default{background:repeating-linear-gradient(45deg,#b9c2d3 0 4px,#d8dee8 4px 8px)}
.ar-factor-val{font-size:11px;color:var(--muted);text-align:right}
.ar-reasons{margin:4px 0 0;padding-left:18px;font-size:12px;color:var(--ink2)}
.ar-footer{margin-top:48px;padding-top:14px;border-top:1px solid var(--line);font-size:10.5px;color:var(--muted);text-align:center}
@media (max-width:760px){.astra-report{padding:28px 20px}.ar-kpis{grid-template-columns:repeat(3,1fr)}.ar-grid{grid-template-columns:repeat(2,1fr)}.ar-cover-stats{grid-template-columns:repeat(2,1fr)}.ar-factor{grid-template-columns:110px 1fr 80px}.ar-title{font-size:32px}}
@page{size:A4;margin:16mm 14mm}
@media print{
  .ar-standalone{background:#fff;padding:0}
  .astra-report{box-shadow:none;max-width:none;padding:0;border-radius:0;font-size:11.5px}
  .ar-page{break-before:page}.ar-cover{break-before:auto;min-height:250mm}
  .ar-section{padding-top:0}
  .ar-finding,.ar-table tr,.ar-map{break-inside:avoid}
  .ar-table thead{display:table-header-group}
  .ar-h2,.ar-h3,.ar-h4{break-after:avoid}
  a{color:inherit}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
`;
