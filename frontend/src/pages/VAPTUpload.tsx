import { useEffect, useMemo, useRef, useState } from "react";
import type { DragEvent, ReactNode } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  FileText,
  FileUp,
  Loader2,
  RotateCcw,
  ScanText,
  Shield,
  Sparkles,
  Zap,
} from "lucide-react";

import { effectivePriority, toFinding } from "../api/findings";
import type { CanonicalFinding, Finding, Priority } from "../api/findings";
import { getOrganisations } from "../api/uploads";
import { getUser } from "../lib/auth";
import { KevBadge, PriorityBadge } from "../components/Badges";
import UploadHistory from "../components/UploadHistory";
import { UploadTimings } from "../components/DebugTimings";
import { SoftwareVersionFields, VersionComparisonCard } from "../components/SoftwareVersion";
import { EMPTY_SOFTWARE, softwareProblem } from "../api/software";
import { DATA_CHANGED } from "../api/deletion";
import type { SoftwareDetails, VersionComparison } from "../api/software";
import type { Trace } from "../lib/debug";
import FactorBar from "../components/FactorBar";
import { ui } from "../components/ui";
import { API_ORIGIN, apiRequest } from "../lib/api";
import { epssLabel, FACTOR_LABELS } from "../lib/format";

interface VAPTUploadProps {
  onInvestigate: () => void;
  onDataChanged?: () => void;
  onOpenReports?: () => void;
  onOpenJourney?: () => void;
}

interface UploadResponse {
  filename: string;
  document_id?: string;
  text_length: number;
  page_count?: number | null;
  ocr_pages?: number[];
  ocr_engine?: string | null;
  segmentation?: string | null;
  findings_found: number;
  updated_existing?: number;
  upload?: {
    organisation: string | null;
    engagement: string | null;
    uploaded_by: string | null;
    assessor: string | null;
    test_date: string | null;
    uploaded_at: string;
    previous_uploads: number;
  };
  document_classification?: string;
  extraction_method?: "ai" | "rules" | "import";
  source_tool?: string | null;
  extraction_model?: string | null;
  extraction_warnings?: string[];
  timings?: Trace;
  software?: VersionComparison | null;
  findings: Array<{
    finding: CanonicalFinding;
    errors?: Array<{ code?: string; message?: string }>;
    updated_existing?: boolean;
  }>;
}

interface Capabilities {
  ai: boolean;
  model: string | null;
  ocr: string | null;
  ocrDisabled: boolean;
}

interface Row {
  finding: Finding;
  notes: string[];
  updated: boolean;
}

const STAGES = [
  { label: "Uploading report", icon: FileUp, after: 0 },
  { label: "Reading text and OCR for scanned pages", icon: ScanText, after: 1200 },
  { label: "Separating the individual findings", icon: FileText, after: 3500 },
  { label: "Enriching with NVD, FIRST EPSS and CISA KEV", icon: Zap, after: 5500 },
  { label: "Scoring and prioritising", icon: Shield, after: 9000 },
];

// PDF reports, plus the native exports of the common VAPT tools.
const ACCEPTED = [".pdf", ".nessus", ".xml", ".json", ".jsonl", ".csv"];
const TOOL_FORMATS = "Nessus (.nessus, CSV) · OpenVAS / Greenbone XML · Burp Suite XML · OWASP ZAP XML/JSON · Nuclei JSON · Nmap XML · Qualys CSV";

const PRIORITY_ORDER: Record<Priority, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };

interface ReportDetails {
  organisation: string;
  engagement: string;
  uploaded_by: string;
  assessor: string;
  test_date: string;
}

const DETAILS_KEY = "astra-upload-details";
const EMPTY_DETAILS: ReportDetails = { organisation: "", engagement: "", uploaded_by: "", assessor: "", test_date: "" };

/** The uploader and organisation are remembered; the engagement is per report. */
function loadDetails(): ReportDetails {
  try {
    const stored = JSON.parse(localStorage.getItem(DETAILS_KEY) ?? "null");
    return stored ? { ...EMPTY_DETAILS, organisation: stored.organisation ?? "", uploaded_by: stored.uploaded_by ?? "", assessor: stored.assessor ?? "" } : EMPTY_DETAILS;
  } catch {
    return EMPTY_DETAILS;
  }
}

function saveDetails(details: ReportDetails) {
  try {
    localStorage.setItem(
      DETAILS_KEY,
      JSON.stringify({ organisation: details.organisation, uploaded_by: details.uploaded_by, assessor: details.assessor }),
    );
  } catch {
    // Storage unavailable: the fields are simply not remembered.
  }
}

export default function VAPTUpload({ onInvestigate, onDataChanged, onOpenReports, onOpenJourney }: VAPTUploadProps) {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<UploadResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [details, setDetails] = useState<ReportDetails>(loadDetails);
  const [organisations, setOrganisations] = useState<string[]>([]);
  const [historyKey, setHistoryKey] = useState(0);
  const [software, setSoftware] = useState<SoftwareDetails>(EMPTY_SOFTWARE);

  // The results on screen go away when their report is deleted.
  useEffect(() => {
    const onDeleted = (event: Event) => {
      const detail = (event as CustomEvent<{ documentId?: string; all?: boolean }>).detail ?? {};
      setResult((current) =>
        current && (detail.all || (detail.documentId && detail.documentId === current.document_id)) ? null : current,
      );
    };
    window.addEventListener(DATA_CHANGED, onDeleted);
    return () => window.removeEventListener(DATA_CHANGED, onDeleted);
  }, []);
  const inputRef = useRef<HTMLInputElement>(null);

  // Signed in: the account is the uploader, so no name is typed.
  const signedIn = getUser();
  const detailsComplete = Boolean(details.organisation.trim() && (signedIn || details.uploaded_by.trim()));
  const setDetail = (field: keyof ReportDetails, value: string) =>
    setDetails((current) => ({ ...current, [field]: value }));

  useEffect(() => {
    const controller = new AbortController();
    getOrganisations(controller.signal)
      .then((data) => setOrganisations(data.organisations.map((item) => item.organisation)))
      .catch(() => setOrganisations([]));
    return () => controller.abort();
  }, [historyKey]);

  useEffect(() => {
    const controller = new AbortController();
    apiRequest<{ components?: Record<string, { status: string; engine?: string | null; model?: string | null }> }>(
      "/api/health",
      { signal: controller.signal },
    )
      .then((health) => {
        const ocr = health.components?.document_ocr;
        const ai = health.components?.ai_extraction;
        setCapabilities({
          ai: ai?.status === "healthy",
          model: ai?.model ?? null,
          ocr: ocr?.status === "healthy" ? (ocr.engine ?? "OCR") : null,
          ocrDisabled: ocr?.status === "disabled",
        });
      })
      .catch(() => setCapabilities(null));
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!loading) return;
    const started = Date.now();
    const timer = setInterval(() => setElapsed(Date.now() - started), 250);
    return () => clearInterval(timer);
  }, [loading]);

  const choose = (selected: File | null) => {
    setResult(null);
    setError(null);
    if (selected && !ACCEPTED.some((extension) => selected.name.toLowerCase().endsWith(extension))) {
      setFile(null);
      setError(`ASTRA reads PDF reports and tool exports: ${TOOL_FORMATS}.`);
      return;
    }
    setFile(selected);
  };

  const onDrop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    choose(event.dataTransfer.files?.[0] ?? null);
  };

  const upload = async () => {
    if (!file || !detailsComplete || softwareProblem(software)) return;
    saveDetails(details);
    setLoading(true);
    setElapsed(0);
    setError(null);
    setResult(null);
    setExpanded(null);

    try {
      const form = new FormData();
      form.append("file", file);
      for (const [field, value] of Object.entries({ ...details, ...software })) {
        if (value.trim()) form.append(field, value.trim());
      }
      const response = await fetch(`${API_ORIGIN}/api/documents/upload`, { method: "POST", body: form });
      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        const detail = payload?.detail;
        throw new Error(
          typeof detail === "string" ? detail : `Upload failed (HTTP ${response.status}).`,
        );
      }
      setResult(payload as UploadResponse);
      onDataChanged?.();
      setHistoryKey((key) => key + 1);
      // The next report is usually a different engagement.
      setDetails((current) => ({ ...current, engagement: "", test_date: "" }));
      // Keep the product for the next version's report; the version changes.
      setSoftware((current) => ({ ...current, product_version: "", build: "" }));
    } catch (err) {
      setError(
        err instanceof TypeError
          ? "Cannot reach the ASTRA backend. Make sure the API server is running."
          : err instanceof Error
            ? err.message
            : "ASTRA could not process the report.",
      );
    } finally {
      setLoading(false);
    }
  };

  const reset = () => {
    setFile(null);
    setResult(null);
    setError(null);
    if (inputRef.current) inputRef.current.value = "";
  };

  const rows = useMemo<Row[]>(
    () =>
      (result?.findings ?? [])
        .map((item) => ({
          finding: toFinding(item.finding),
          notes: (item.errors ?? []).map((note) => note.message ?? note.code ?? "Processing note"),
          updated: item.updated_existing === true,
        }))
        .sort(
          (a, b) =>
            PRIORITY_ORDER[effectivePriority(a.finding)] - PRIORITY_ORDER[effectivePriority(b.finding)] ||
            b.finding.astra_score - a.finding.astra_score,
        ),
    [result],
  );

  const stageIndex = STAGES.reduce((current, stage, index) => (elapsed >= stage.after ? index : current), 0);

  return (
    <div className="space-y-6">
      {!result && (
        <section className={ui.panel}>
          <div className={`${ui.panelHeader} flex flex-col gap-3 md:flex-row md:items-end md:justify-between`}>
            <div>
              <div className={ui.eyebrow}>Document intake</div>
              <h2 className={ui.sectionTitle}>Upload a VAPT report</h2>
              <p className={ui.sectionDescription}>
                Consultancy PDF reports, or the native export of your scanner ({TOOL_FORMATS}). Each finding is read
                separately and every value is taken from the report or an official feed.
              </p>
            </div>
            {capabilities && (
              <div className="flex flex-wrap gap-2">
                <Capability on={capabilities.ai} icon={<Sparkles size={11} />}>
                  {capabilities.ai ? `AI extraction · ${capabilities.model}` : "Rule-based extraction"}
                </Capability>
                <Capability on={Boolean(capabilities.ocr)} icon={<ScanText size={11} />}>
                  {capabilities.ocr
                    ? `Scanned PDFs · ${capabilities.ocr}`
                    : capabilities.ocrDisabled
                      ? "Typed PDFs only on this server"
                      : "No OCR engine"}
                </Capability>
              </div>
            )}
          </div>

          <div className={ui.panelBody}>
            {loading ? (
              <div className="mx-auto max-w-xl py-6">
                <div className="mb-5 flex items-center gap-3">
                  <Loader2 size={18} className="animate-spin text-cyan-300" />
                  <div>
                    <div className="text-sm font-medium text-white">Assessing {file?.name}</div>
                    <div className="text-xs text-slate-500">{(elapsed / 1000).toFixed(0)} s · large or scanned reports take longer</div>
                  </div>
                </div>
                <ol className="space-y-2.5">
                  {STAGES.map((stage, index) => {
                    const Icon = stage.icon;
                    const state = index < stageIndex ? "done" : index === stageIndex ? "active" : "waiting";
                    return (
                      <li
                        key={stage.label}
                        className={`flex items-center gap-3 rounded-lg border px-3.5 py-2.5 text-xs transition ${
                          state === "active"
                            ? "border-cyan-400/30 bg-cyan-400/[0.05] text-slate-200"
                            : state === "done"
                              ? "border-slate-800 text-slate-400"
                              : "border-slate-800/60 text-slate-600"
                        }`}
                      >
                        {state === "done" ? (
                          <CheckCircle2 size={14} className="text-emerald-400" />
                        ) : state === "active" ? (
                          <Loader2 size={14} className="animate-spin text-cyan-300" />
                        ) : (
                          <Icon size={14} />
                        )}
                        {stage.label}
                      </li>
                    );
                  })}
                </ol>
              </div>
            ) : (
              <>
                <fieldset className="mb-5">
                  <legend className={`${ui.label} mb-3`}>Report details</legend>
                  <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
                    <DetailField
                      label="Organisation"
                      required
                      value={details.organisation}
                      placeholder="Whose systems were tested"
                      list="astra-organisations"
                      onChange={(value) => setDetail("organisation", value)}
                    />
                    <DetailField
                      label="Engagement"
                      value={details.engagement}
                      placeholder="e.g. External VAPT Q4 2026"
                      onChange={(value) => setDetail("engagement", value)}
                    />
                    <DetailField
                      label="Uploaded by"
                      required
                      value={signedIn ? signedIn.display_name : details.uploaded_by}
                      placeholder="Your name"
                      readOnly={Boolean(signedIn)}
                      onChange={(value) => setDetail("uploaded_by", value)}
                    />
                    <DetailField
                      label="Testing firm"
                      value={details.assessor}
                      placeholder="Who performed the test"
                      onChange={(value) => setDetail("assessor", value)}
                    />
                    <DetailField
                      label="Test date"
                      type="date"
                      value={details.test_date}
                      onChange={(value) => setDetail("test_date", value)}
                    />
                  </div>
                  <datalist id="astra-organisations">
                    {organisations.map((name) => (
                      <option key={name} value={name} />
                    ))}
                  </datalist>
                </fieldset>

                <SoftwareVersionFields value={software} onChange={setSoftware} />

                <label
                  onDragOver={(event) => {
                    event.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={onDrop}
                  className={`group flex min-h-[230px] cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
                    dragging
                      ? "border-cyan-400/60 bg-cyan-400/[0.06]"
                      : "border-slate-700 bg-inset hover:border-cyan-400/40 hover:bg-cyan-400/[0.02]"
                  }`}
                >
                  <input
                    ref={inputRef}
                    type="file"
                    accept={ACCEPTED.join(",")}
                    onChange={(event) => choose(event.target.files?.[0] ?? null)}
                    className="sr-only"
                  />
                  <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-400/20 bg-cyan-400/[0.06] transition group-hover:scale-105">
                    <FileUp size={24} className="text-cyan-300" />
                  </div>
                  <div className="mt-5 text-sm font-medium text-slate-200">
                    {file ? file.name : "Drop a PDF report or scanner export here, or click to choose"}
                  </div>
                  <div className="mt-1.5 text-xs text-slate-500">
                    {file ? `${(file.size / 1024 / 1024).toFixed(2)} MB · ready to assess` : "PDF (typed or scanned), .nessus, XML, JSON or CSV · up to 25 MB"}
                  </div>
                </label>

                {error && (
                  <div className={`${ui.error} mt-4 flex items-start gap-2`}>
                    <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                    <span>{error}</span>
                  </div>
                )}

                <div className="mt-5 flex flex-col gap-3 sm:flex-row">
                  <button
                    type="button"
                    onClick={upload}
                    disabled={!file || !detailsComplete || Boolean(softwareProblem(software))}
                    className={`${ui.buttonPrimary} flex-1`}
                    title={detailsComplete ? undefined : "Enter the organisation and your name first"}
                  >
                    <Shield size={14} />
                    {detailsComplete ? "Assess report" : signedIn ? "Enter the organisation to continue" : "Enter organisation and your name to continue"}
                  </button>
                  {file && (
                    <button type="button" onClick={reset} className={ui.buttonSecondary}>
                      Clear
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        </section>
      )}

      {result && <Results result={result} rows={rows} expanded={expanded} onExpand={setExpanded} />}
      {result?.software && <VersionComparisonCard comparison={result.software} onOpenJourney={onOpenJourney} />}
      {result && <UploadTimings trace={result.timings} />}

      {result && (
        <div className="flex flex-col gap-3 sm:flex-row">
          <button type="button" onClick={onInvestigate} className={`${ui.buttonPrimary} flex-1`}>
            Work the findings
            <ArrowRight size={13} />
          </button>
          {onOpenReports && rows.length > 0 && (
            <button type="button" onClick={onOpenReports} className={`${ui.buttonSecondary} flex-1`}>
              <FileText size={13} />
              Build the report
            </button>
          )}
          <button type="button" onClick={reset} className={`${ui.buttonSecondary} flex-1`}>
            <RotateCcw size={13} />
            Upload another report
          </button>
        </div>
      )}

      <UploadHistory refreshKey={historyKey} />
    </div>
  );
}

function DetailField({
  label,
  value,
  onChange,
  placeholder,
  required,
  type = "text",
  list,
  readOnly,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  required?: boolean;
  type?: "text" | "date";
  list?: string;
  readOnly?: boolean;
}) {
  return (
    <label className="block">
      <span className="text-[11px] font-medium text-slate-400">
        {label}
        {required && <span className="text-red-300"> *</span>}
      </span>
      <input
        type={type}
        value={value}
        list={list}
        required={required}
        readOnly={readOnly}
        title={readOnly ? "Taken from your account" : undefined}
        maxLength={160}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
        className={`${ui.input} mt-1.5`}
      />
    </label>
  );
}

// ============================================================
// Results
// ============================================================

function Results({
  result,
  rows,
  expanded,
  onExpand,
}: {
  result: UploadResponse;
  rows: Row[];
  expanded: string | null;
  onExpand: (id: string | null) => void;
}) {
  const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 } as Record<Priority, number>;
  for (const row of rows) counts[effectivePriority(row.finding)] += 1;
  const kev = rows.filter((row) => row.finding.kev_listed).length;
  const exploited = rows.filter((row) => row.finding.report.exploitation_demonstrated).length;
  const warnings = result.extraction_warnings ?? [];
  const ocrPages = result.ocr_pages ?? [];

  const facts = [
    result.page_count ? `${result.page_count} page${result.page_count === 1 ? "" : "s"}` : null,
    ocrPages.length ? `${ocrPages.length} OCR'd with ${result.ocr_engine ?? "OCR"}` : null,
    result.extraction_method === "import" ? null : `${result.text_length.toLocaleString()} characters`,
    result.extraction_method === "import"
      ? `Imported from ${result.source_tool ?? "a tool export"}: values exactly as the tool recorded them`
      : result.extraction_method === "ai"
        ? `AI extraction (${result.extraction_model ?? "Claude"}), grounded in the report text`
        : `Rule-based extraction${segmentationLabel(result.segmentation)}`,
  ].filter(Boolean);

  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between`}>
        <div>
          <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-emerald-400">
            <CheckCircle2 size={13} />
            Assessment complete
          </div>
          <h2 className={ui.sectionTitle}>{result.filename}</h2>
          {result.upload && (
            <p className="mt-1 text-xs text-slate-300">
              {[
                result.upload.organisation,
                result.upload.engagement,
                result.upload.assessor ? `tested by ${result.upload.assessor}` : null,
                result.upload.test_date ? `on ${result.upload.test_date}` : null,
                result.upload.uploaded_by ? `uploaded by ${result.upload.uploaded_by}` : null,
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          )}
          <p className={ui.sectionDescription}>{facts.join(" · ")}</p>
        </div>
        <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
          <Tile label="Findings" value={rows.length} />
          <Tile label="High" value={counts.HIGH} tone="text-red-300" />
          <Tile label="Medium" value={counts.MEDIUM} tone="text-amber-300" />
          <Tile label="Low" value={counts.LOW} tone="text-emerald-300" />
          <Tile label="In KEV" value={kev} tone={kev ? "text-red-300" : undefined} />
          <Tile label="Exploited" value={exploited} tone={exploited ? "text-violet-300" : undefined} />
        </div>
      </div>

      {(result.updated_existing ?? 0) > 0 && (
        <div className="border-b border-slate-800 px-6 py-3 text-xs text-slate-400">
          {result.updated_existing} finding{result.updated_existing === 1 ? " was" : "s were"} already in ASTRA from an
          earlier upload and {result.updated_existing === 1 ? "was" : "were"} updated, not duplicated. Analyst reviews
          and status were kept.
        </div>
      )}

      {warnings.length > 0 && (
        <details className="border-b border-slate-800 px-6 py-3">
          <summary className="flex cursor-pointer list-none items-center gap-2 text-xs font-medium text-amber-300">
            <AlertTriangle size={13} />
            {warnings.length} extraction note{warnings.length === 1 ? "" : "s"}
            <ChevronDown size={13} className="text-slate-500" />
          </summary>
          <ul className="mt-2 space-y-1 pl-5 text-[11.5px] leading-5 text-slate-500">
            {warnings.map((warning, index) => (
              <li key={index} className="list-disc">
                {warning}
              </li>
            ))}
          </ul>
        </details>
      )}

      {rows.length === 0 ? (
        <div className="p-8 text-center">
          <div className="text-sm font-medium text-slate-300">No vulnerability findings were identified</div>
          <p className="mx-auto mt-2 max-w-md text-xs leading-5 text-slate-500">
            ASTRA does not invent findings. The document has no recognisable finding sections, severity ratings, CVEs
            or CVSS scores. If it is a scanned report, check that its text is legible.
          </p>
        </div>
      ) : (
        <div className="divide-y divide-slate-800">
          <div className="hidden grid-cols-[90px_1fr_170px_120px_70px_24px] gap-4 px-6 py-2.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500 md:grid">
            <span>ASTRA</span>
            <span>Finding</span>
            <span>Asset</span>
            <span>Report → ASTRA</span>
            <span className="text-right">Score</span>
            <span />
          </div>
          {rows.map((row) => (
            <FindingRow
              key={row.finding.finding_id}
              row={row}
              open={expanded === row.finding.finding_id}
              onToggle={() => onExpand(expanded === row.finding.finding_id ? null : row.finding.finding_id)}
            />
          ))}
        </div>
      )}
    </section>
  );
}

function FindingRow({ row, open, onToggle }: { row: Row; open: boolean; onToggle: () => void }) {
  const { finding } = row;
  const priority = effectivePriority(finding);
  const reported = finding.report.severity;

  return (
    <div className={open ? "bg-inset/60" : undefined}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="grid w-full grid-cols-[auto_1fr_auto] items-center gap-3 px-6 py-3.5 text-left transition hover:bg-white/[0.02] md:grid-cols-[90px_1fr_170px_120px_70px_24px] md:gap-4"
      >
        <span>
          <PriorityBadge priority={priority} />
        </span>
        <span className="min-w-0">
          <span className="block truncate text-[13px] font-medium text-slate-200">
            {finding.title || finding.cve_id || "Unidentified finding"}
          </span>
          <span className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
            {finding.cve_id && <span className="font-mono">{finding.cve_id}</span>}
            {finding.cwe_id && <span className="font-mono">{finding.cwe_id}</span>}
            {finding.kev_listed && <KevBadge />}
            {finding.report.exploitation_demonstrated && (
              <span className="rounded-md border border-violet-400/25 bg-violet-400/[0.08] px-1.5 py-0.5 text-[9.5px] font-bold tracking-[0.08em] text-violet-300">
                EXPLOITED IN TEST
              </span>
            )}
            {finding.report.cve_source === "version_match" && (
              <span
                className="rounded-md border border-cyan-400/25 bg-cyan-400/[0.06] px-1.5 py-0.5 text-[9.5px] font-bold tracking-[0.08em] text-cyan-300"
                title={`Found by ASTRA: ${finding.report.version_match?.product} ${finding.report.version_match?.version} is affected by this CVE (NVD)`}
              >
                CVE FROM VERSION
              </span>
            )}
            {finding.report.attack_mappings.slice(0, 2).map((mapping) => (
              <span
                key={mapping.technique_id}
                className="rounded-md border border-slate-700 px-1.5 py-0.5 font-mono text-[9.5px] text-slate-400"
                title={`ATT&CK: ${mapping.name}`}
              >
                {mapping.technique_id}
              </span>
            ))}
            {row.updated && <span className="text-slate-500">· updated existing</span>}
          </span>
        </span>
        <span className="hidden truncate text-xs text-slate-400 md:block">{finding.asset_name}</span>
        <span className="hidden text-xs text-slate-400 md:block">
          {reported ? (reported === "INFO" ? "Info" : reported.charAt(0) + reported.slice(1).toLowerCase()) : "—"}
          <span className="mx-1 text-slate-600">→</span>
          <span className="font-semibold text-slate-200">{priority.charAt(0) + priority.slice(1).toLowerCase()}</span>
        </span>
        <span className="hidden text-right font-mono text-sm font-semibold text-white md:block">{finding.astra_score}</span>
        <ChevronDown size={14} className={`text-slate-500 transition ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div className="grid gap-5 px-6 pb-5 pt-1 lg:grid-cols-[1fr_1.2fr]">
          <div className="space-y-2">
            <Info label="CVSS" value={finding.cvss_score != null ? finding.cvss_score.toFixed(1) : "Unknown"} />
            <Info label="EPSS" value={epssLabel(finding.epss_score)} />
            <Info
              label="CISA KEV"
              value={finding.kev_listed === true ? "Listed" : finding.kev_listed === false ? "Not listed" : "Unknown"}
            />
            <Info
              label="Exposure"
              value={finding.internet_facing === true ? "Internet-facing" : finding.internet_facing === false ? "Internal" : "Unknown"}
            />
            <Info label="Location" value={[finding.asset_ip, finding.hostname, finding.port ? `port ${finding.port}` : null].filter(Boolean).join(" · ") || "Not stated"} />
            <Info label="Confidence" value={`${finding.confidence}% · ${finding.requires_review ? "analyst review needed" : "evidence-backed"}`} />
            {finding.report.related_cves.length > 1 && (
              <Info
                label="CVEs in finding"
                value={finding.report.related_cves
                  .map((item) => `${item.cve_id}${item.primary ? " (scored)" : ""}${item.kev_listed ? " KEV" : ""}`)
                  .join(", ")}
              />
            )}
            {finding.report.cwe_source && finding.cwe_id && (
              <Info label="Weakness" value={`${finding.cwe_id} ${finding.report.weakness_name ?? ""} (${finding.report.cwe_source})`} />
            )}
            {finding.report.version_match && (
              <Info
                label="Version check (NVD)"
                value={`${finding.report.version_match.product} ${finding.report.version_match.version}: ${finding.report.version_match.cve_count} CVEs${finding.report.version_match.kev_count ? `, ${finding.report.version_match.kev_count} actively exploited` : ""}${finding.report.version_match.scored ? "" : " (not scored: other weakness)"}`}
              />
            )}
            {finding.report.attack_mappings.length > 0 && (
              <Info
                label="ATT&CK"
                value={finding.report.attack_mappings.map((mapping) => `${mapping.technique_id} ${mapping.name}`).join(", ")}
              />
            )}
            {finding.report.ruled_out_cves.length > 0 && (
              <Info label="Ruled out by report" value={finding.report.ruled_out_cves.join(", ")} />
            )}
            {finding.report.remediation && (
              <div className="pt-2">
                <div className={ui.label}>Report recommendation</div>
                <p className="mt-1 text-xs leading-5 text-slate-400">{finding.report.remediation}</p>
              </div>
            )}
          </div>

          <div>
            <div className={ui.label}>Score breakdown</div>
            <div className="mt-2">
              <FactorBar finding={finding} height="h-2" />
            </div>
            <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-500">
              {finding.factors.map((factor) => (
                <span key={factor.name}>
                  {FACTOR_LABELS[factor.name] ?? factor.name}: <b className="text-slate-300">+{factor.contribution.toFixed(1)}</b>
                  {factor.source !== "observed" && <span className="text-slate-600"> ({factor.source})</span>}
                </span>
              ))}
            </div>
            <ul className="mt-3 space-y-1.5">
              {finding.reasons.map((reason, index) => (
                <li key={index} className="flex gap-2 text-xs leading-5 text-slate-400">
                  <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-cyan-400" />
                  {reason}
                </li>
              ))}
            </ul>
            {row.notes.length > 0 && (
              <div className="mt-3 rounded-lg border border-amber-400/15 bg-amber-400/[0.03] p-3 text-[11px] leading-5 text-slate-500">
                {row.notes.map((note, index) => (
                  <div key={index}>{note}</div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function segmentationLabel(segmentation?: string | null) {
  if (segmentation === "headings") return ", split at finding headings";
  if (segmentation === "table_rows") return ", one finding per table row";
  if (segmentation === "document") return ", read as a single finding";
  return "";
}

function Capability({ on, icon, children }: { on: boolean; icon: ReactNode; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[10.5px] font-semibold tracking-[0.06em] ${
        on ? "border-cyan-400/20 bg-cyan-400/[0.05] text-cyan-300" : "border-slate-800 text-slate-500"
      }`}
    >
      {icon}
      {children}
    </span>
  );
}

function Tile({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-inset px-3 py-2 text-center">
      <div className={`font-display text-lg font-bold ${tone ?? "text-white"}`}>{value}</div>
      <div className="text-[9.5px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</div>
    </div>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-slate-800/70 pb-1.5 text-xs">
      <span className="text-slate-500">{label}</span>
      <span className="text-right text-slate-300">{value}</span>
    </div>
  );
}
