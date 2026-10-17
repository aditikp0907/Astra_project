import { useEffect, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  Loader2,
  Shield,
  Sparkles,
  Upload,
} from "lucide-react";

const API_BASE_URL = "http://localhost:8000";

interface AIStatus {
  ai_extraction_available: boolean;
  model: string;
}

interface VAPTUploadProps {
  onInvestigate: () => void;
}

interface AssessmentResult {
  finding_id?: string;
  title?: string;
  vulnerability?: {
    cve_id?: string | null;
    cwe_id?: string | null;
    cvss_score?: number | null;
  };
  threat?: {
    epss_score?: number | null;
    kev_listed?: boolean | null;
  };
  asset?: {
    asset_ip?: string | null;
    internet_facing?: boolean | null;
  };
  assessment?: {
    priority?: string | null;
    astra_score?: number | null;
    confidence?: number | null;
    reasons?: string[];
  };
  requires_review?: boolean;
  extraction_confidence?: number | null;
}

interface UploadResponse {
  filename: string;
  text_length: number;
  findings_found: number;
  document_classification?: string;
  extraction_method?: "ai" | "rules";
  extraction_model?: string | null;
  extraction_warnings?: string[];
  findings: Array<{
    finding: AssessmentResult;
    errors?: Array<{
      code?: string;
      message?: string;
    }>;
  }>;
}

export default function FindingIntake({
  onInvestigate,
}: VAPTUploadProps) {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<UploadResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [aiStatus, setAiStatus] = useState<AIStatus | null>(null);
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    fetch(`${API_BASE_URL}/api/ai/status`)
      .then((response) => (response.ok ? response.json() : null))
      .then((status: AIStatus | null) => setAiStatus(status))
      .catch(() => setAiStatus(null));
  }, []);

  const selectFile = (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0] ?? null;

    setFile(selected);
    setResult(null);
    setError(null);
  };

  const uploadReport = async (event: FormEvent) => {
    event.preventDefault();

    if (!file) {
      setError("Please select a PDF VAPT report first.");
      return;
    }

    if (!file.name.toLowerCase().endsWith(".pdf")) {
      setError("ASTRA currently accepts PDF reports only.");
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);
    setSelectedIndex(0);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(
        `${API_BASE_URL}/api/documents/upload`,
        {
          method: "POST",
          body: formData,
        },
      );

      const payload = await response.json();

      if (!response.ok) {
        throw new Error(
          payload?.detail ??
            `Upload failed with HTTP ${response.status}`,
        );
      }

      setResult(payload as UploadResponse);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "ASTRA could not process the report.",
      );
    } finally {
      setLoading(false);
    }
  };

  const firstResult = result?.findings?.[selectedIndex]?.finding ?? null;
  const firstErrors = result?.findings?.[selectedIndex]?.errors ?? [];
  const aiExtracted = result?.extraction_method === "ai";
  const extractionWarnings = result?.extraction_warnings ?? [];

  const priority = firstResult?.assessment?.priority ?? null;

  const priorityClass =
    priority === "HIGH"
      ? "border-red-400/20 bg-red-400/[0.06] text-red-300"
      : priority === "MEDIUM"
        ? "border-amber-400/20 bg-amber-400/[0.06] text-amber-300"
        : "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300";

  return (
    <main className="relative flex-1 overflow-auto">
      <div className="pointer-events-none absolute inset-0 opacity-[0.025] [background-image:linear-gradient(rgba(148,163,184,0.5)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.5)_1px,transparent_1px)] [background-size:48px_48px]" />

      <div className="relative mx-auto max-w-[1280px] p-6 lg:p-8">

        <header className="mb-8">
          <div className="mb-3 flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.22em] text-cyan-400/70">
            <Upload size={13} />
            Assessment intake
          </div>

          <h1 className="text-3xl font-semibold tracking-tight text-white lg:text-4xl">
            VAPT Report Upload
          </h1>

          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
            Upload a vulnerability assessment report and let ASTRA
            extract findings, enrich available intelligence, and
            calculate contextual priority.
          </p>
        </header>

        {error && (
          <section className="mb-6 rounded-xl border border-red-400/20 bg-red-400/[0.04] p-5">
            <div className="flex items-start gap-3">
              <AlertTriangle
                size={18}
                className="mt-0.5 shrink-0 text-red-400"
              />

              <div>
                <div className="text-sm font-medium text-red-300">
                  Processing failed
                </div>

                <div className="mt-1 text-xs leading-5 text-slate-500">
                  {error}
                </div>
              </div>
            </div>
          </section>
        )}

        <form onSubmit={uploadReport}>
          <section className="rounded-xl border border-slate-800 bg-[#0a1019]">

            <div className="border-b border-slate-800 px-6 py-5">
              <div className="text-[9px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                Document intake
              </div>

              <h2 className="mt-2 text-lg font-medium text-white">
                Upload VAPT report
              </h2>

              <p className="mt-1 text-[11px] text-slate-600">
                PDF format is currently supported.
              </p>

              {aiStatus && (
                <div
                  className={`mt-3 inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-[9px] font-semibold uppercase tracking-[0.14em] ${
                    aiStatus.ai_extraction_available
                      ? "border-violet-400/20 bg-violet-400/[0.05] text-violet-300"
                      : "border-slate-800 text-slate-500"
                  }`}
                >
                  <Sparkles size={11} />
                  {aiStatus.ai_extraction_available
                    ? `AI extraction on · ${aiStatus.model}`
                    : "AI extraction off · rule-based parser"}
                </div>
              )}
            </div>

            <div className="p-6">

              <label className="group flex min-h-[250px] cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-[#080e17] px-6 py-10 text-center transition hover:border-cyan-400/30 hover:bg-cyan-400/[0.02]">

                <input
                  type="file"
                  accept=".pdf,application/pdf"
                  onChange={selectFile}
                  className="hidden"
                />

                <div className="flex h-14 w-14 items-center justify-center rounded-xl border border-cyan-400/15 bg-cyan-400/[0.05]">
                  <FileText
                    size={25}
                    className="text-cyan-300"
                  />
                </div>

                <div className="mt-5 text-sm font-medium text-slate-200">
                  {file
                    ? file.name
                    : "Select a VAPT PDF report"}
                </div>

                <div className="mt-2 max-w-md text-[11px] leading-5 text-slate-600">
                  {file
                    ? `${(file.size / 1024 / 1024).toFixed(2)} MB selected`
                    : "ASTRA will extract the report text and identify potential vulnerability findings."}
                </div>

                <div className="mt-5 rounded-md border border-slate-800 px-3 py-2 text-[9px] font-semibold uppercase tracking-[0.14em] text-slate-500 transition group-hover:text-cyan-300">
                  Choose PDF
                </div>
              </label>

              <button
                type="submit"
                disabled={!file || loading}
                className="mt-5 flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.07] px-5 py-3.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-300 transition hover:bg-cyan-400/[0.12] disabled:cursor-not-allowed disabled:opacity-40"
              >
                {loading ? (
                  <>
                    <Loader2 size={14} className="animate-spin" />
                    ASTRA is processing report...
                  </>
                ) : (
                  <>
                    <Shield size={14} />
                    Analyze with ASTRA
                  </>
                )}
              </button>
            </div>
          </section>
        </form>

        {result && (
          <section className="mt-6 rounded-xl border border-slate-800 bg-[#0a1019]">

            <div className="flex flex-col gap-3 border-b border-slate-800 px-6 py-5 md:flex-row md:items-center md:justify-between">
              <div>
                <div className="flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.2em] text-emerald-400/80">
                  <CheckCircle2 size={13} />
                  Assessment completed
                </div>

                <h2 className="mt-2 text-lg font-medium text-white">
                  {result.filename}
                </h2>

                <p className="mt-1 text-[11px] text-slate-600">
                  {result.findings_found} finding(s) identified
                  {" • "}
                  {result.text_length.toLocaleString()} characters extracted
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                <span
                  className={`rounded-md border px-3 py-2 text-[9px] font-semibold uppercase tracking-[0.14em] ${
                    aiExtracted
                      ? "border-violet-400/20 bg-violet-400/[0.05] text-violet-300"
                      : "border-slate-800 text-slate-400"
                  }`}
                >
                  {aiExtracted
                    ? `AI-extracted · ${result.extraction_model ?? "Claude"}`
                    : "Rule-based extraction"}
                </span>

                <span className="rounded-md border border-emerald-400/15 bg-emerald-400/[0.04] px-3 py-2 text-[9px] font-semibold uppercase tracking-[0.14em] text-emerald-300">
                  Pipeline complete
                </span>
              </div>
            </div>

            {extractionWarnings.length > 0 && (
              <div className="border-b border-slate-800 px-6 py-4">
                <div className="flex gap-2">
                  <AlertTriangle
                    size={14}
                    className="mt-0.5 shrink-0 text-amber-400"
                  />

                  <div>
                    <div className="text-[9px] font-semibold uppercase tracking-[0.15em] text-amber-300">
                      Extraction checks
                    </div>

                    <div className="mt-1 text-[10px] leading-5 text-slate-500">
                      Values not found in the report text were discarded, not
                      stored.
                    </div>

                    <ul className="mt-2 space-y-1">
                      {extractionWarnings.map((warning, index) => (
                        <li
                          key={index}
                          className="text-[10px] leading-5 text-slate-500"
                        >
                          {warning}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            )}

            {result.findings.length === 0 ? (
              <div className="p-8">
                <div className="rounded-lg border border-slate-800 bg-[#080e17] p-5">
                  <div className="text-sm font-medium text-slate-300">
                    No identifiable vulnerability finding
                  </div>

                  <div className="mt-2 text-[11px] leading-5 text-slate-600">
                    ASTRA did not invent a finding from this document.
                    Classification:
                    {" "}
                    {result.document_classification ??
                      "unknown"}
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-6">

                {result.findings.length > 1 && (
                  <div className="mb-6 space-y-2">
                    <div className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                      Extracted findings
                    </div>

                    {result.findings.map((item, index) => (
                      <button
                        key={item.finding.finding_id ?? index}
                        type="button"
                        onClick={() => setSelectedIndex(index)}
                        className={`flex w-full items-center justify-between gap-4 rounded-lg border px-4 py-3 text-left transition ${
                          index === selectedIndex
                            ? "border-cyan-400/30 bg-cyan-400/[0.05]"
                            : "border-slate-800 bg-[#080e17] hover:border-slate-700"
                        }`}
                      >
                        <span className="text-[11px] font-medium text-slate-200">
                          {item.finding.title ?? "Unidentified finding"}
                        </span>

                        <span className="shrink-0 text-[9px] uppercase tracking-[0.12em] text-slate-500">
                          {item.finding.assessment?.priority ?? "UNKNOWN"}
                          {item.finding.vulnerability?.cve_id
                            ? ` · ${item.finding.vulnerability.cve_id}`
                            : ""}
                        </span>
                      </button>
                    ))}
                  </div>
                )}

                {firstResult && (
                  <>
                    <div className="grid gap-4 md:grid-cols-4">

                      <ResultMetric
                        label="ASTRA priority"
                        value={priority ?? "UNKNOWN"}
                        className={priorityClass}
                      />

                      <ResultMetric
                        label="ASTRA score"
                        value={
                          firstResult.assessment?.astra_score ??
                          "N/A"
                        }
                      />

                      <ResultMetric
                        label="Confidence"
                        value={
                          firstResult.assessment?.confidence != null
                            ? `${firstResult.assessment.confidence}%`
                            : "N/A"
                        }
                      />

                      <ResultMetric
                        label="Review"
                        value={
                          firstResult.requires_review
                            ? "Required"
                            : "Not required"
                        }
                      />
                    </div>

                    <div className="mt-6 grid gap-6 lg:grid-cols-[0.9fr_1.1fr]">

                      <div className="rounded-lg border border-slate-800 bg-[#080e17] p-5">
                        <div className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                          Vulnerability intelligence
                        </div>

                        <div className="mt-4 space-y-3">
                          <InfoRow
                            label="Finding"
                            value={
                              firstResult.title ??
                              "Unidentified finding"
                            }
                          />

                          <InfoRow
                            label="CVE"
                            value={
                              firstResult.vulnerability?.cve_id ??
                              "Not available"
                            }
                          />

                          <InfoRow
                            label="CWE"
                            value={
                              firstResult.vulnerability?.cwe_id ??
                              "Not available"
                            }
                          />

                          <InfoRow
                            label="CVSS"
                            value={
                              firstResult.vulnerability?.cvss_score ??
                              "Not available"
                            }
                          />

                          <InfoRow
                            label="EPSS"
                            value={
                              firstResult.threat?.epss_score != null
                                ? `${(
                                    firstResult.threat.epss_score * 100
                                  ).toFixed(2)}%`
                                : "Not available"
                            }
                          />

                          <InfoRow
                            label="KEV"
                            value={
                              firstResult.threat?.kev_listed
                                ? "CISA KEV listed"
                                : "Not listed / unknown"
                            }
                          />

                          <InfoRow
                            label="Asset"
                            value={
                              firstResult.asset?.asset_ip ??
                              "Not available"
                            }
                          />

                          <InfoRow
                            label="Exposure"
                            value={
                              firstResult.asset?.internet_facing
                                ? "Internet-facing"
                                : "Not identified as internet-facing"
                            }
                          />

                          {aiExtracted && (
                            <InfoRow
                              label="Extraction confidence"
                              value={
                                firstResult.extraction_confidence != null
                                  ? `${Math.round(
                                      firstResult.extraction_confidence * 100,
                                    )}% · analyst review required`
                                  : "Unknown · analyst review required"
                              }
                            />
                          )}
                        </div>
                      </div>

                      <div className="rounded-lg border border-slate-800 bg-[#080e17] p-5">
                        <div className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                          ASTRA reasoning
                        </div>

                        <div className="mt-4 space-y-2.5">
                          {(firstResult.assessment?.reasons ?? []).length ? (
                            firstResult.assessment?.reasons?.map(
                              (reason, index) => (
                                <div
                                  key={`${reason}-${index}`}
                                  className="flex gap-3 rounded-lg border border-slate-800 bg-[#0a1019] p-3"
                                >
                                  <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-cyan-400/[0.06] text-[9px] font-semibold text-cyan-300">
                                    {String(index + 1).padStart(2, "0")}
                                  </div>

                                  <div className="text-[11px] leading-5 text-slate-400">
                                    {reason}
                                  </div>
                                </div>
                              ),
                            )
                          ) : (
                            <div className="rounded-lg border border-slate-800 p-4 text-xs text-slate-600">
                              No explicit reasoning factors were recorded.
                            </div>
                          )}
                        </div>

                        {firstErrors.length > 0 && (
                          <div className="mt-5 rounded-lg border border-amber-400/15 bg-amber-400/[0.03] p-4">
                            <div className="flex gap-2">
                              <AlertTriangle
                                size={14}
                                className="mt-0.5 shrink-0 text-amber-400"
                              />

                              <div>
                                <div className="text-[9px] font-semibold uppercase tracking-[0.15em] text-amber-300">
                                  Processing notes
                                </div>

                                <div className="mt-2 space-y-1">
                                  {firstErrors.map(
                                    (item, index) => (
                                      <div
                                        key={index}
                                        className="text-[10px] leading-5 text-slate-500"
                                      >
                                        {item.message ??
                                          item.code ??
                                          "Processing note"}
                                      </div>
                                    ),
                                  )}
                                </div>
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="mt-6 flex flex-col gap-3 sm:flex-row">
                      <button
                        type="button"
                        onClick={onInvestigate}
                        className="flex-1 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.06] px-5 py-3 text-[10px] font-semibold uppercase tracking-[0.15em] text-cyan-300 hover:bg-cyan-400/[0.1]"
                      >
                        Open Findings
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setFile(null);
                          setResult(null);
                          setError(null);
                        }}
                        className="flex-1 rounded-lg border border-slate-800 bg-[#080e17] px-5 py-3 text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400 hover:border-slate-700 hover:text-slate-200"
                      >
                        Upload Another Report
                      </button>
                    </div>
                  </>
                )}
              </div>
            )}
          </section>
        )}
      </div>
    </main>
  );
}

function ResultMetric({
  label,
  value,
  className = "",
}: {
  label: string;
  value: string | number;
  className?: string;
}) {
  return (
    <div
      className={`rounded-lg border border-slate-800 bg-[#080e17] p-4 ${className}`}
    >
      <div className="text-[8px] font-semibold uppercase tracking-[0.16em] text-slate-600">
        {label}
      </div>

      <div className="mt-3 text-xl font-semibold text-white">
        {value}
      </div>
    </div>
  );
}

function InfoRow({
  label,
  value,
}: {
  label: string;
  value: string | number;
}) {
  return (
    <div className="flex items-start justify-between gap-5 border-b border-slate-800/70 pb-2.5 last:border-0 last:pb-0">
      <span className="text-[9px] uppercase tracking-[0.12em] text-slate-700">
        {label}
      </span>

      <span className="text-right text-[10px] font-medium text-slate-300">
        {value}
      </span>
    </div>
  );
}



