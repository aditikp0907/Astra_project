import { useMemo, useRef, useState } from "react";
import type { Ref } from "react";
import { Download, FileSpreadsheet, FileText, Network, Printer, Workflow } from "lucide-react";

import { effectivePriority, isActive } from "../api/findings";
import type { Finding, Priority } from "../api/findings";
import PageContainer from "../components/PageContainer";
import RelationshipMap, { PRINT_PALETTE } from "../components/RelationshipMap";
import { ui } from "../components/ui";
import { epssLabel, exposureLabel, FACTOR_LABELS, kevLabel, levelLabel, UNKNOWN } from "../lib/format";
import { STATUS_LABELS } from "../lib/labels";

interface ReportsProps {
  findings: Finding[];
  onInvestigate?: (findingId: string) => void;
}

const SETTINGS_KEY = "astra-report-settings";
const ALL_SOURCES = "__all__";

interface ReportSettings {
  client: string;
  assessor: string;
  title: string;
}

function loadSettings(): ReportSettings {
  const fallback = { client: "", assessor: "", title: "Vulnerability Risk Assessment" };
  try {
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null");
    return stored && typeof stored === "object" ? { ...fallback, ...stored } : fallback;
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

export default function Reports({ findings, onInvestigate }: ReportsProps) {
  const [settings, setSettings] = useState<ReportSettings>(loadSettings);
  const [source, setSource] = useState(ALL_SOURCES);
  const [includeClosed, setIncludeClosed] = useState(false);
  const [mapMode, setMapMode] = useState<"mindmap" | "flow">("mindmap");
  const reportRef = useRef<HTMLDivElement>(null);

  const sources = useMemo(
    () =>
      [...new Set(findings.map((finding) => finding.source_document).filter(Boolean))] as string[],
    [findings],
  );

  const organisations = useMemo(
    () => [...new Set(findings.map((finding) => finding.report.organisation).filter(Boolean))].sort() as string[],
    [findings],
  );

  const scoped = useMemo(
    () =>
      findings
        .filter((finding) => inScope(finding, source))
        .filter((finding) => includeClosed || isActive(finding))
        .sort(
          (a, b) =>
            PRIORITY_ORDER[effectivePriority(a)] - PRIORITY_ORDER[effectivePriority(b)] ||
            b.astra_score - a.astra_score,
        ),
    [findings, source, includeClosed],
  );

  // The organisation the report is for: typed in, else the scope's.
  const scopedOrganisations = [...new Set(scoped.map((finding) => finding.report.organisation).filter(Boolean))] as string[];
  const client = settings.client || (scopedOrganisations.length === 1 ? scopedOrganisations[0] : "");
  const reportSettings = { ...settings, client };

  const update = (patch: Partial<ReportSettings>) => {
    const next = { ...settings, ...patch };
    setSettings(next);
    saveSettings(next);
  };

  const fileBase = `ASTRA-${(client || "Assessment").replace(/[^\w-]+/g, "-")}-${new Date()
    .toISOString()
    .slice(0, 10)}`;

  const standaloneHtml = () => {
    const body = reportRef.current?.outerHTML ?? "";
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(
      settings.title,
    )}</title><style>${REPORT_CSS}</style></head><body class="ar-standalone">${body}</body></html>`;
  };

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

  return (
    <PageContainer
      eyebrow="Act · Reporting"
      icon={<FileText size={13} />}
      title="Reports"
      description="A complete, client-ready assessment report: executive summary, relationship map, prioritised findings with evidence, and the scoring method. Print to PDF or download."
      actions={
        <>
          <button type="button" onClick={downloadCsv} disabled={!scoped.length} className={ui.buttonSecondary}>
            <FileSpreadsheet size={13} />
            CSV
          </button>
          <button type="button" onClick={downloadHtml} disabled={!scoped.length} className={ui.buttonSecondary}>
            <Download size={13} />
            HTML
          </button>
          <button type="button" onClick={printReport} disabled={!scoped.length} className={ui.buttonPrimary}>
            <Printer size={13} />
            Print / Save PDF
          </button>
        </>
      }
    >
      <section className={`${ui.panel} mb-6 grid gap-4 p-5 md:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_1.2fr_auto]`}>
        <label className="block">
          <span className={ui.label}>Report title</span>
          <input className={`${ui.input} mt-2`} value={settings.title} onChange={(e) => update({ title: e.target.value })} />
        </label>
        <label className="block">
          <span className={ui.label}>Prepared for</span>
          <input
            className={`${ui.input} mt-2`}
            placeholder={client ? `${client} (from the uploads)` : "Organisation name"}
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
        <label className="block">
          <span className={ui.label}>Scope</span>
          <select className={`${ui.input} mt-2`} value={source} onChange={(e) => setSource(e.target.value)}>
            <option value={ALL_SOURCES}>All findings ({findings.length})</option>
            {organisations.length > 0 && (
              <optgroup label="Organisation">
                {organisations.map((name) => (
                  <option key={name} value={`org:${name}`}>
                    {name}
                  </option>
                ))}
              </optgroup>
            )}
            {sources.length > 0 && (
              <optgroup label="Single report">
                {sources.map((name) => (
                  <option key={name} value={`doc:${name}`}>
                    {name}
                  </option>
                ))}
              </optgroup>
            )}
          </select>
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
      </section>

      {scoped.length === 0 ? (
        <div className={`${ui.panel} p-12 text-center text-sm text-slate-500`}>
          No findings in this scope. Upload a VAPT report or add a finding first.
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
          />
        </div>
      )}
    </PageContainer>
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
}

function ReportDocument({ ref, findings, settings, mapMode, sources, onInvestigate }: DocumentProps) {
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
          <div className="ar-kicker">Confidential · Security assessment report</div>
          <h1 className="ar-title">{settings.title || "Vulnerability Risk Assessment"}</h1>
          {settings.client && <div className="ar-client">Prepared for {settings.client}</div>}

          <div className="ar-cover-stats">
            <CoverStat label="Findings" value={total} />
            <CoverStat label="High priority" value={counts.HIGH} tone="high" />
            <CoverStat label="Assets" value={assets.size} />
            <CoverStat label="Known exploited (KEV)" value={kev.length} tone={kev.length ? "high" : undefined} />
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
              <td>ASTRA scoring model {findings[0]?.model_version ?? "2.1"} · CVSS, FIRST EPSS, CISA KEV, asset context</td>
            </tr>
          </tbody>
        </table>
      </section>

      {/* 1. Executive summary */}
      <section className="ar-section ar-page">
        <SectionTitle number="1" title="Executive summary" />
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
        <SectionTitle number="2" title={mapMode === "mindmap" ? "Relationship mind map" : "Relationship flow"} />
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
        <SectionTitle number="3" title="Findings overview" />
        <table className="ar-table ar-overview">
          <thead>
            <tr>
              <th>#</th>
              <th>Finding</th>
              <th>Asset</th>
              <th>Report</th>
              <th>CVSS</th>
              <th>CVE</th>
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
                </td>
                <td>{finding.asset_name}</td>
                <td>{severityLabel(finding.report.severity)}</td>
                <td>{finding.cvss_score?.toFixed(1) ?? "-"}</td>
                <td className="ar-mono">{finding.cve_id ?? "-"}</td>
                <td>{finding.epss_score != null ? epssLabel(finding.epss_score) : "-"}</td>
                <td>{finding.kev_listed === true ? <b className="ar-high">Yes</b> : finding.kev_listed === false ? "No" : "-"}</td>
                <td>
                  <PriorityTag priority={effectivePriority(finding)} /> <span className="ar-muted">{finding.astra_score}</span>
                </td>
                <td>{STATUS_LABELS[finding.status]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* 4. Detailed findings */}
      <section className="ar-section">
        <SectionTitle number="4" title="Detailed findings" />
        {findings.map((finding, index) => (
          <FindingDetail key={finding.finding_id} finding={finding} index={index + 1} />
        ))}
      </section>

      {/* 5. Method */}
      <section className="ar-section ar-page">
        <SectionTitle number="5" title="Methodology" />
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
              <td>CISA KEV or observed exploitation; otherwise FIRST EPSS and exploitation demonstrated in the test</td>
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
          Exploited Vulnerabilities catalogue, the VAPT report, and the organisation's asset inventory. Every value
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

function FindingDetail({ finding, index }: { finding: Finding; index: number }) {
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
        <Field label="CISA KEV" value={kevLabel(finding.kev_listed)} />
        <Field label="Exposure" value={exposureLabel(finding.internet_facing)} />
        <Field label="Asset criticality" value={levelLabel(finding.asset_criticality)} />
        <Field label="Exploited in test" value={finding.report.exploitation_demonstrated ? "Yes" : "Not stated"} />
        <Field label="Confidence" value={`${finding.confidence}%`} />
        <Field label="Status" value={STATUS_LABELS[finding.status]} />
        <Field label="Review" value={finding.review_status === "reviewed" ? "Reviewed" : "Pending"} />
      </div>

      {related.length > 0 && (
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

      <h4 className="ar-h4">Recommendation</h4>
      <p className="ar-body">
        {finding.report.remediation ??
          (finding.kev_listed
            ? "Apply the vendor's fix or CISA's required action for this KEV entry as a priority."
            : "No recommendation was stated in the report. Apply the vendor's fix or a compensating control.")}
      </p>

      {finding.analyst_notes && (
        <>
          <h4 className="ar-h4">Analyst notes</h4>
          <p className="ar-body">{finding.analyst_notes}</p>
        </>
      )}
    </article>
  );
}

/** Scope: everything, one organisation ("org:") or one report ("doc:"). */
function inScope(finding: Finding, source: string): boolean {
  if (source === ALL_SOURCES) return true;
  if (source.startsWith("org:")) return finding.report.organisation === source.slice(4);
  if (source.startsWith("doc:")) return finding.source_document === source.slice(4);
  return true;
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

function CoverStat({ label, value, tone }: { label: string; value: number; tone?: "high" }) {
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
.ar-h2-num{display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:8px;background:var(--brand);color:#fff;font-size:14px}
.ar-h3{font-size:14px;font-weight:700;margin:28px 0 10px;color:var(--ink)}
.ar-h4{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin:16px 0 6px}
.ar-lead{font-size:14.5px;line-height:1.7;color:var(--ink2);margin:0 0 20px}
.ar-small{font-size:12px;color:var(--ink2);margin:8px 0}
.ar-body{margin:0;color:var(--ink2);white-space:pre-line}
.ar-muted{color:var(--muted)}
.ar-mono{font-family:"JetBrains Mono",Consolas,monospace;font-size:11.5px}
.ar-high{color:var(--high)}
.ar-note{margin-top:20px;padding:10px 14px;background:#fff8eb;border-left:3px solid var(--medium);font-size:12px;color:#7a4106}
.ar-distribution{display:flex;height:30px;border-radius:6px;overflow:hidden;margin:6px 0 18px;font-size:11px;font-weight:700;color:#fff}
.ar-distribution>div{display:flex;align-items:center;justify-content:center;min-width:72px}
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
.ar-tag{display:inline-block;font-size:9.5px;font-weight:800;letter-spacing:.1em;padding:2px 7px;border-radius:4px;color:#fff;vertical-align:middle}
.ar-tag-high{background:var(--high)}.ar-tag-medium{background:#e19a0b}.ar-tag-low{background:var(--low)}
.ar-table{width:100%;border-collapse:collapse;font-size:11.5px;margin:10px 0}
.ar-table th{background:var(--soft);text-align:left;font-weight:700;color:var(--ink2);padding:7px 8px;border-bottom:1px solid var(--line);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em}
.ar-table td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.ar-table a{color:var(--ink);text-decoration:none;font-weight:600}
.ar-table td.ar-mono{white-space:nowrap;font-size:10.5px}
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
.ar-bar{height:7px;background:var(--soft);border-radius:99px;overflow:hidden;display:block}
.ar-bar-fill,.ar-bar-default{display:block;height:100%;border-radius:99px;background:var(--brand)}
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
