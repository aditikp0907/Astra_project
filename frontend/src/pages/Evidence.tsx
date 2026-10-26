import { useMemo, useState } from "react";
import { Archive, Download, FileCheck2, RefreshCw, TriangleAlert } from "lucide-react";

import PageContainer from "../components/PageContainer";
import { ui } from "../components/ui";
import { useAsyncData } from "../hooks/useAsyncData";
import { getOrganisations } from "../api/uploads";
import { downloadEvidencePack, getEvidenceSummary } from "../api/compliance";

const ORG_KEY = "astra-evidence-organisation";
const ALL = "__all__";

function remembered(): string {
  try {
    return localStorage.getItem(ORG_KEY) ?? "";
  } catch {
    return "";
  }
}

const CONTENTS: [string, string][] = [
  ["index.html", "The readable evidence report. Open it in a browser and print it to PDF for the auditor."],
  ["findings.csv", "Every finding: when it was recorded, its deadline, when it was closed, and whether that was on time."],
  ["history.csv", "Every review, status change, priority change and re-test result, with the date and time."],
  ["risk_acceptances.csv", "Risks accepted or deferred, with the reason and the expiry date."],
  ["reports.csv", "The VAPT reports and scans the findings came from, with who tested and who uploaded them."],
  ["manifest.json", "A SHA-256 fingerprint of every file, so anyone can check nothing was changed afterwards."],
];

export default function Evidence({ onOpenFinding }: { onOpenFinding: (findingId: string) => void }) {
  const [choice, setChoice] = useState<string>(remembered());
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const orgs = useAsyncData((signal) => getOrganisations(signal).then((r) => r.organisations), [version], "Unable to load organisations.");
  const names = useMemo(() => (orgs.data ?? []).map((o) => o.organisation), [orgs.data]);
  const selected = choice === ALL ? ALL : names.includes(choice) ? choice : (names[0] ?? ALL);
  const organisation = selected === ALL ? null : selected;

  const overview = useAsyncData(
    (signal) => getEvidenceSummary(organisation, signal),
    [organisation, version],
    "Unable to load the evidence summary.",
  );

  const choose = (value: string) => {
    setChoice(value);
    try {
      localStorage.setItem(ORG_KEY, value);
    } catch {
      // Remembering the choice is a convenience only.
    }
  };

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      await downloadEvidencePack(organisation);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The evidence pack could not be created.");
    } finally {
      setBusy(false);
    }
  };

  const s = overview.data?.summary;
  const median = s ? Object.entries(s.median_days_to_close) : [];

  return (
    <PageContainer
      eyebrow="Act"
      icon={<FileCheck2 size={13} />}
      title="Audit Evidence"
      description="One file for your auditor: every finding with its deadline and closure date, re-test proof, accepted risks and the reports they came from, mapped to ISO 27001, PCI DSS, SEBI CSCRF, RBI and CERT-In."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <select value={selected} onChange={(event) => choose(event.target.value)} className={`${ui.input} w-auto min-w-[240px]`} aria-label="Organisation">
            {names.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
            <option value={ALL}>All workspaces you can see</option>
          </select>
          <button onClick={() => setVersion((n) => n + 1)} className={ui.buttonSecondary} disabled={overview.loading}>
            <RefreshCw size={13} className={overview.loading ? "animate-spin" : ""} />
            Refresh
          </button>
        </div>
      }
    >
      {(orgs.error || overview.error) && <div className={`${ui.error} mb-6`}>{orgs.error ?? overview.error}</div>}

      {s && s.findings === 0 ? (
        <section className={`${ui.panel} p-10 text-center text-sm text-slate-400`}>
          No findings for this organisation yet. Upload a VAPT report on Add Findings first.
        </section>
      ) : s ? (
        <div className="space-y-6">
          <section className={ui.panel}>
            <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl bg-slate-800 sm:grid-cols-4">
              {[
                ["Findings", s.findings, `${s.reports} report${s.reports === 1 ? "" : "s"} and scans`],
                ["Closed", s.closed, `${s.open} still open`],
                ["Closed on time", s.closed_on_time_percent === null ? "—" : `${s.closed_on_time_percent}%`, "within their deadline"],
                ["Overdue", s.overdue, "open past their deadline"],
                ["Re-test verified", s.verified_by_retest, "fixes confirmed by a re-test"],
                ["Exploited in the wild", s.exploited_in_the_wild, "CISA KEV or CERT-In"],
                ["Risk acceptances", s.risk_acceptances, "accepted or deferred"],
                ["Median days to close", median.length ? median.map(([k, v]) => `${k} ${v}`).join(" · ") : "—", "by priority"],
              ].map(([label, value, hint]) => (
                <div key={String(label)} className="bg-surface px-5 py-4">
                  <div className={ui.label}>{label}</div>
                  <div className={`mt-2 font-semibold ${String(value).length > 8 ? "text-sm" : "text-2xl"} ${label === "Overdue" && Number(value) > 0 ? "text-red-300" : "text-white"}`}>
                    {value}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500">{hint}</div>
                </div>
              ))}
            </div>
          </section>

          <section className={ui.panel}>
            <div className="flex flex-col gap-4 px-6 py-5 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <div className={ui.eyebrow}>
                  <Archive size={12} />
                  Evidence pack
                </div>
                <h2 className={ui.sectionTitle}>Download everything an auditor asks for, in one ZIP file</h2>
                <p className={ui.sectionDescription}>
                  Data as of {overview.data?.as_of}. The pack shows where the evidence is relevant to each framework; whether you
                  comply is for the auditor to decide.
                </p>
              </div>
              <button className={ui.buttonPrimary} onClick={() => void download()} disabled={busy}>
                <Download size={13} />
                {busy ? "Preparing…" : "Download evidence pack"}
              </button>
            </div>
            {error && <div className={`${ui.error} mx-6 mb-5`}>{error}</div>}
            <ul className="grid gap-px border-t border-slate-800 bg-slate-800 md:grid-cols-2">
              {CONTENTS.map(([file, text]) => (
                <li key={file} className="bg-surface px-6 py-3">
                  <div className="font-mono text-xs text-cyan-300">{file}</div>
                  <div className="mt-0.5 text-[11.5px] leading-5 text-slate-400">{text}</div>
                </li>
              ))}
            </ul>
          </section>

          {overview.data && overview.data.overdue.length > 0 && (
            <section className={ui.panel}>
              <div className={ui.panelHeader}>
                <div className={`${ui.eyebrow} text-red-300`}>
                  <TriangleAlert size={12} />
                  Overdue
                </div>
                <h2 className={ui.sectionTitle}>Fix these before the audit</h2>
                <p className={ui.sectionDescription}>Open findings past their deadline. An auditor will ask about each one.</p>
              </div>
              <ul className="divide-y divide-slate-800">
                {overview.data.overdue.map((row) => (
                  <li key={row.finding_id} className="flex flex-wrap items-center justify-between gap-2 px-6 py-3 text-xs">
                    <button className="text-left text-slate-200 hover:text-cyan-300 hover:underline" onClick={() => onOpenFinding(row.finding_id)}>
                      {row.title}
                    </button>
                    <span className="text-slate-500">
                      {row.host} · {row.astra_priority} · due {row.deadline}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <FileCheck2 size={12} />
                Frameworks
              </div>
              <h2 className={ui.sectionTitle}>Where this evidence is relevant</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[10.5px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-6 py-3 font-semibold">Framework</th>
                    <th className="px-6 py-3 font-semibold">Control or requirement</th>
                    <th className="px-6 py-3 font-semibold">Evidence in the pack</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {overview.data?.frameworks.map((row) => (
                    <tr key={row.framework}>
                      <td className="px-6 py-3 align-top font-medium text-slate-200">{row.framework}</td>
                      <td className="px-6 py-3 align-top text-slate-400">{row.control}</td>
                      <td className="px-6 py-3 align-top text-slate-400">{row.evidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : (
        <div className={`${ui.panel} p-10 text-center text-xs text-slate-600`}>Loading the evidence…</div>
      )}
    </PageContainer>
  );
}
