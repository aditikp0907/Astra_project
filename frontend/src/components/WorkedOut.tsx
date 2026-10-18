import { useState } from "react";
import { CheckCircle2, Crosshair, Lightbulb } from "lucide-react";

import { confirmMitreTechnique } from "../api/findings";
import type { AttackMapping, Finding, RelatedCve } from "../api/findings";
import { epssLabel } from "../lib/format";
import { KevBadge } from "./Badges";
import { useToast } from "./Toast";
import { ui } from "./ui";

const ROLE_LABELS: Record<AttackMapping["role"], string> = {
  exploitation_technique: "How it is exploited",
  primary_impact: "What it gives an attacker",
  secondary_impact: "What attackers did next",
};

const BASIS_LABELS: Record<AttackMapping["basis"], { label: string; tone: string; confidence: number }> = {
  cve: { label: "Mapped for this CVE", tone: "border-emerald-400/25 text-emerald-300", confidence: 90 },
  definition: { label: "ATT&CK definition", tone: "border-cyan-400/25 text-cyan-300", confidence: 80 },
  class: { label: "Typical for this weakness", tone: "border-amber-400/25 text-amber-300", confidence: 50 },
};

/**
 * Everything ASTRA added that the report did not state: the CVE found from
 * the product version, the weakness type read from the description, and
 * suggested ATT&CK techniques, each with where it came from.
 */
export default function WorkedOut({ finding, onConfirmed }: { finding: Finding; onConfirmed: (techniqueId: string) => void }) {
  const report = finding.report;
  const version = report.version_match;
  const versionCves: RelatedCve[] = version?.scored
    ? report.related_cves.filter((item) => item.source === "version")
    : (version?.top_cves ?? []);
  const hasContent = Boolean(version || report.cwe_source || report.attack_mappings.length);
  if (!hasContent) return null;

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <Lightbulb size={13} />
          Worked out by ASTRA
        </div>
        <h2 className={ui.sectionTitle}>What ASTRA added to the report</h2>
        <p className={ui.sectionDescription}>
          Found from official sources, not typed in by the report. Each item says where it came from; confirm what
          applies.
        </p>
      </div>

      <div className="space-y-6 p-6">
        {version && (
          <div>
            <div className={ui.label}>
              {version.product} {version.version}: {version.cve_count} known CVE{version.cve_count === 1 ? "" : "s"} in NVD
              {version.kev_count ? `, ${version.kev_count} actively exploited (CISA KEV)` : ""}
            </div>
            <p className="mt-1.5 text-xs leading-5 text-slate-400">
              {version.scored
                ? `The report names this version but no CVE, so ASTRA scores the finding on ${finding.cve_id}, the CVE with the strongest exploitation evidence. Confirm the installed patch level: some systems carry fixes without changing the version number.`
                : "The finding is about a different weakness, so these CVEs are not part of its score. Consider raising them as a separate finding."}
            </p>
            {versionCves.length > 0 && (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full min-w-[420px] text-xs">
                  <thead>
                    <tr className="text-left text-[10px] uppercase tracking-[0.12em] text-slate-500">
                      <th className="pb-1.5 font-semibold">CVE</th>
                      <th className="pb-1.5 font-semibold">CVSS</th>
                      <th className="pb-1.5 font-semibold">EPSS</th>
                      <th className="pb-1.5 font-semibold">Exploited</th>
                    </tr>
                  </thead>
                  <tbody>
                    {versionCves.map((item) => (
                      <tr key={item.cve_id} className="border-t border-slate-800/70">
                        <td className="py-1.5 font-mono text-slate-200">
                          {item.cve_id}
                          {item.primary && <span className="ml-2 font-sans text-[10px] text-cyan-300">scored</span>}
                        </td>
                        <td className="py-1.5 text-slate-400">{item.cvss_score?.toFixed(1) ?? "—"}</td>
                        <td className="py-1.5 text-slate-400">{epssLabel(item.epss_score)}</td>
                        <td className="py-1.5">{item.kev_listed ? <KevBadge /> : <span className="text-slate-500">{item.kev_listed === false ? "Not in KEV" : "Unknown"}</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {version.cve_count > versionCves.length && (
                  <p className="mt-1.5 text-[11px] text-slate-500">
                    Showing the {versionCves.length} most serious of {version.cve_count}.
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        {report.cwe_source && finding.cwe_id && (
          <div>
            <div className={ui.label}>Weakness type</div>
            <p className="mt-1.5 text-xs leading-5 text-slate-400">
              <span className="font-mono text-slate-200">{finding.cwe_id}</span>
              {report.weakness_name ? ` ${report.weakness_name}` : ""}, {report.cwe_source}.
            </p>
          </div>
        )}

        {report.attack_mappings.length > 0 && (
          <div>
            <div className={ui.label}>MITRE ATT&CK techniques</div>
            <div className="mt-2 space-y-2">
              {report.attack_mappings.map((mapping) => (
                <TechniqueRow
                  key={mapping.technique_id}
                  finding={finding}
                  mapping={mapping}
                  confirmed={finding.attack_technique === mapping.technique_id}
                  onConfirmed={onConfirmed}
                />
              ))}
            </div>
            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              ATT&CK techniques describe how an attacker would use the weakness. They help plan detection and
              defence, and do not change the ASTRA score.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}

function TechniqueRow({
  finding,
  mapping,
  confirmed,
  onConfirmed,
}: {
  finding: Finding;
  mapping: AttackMapping;
  confirmed: boolean;
  onConfirmed: (techniqueId: string) => void;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const basis = BASIS_LABELS[mapping.basis];

  const confirm = async () => {
    setBusy(true);
    try {
      await confirmMitreTechnique(
        finding.finding_id,
        mapping.technique_id,
        `Suggested by ASTRA (${mapping.source}${mapping.cve ? `, ${mapping.cve}` : ""}); confirmed by the analyst.`,
        basis.confidence,
      );
      onConfirmed(mapping.technique_id);
      toast({ tone: "success", title: `${mapping.technique_id} confirmed for this finding` });
    } catch (err) {
      toast({ tone: "error", title: err instanceof Error ? err.message : "The technique could not be saved." });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-inset p-3 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={`https://attack.mitre.org/techniques/${mapping.technique_id.replace(".", "/")}/`}
            target="_blank"
            rel="noreferrer"
            className="font-mono text-xs font-semibold text-cyan-300 hover:underline"
          >
            {mapping.technique_id}
          </a>
          <span className="text-xs font-medium text-slate-200">{mapping.name}</span>
          <span className={`rounded-md border px-1.5 py-0.5 text-[9.5px] font-semibold uppercase tracking-[0.08em] ${basis.tone}`}>
            {basis.label}
          </span>
        </div>
        <div className="mt-1 text-[11px] text-slate-500">
          {ROLE_LABELS[mapping.role]}
          {mapping.tactics.length ? ` · ${mapping.tactics.join(", ").replace(/-/g, " ")}` : ""}
          {mapping.basis === "class" && mapping.class_cves
            ? ` · seen in ${Math.round((mapping.share ?? 0) * 100)}% of ${mapping.class_cves} mapped CVEs of this type`
            : ""}
        </div>
      </div>
      {confirmed ? (
        <span className="inline-flex shrink-0 items-center gap-1.5 text-[11px] font-semibold text-emerald-300">
          <CheckCircle2 size={13} /> Confirmed
        </span>
      ) : (
        <button type="button" onClick={() => void confirm()} disabled={busy} className={`${ui.buttonSecondary} shrink-0 py-2`}>
          <Crosshair size={12} />
          {busy ? "Saving…" : "Confirm"}
        </button>
      )}
    </div>
  );
}
