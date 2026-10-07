import { Activity, AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import type { Finding } from "../api/findings";

interface ThreatIntelligenceProps {
  findings: Finding[];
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
    <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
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
}: ThreatIntelligenceProps) {
  const epssCount = findings.filter(
    (finding) => finding.epss_score !== null,
  ).length;

  const kevCount = findings.filter(
    (finding) => finding.kev_listed,
  ).length;

  const ctiCount = findings.filter(
    (finding) => finding.cti_available,
  ).length;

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
    <div className="min-h-full bg-[#050910] px-6 py-6 text-slate-200">
      <div className="mx-auto max-w-7xl">
        <div className="mb-6">
          <div className="mb-2 flex items-center gap-2">
            <Activity size={18} className="text-cyan-400" />
            <span className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-400">
              Threat Intelligence
            </span>
          </div>

          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Threat Intelligence
          </h1>

          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-500">
            Evidence-driven threat context available to ASTRA. This view
            presents EPSS, CISA KEV, CTI availability and MITRE ATT&amp;CK
            evidence without changing authoritative vulnerability scores.
          </p>
        </div>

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
            label="CTI Context"
            value={`${ctiCount} findings`}
            active={ctiCount > 0}
          />

          <ThreatBadge
            label="MITRE ATT&CK"
            value={`${mitreCount} mapped findings`}
            active={mitreCount > 0}
          />
        </section>

        <section className="mb-6 rounded-xl border border-cyan-400/10 bg-[#070d15] p-5">
          <div className="mb-4 flex items-center gap-2">
            <ShieldAlert size={16} className="text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              Threat Evidence
            </h2>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
              <div className="text-[10px] uppercase tracking-[0.16em] text-slate-500">
                EPSS
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                Exploitation probability evidence used as an input to ASTRA
                reasoning.
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
              <div className="text-[10px] uppercase tracking-[0.16em] text-slate-500">
                CISA KEV
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                Known Exploited Vulnerabilities listing status is preserved as
                threat evidence.
              </p>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
              <div className="text-[10px] uppercase tracking-[0.16em] text-slate-500">
                MITRE ATT&amp;CK
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-500">
                ATT&amp;CK mappings are shown only when evidence-backed
                mappings are present.
              </p>
            </div>
          </div>
        </section>

        <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#070d15]">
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
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      EPSS
                    </div>

                    <div className="mt-1 text-sm text-slate-300">
                      {finding.epss_score !== null
                        ? finding.epss_score.toFixed(4)
                        : "Unavailable"}
                    </div>
                  </div>

                  <div>
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      KEV / CTI
                    </div>

                    <div className="mt-1 text-sm text-slate-300">
                      {finding.kev_listed ? "KEV listed" : "Not KEV"}
                      {" · "}
                      {finding.cti_available ? "CTI available" : "No CTI"}
                    </div>
                  </div>

                  <div>
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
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
      </div>
    </div>
  );
}
