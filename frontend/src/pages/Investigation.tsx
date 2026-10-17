import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  CircleDot,
  Clock3,
  FileText,
  LockKeyhole,
  Shield,
  Target,
  TrendingUp,
  XCircle,
  Zap,
} from "lucide-react";
import { useState } from "react";
import { useAsyncData } from "../hooks/useAsyncData";
import { getFindingMitre, reviewFinding } from "../api/findings";
import type { Finding } from "../api/findings";
import PageContainer from "../components/PageContainer";
import { ui } from "../components/ui";
import { FACTOR_LABELS, UNKNOWN, availabilityLabel, cvssLabel, epssLabel, exposureLabel, kevLabel, levelLabel } from "../lib/format";

interface InvestigationProps {
  finding: Finding;
  onBack: () => void;
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-500/30 bg-red-500/10 text-red-400",
    MEDIUM: "border-amber-500/30 bg-amber-500/10 text-amber-400",
    LOW: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  };

  return (
    <span
      className={`rounded-md border px-2 py-1 text-[10.5px] font-semibold uppercase tracking-[0.14em] ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function MitreEvidencePanel({ finding }: { finding: Finding }) {
  const mapped = Boolean(finding.finding_id && finding.attack_technique)

  const {
    data: mitreData,
    error: loadError,
    loading: fetching,
  } = useAsyncData(
    async () => (mapped ? getFindingMitre(finding.finding_id) : null),
    [finding.finding_id, finding.attack_technique],
    "MITRE evidence unavailable.",
  )

  const mitre = mapped ? mitreData : null
  const loading = mapped && fetching
  const error = loadError?.includes("HTTP 404")
    ? "No verified ATT&CK mapping is available."
    : loadError

  return (
    <section className="rounded-xl border border-cyan-400/10 bg-[#0a1019]">
      <div className="border-b border-slate-800 px-5 py-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
              MITRE ATT&CK Evidence
            </h2>
            <p className="mt-1 text-[10.5px] text-slate-600">
              Verified technique context associated with this finding
            </p>
          </div>

          <span className="rounded border border-cyan-400/20 px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-cyan-400">
            {finding.attack_technique || "No mapping"}
          </span>
        </div>
      </div>

      <div className="p-5">
        {loading && (
          <div className="text-[11px] text-slate-500">
            Loading ATT&CK evidence...
          </div>
        )}

        {!loading && error && (
          <div className="text-[11px] text-slate-500">
            {error}
          </div>
        )}

        {!loading && !error && !mitre && (
          <div className="text-[11px] text-slate-600">
            No verified ATT&CK technique mapping is associated with this finding.
          </div>
        )}

        {!loading && mitre && (
          <div className="space-y-4">
            <div>
              <div className="text-sm font-semibold text-slate-200">
                {mitre.technique_id} — {mitre.technique_name}
              </div>

              {mitre.description && (
                <p className="mt-2 text-[11px] leading-5 text-slate-500">
                  {mitre.description}
                </p>
              )}
            </div>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Mapping
                </div>
                <div className="mt-1 text-[11px] font-semibold text-slate-300">
                  {mitre.mapping_type}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Confidence
                </div>
                <div className="mt-1 text-[11px] font-semibold text-slate-300">
                  {mitre.confidence}%
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Tactics
                </div>
                <div className="mt-1 text-[11px] text-slate-300">
                  {mitre.tactics.length
                    ? mitre.tactics.join(", ")
                    : "Not available"}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Version
                </div>
                <div className="mt-1 text-[11px] text-slate-300">
                  {mitre.version || "Not available"}
                </div>
              </div>
            </div>

            {mitre.platforms.length > 0 && (
              <div>
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Platforms
                </div>

                <div className="mt-2 flex flex-wrap gap-1.5">
                  {mitre.platforms.map((platform) => (
                    <span
                      key={platform}
                      className="rounded border border-slate-800 bg-[#080e17] px-2 py-1 text-[10px] text-slate-400"
                    >
                      {platform}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {mitre.rationale && (
              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Analyst rationale
                </div>

                <div className="mt-2 text-[11px] leading-4 text-slate-400">
                  {mitre.rationale}
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-4 text-[10px] text-slate-600">
              {mitre.source && <span>Source: {mitre.source}</span>}
              {mitre.version && <span>ATT&CK {mitre.version}</span>}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
function ScoreBreakdown({ finding }: { finding: Finding }) {
  if (!finding.factors.length) {
    return (
      <div className={`${ui.inset} p-4 ${ui.muted}`}>
        This assessment was made with an earlier scoring model and has no
        factor breakdown. Re-assess findings to see how the score is built.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {finding.factors.map((factor) => {
        const observed = factor.source === "observed";
        const maxPoints = factor.weight * 100;

        return (
          <div key={factor.name} className={`${ui.inset} p-4`}>
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium text-slate-200">
                  {FACTOR_LABELS[factor.name] ?? factor.name}
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-[0.12em] ${
                    observed
                      ? "bg-cyan-400/[0.08] text-cyan-300"
                      : "bg-amber-400/[0.08] text-amber-300"
                  }`}
                  title={
                    observed
                      ? "Based on observed evidence"
                      : "Evidence missing; the model's documented default was used"
                  }
                >
                  {observed ? "Evidence" : "Default"}
                </span>
              </div>

              <span className="font-mono text-xs text-slate-400">
                <span className="text-sm font-semibold text-white">
                  {factor.contribution.toFixed(1)}
                </span>
                {" / "}
                {maxPoints.toFixed(0)} pts
              </span>
            </div>

            <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full ${
                  observed ? "bg-cyan-400" : "bg-amber-400/70"
                }`}
                style={{ width: `${Math.min(factor.value, 1) * 100}%` }}
              />
            </div>

            <div className="mt-2 text-xs text-slate-500">{factor.detail}</div>
          </div>
        );
      })}
    </div>
  );
}

function EvidenceGrid({ finding }: { finding: Finding }) {
  const groups: {
    title: string;
    items: { label: string; value: string; known: boolean; mono?: boolean }[];
  }[] = [
    {
      title: "Vulnerability",
      items: [
        { label: "CVE", value: finding.cve_id ?? UNKNOWN, known: !!finding.cve_id, mono: true },
        { label: "CWE", value: finding.cwe_id ?? UNKNOWN, known: !!finding.cwe_id, mono: true },
        { label: "CVSS", value: cvssLabel(finding.cvss_score), known: finding.cvss_score !== null, mono: true },
        { label: "CVSS vector", value: finding.cvss_vector ?? UNKNOWN, known: !!finding.cvss_vector, mono: true },
      ],
    },
    {
      title: "Threat",
      items: [
        { label: "EPSS", value: epssLabel(finding.epss_score), known: finding.epss_score !== null, mono: true },
        { label: "CISA KEV", value: kevLabel(finding.kev_listed), known: finding.kev_listed !== null },
        { label: "Threat intelligence", value: availabilityLabel(finding.cti_available), known: finding.cti_available !== null },
        { label: "ATT&CK technique", value: finding.attack_technique ?? "Not mapped", known: !!finding.attack_technique, mono: true },
      ],
    },
    {
      title: "Asset",
      items: [
        { label: "Asset", value: finding.asset_name, known: true },
        { label: "IP address", value: finding.asset_ip ?? UNKNOWN, known: !!finding.asset_ip, mono: true },
        { label: "Exposure", value: exposureLabel(finding.internet_facing), known: finding.internet_facing !== null },
        { label: "Criticality", value: levelLabel(finding.asset_criticality), known: !!finding.asset_criticality },
        { label: "Data sensitivity", value: levelLabel(finding.data_sensitivity), known: !!finding.data_sensitivity },
      ],
    },
  ];

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      {groups.map((group) => (
        <div key={group.title}>
          <div className={ui.label}>{group.title}</div>
          <dl className="mt-3 divide-y divide-slate-800/70">
            {group.items.map((item) => (
              <div
                key={item.label}
                className="flex items-baseline justify-between gap-4 py-2.5"
              >
                <dt className="text-xs text-slate-500">{item.label}</dt>
                <dd
                  className={`truncate text-right text-xs ${
                    item.mono ? "font-mono" : ""
                  } ${item.known ? "text-slate-200" : "text-slate-600"}`}
                  title={item.value}
                >
                  {item.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

export default function Investigation({
  finding,
  onBack,
}: InvestigationProps) {
  const [reviewStatus, setReviewStatus] = useState(finding.review_status);
  const [reviewDecision, setReviewDecision] = useState(
    finding.analyst_decision,
  );
  const [reviewNotes, setReviewNotes] = useState(
    finding.analyst_notes ?? "",
  );
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const saveReview = async (
    decision: "accept" | "modify" | "reject",
    notes?: string,
  ) => {
    if (!finding.finding_id) {
      setError("Finding ID is missing. Review cannot be saved.");
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const updated = await reviewFinding(
        finding.finding_id,
        decision,
        notes,
      );

      setReviewStatus(updated.review_status);
      setReviewDecision(updated.analyst_decision);
      setReviewNotes(updated.analyst_notes ?? "");
      setOverrideOpen(false);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to save analyst review.",
      );
    } finally {
      setLoading(false);
    }
  };

  const lowConfidence = finding.confidence < 50;

  return (
    <PageContainer
      eyebrow={
        <>
          Vulnerability investigation
          <PriorityBadge priority={finding.priority} />
          {finding.requires_review && (
            <span className="rounded border border-amber-400/20 bg-amber-400/[0.06] px-1.5 py-0.5 text-[11px] tracking-[0.12em] text-amber-300">
              Review required
            </span>
          )}
        </>
      }
      icon={<Shield size={13} />}
      title={finding.title || finding.cve_id || "Untitled finding"}
      description={
        finding.description || "No vulnerability description is available."
      }
      actions={
        <button type="button" onClick={onBack} className={ui.buttonSecondary}>
          <ArrowLeft size={13} />
          Back to findings
        </button>
      }
    >
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-6">
          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <TrendingUp size={13} />
                ASTRA assessment
              </div>
              <h2 className={ui.sectionTitle}>How this priority was calculated</h2>
              <p className={ui.sectionDescription}>
                Each factor contributes up to its weight. Defaults are used
                where evidence is missing and lower the confidence.
              </p>
            </div>

            <div className="grid gap-6 p-6 lg:grid-cols-[240px_minmax(0,1fr)]">
              <div className="space-y-4">
                <div className="rounded-lg border border-cyan-400/15 bg-cyan-400/[0.03] p-5">
                  <div className={ui.label}>ASTRA score</div>
                  <div className="mt-2 flex items-baseline gap-1">
                    <span className="font-mono text-5xl font-semibold tracking-tight text-white">
                      {finding.astra_score}
                    </span>
                    <span className="text-sm text-slate-600">/100</span>
                  </div>
                  <div className="mt-3">
                    <PriorityBadge priority={finding.priority} />
                  </div>
                </div>

                <div className={`${ui.inset} p-4`}>
                  <div className="flex items-baseline justify-between">
                    <span className={ui.label}>Confidence</span>
                    <span
                      className={`font-mono text-sm font-semibold ${
                        lowConfidence ? "text-amber-300" : "text-slate-200"
                      }`}
                    >
                      {finding.confidence}%
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${
                        lowConfidence ? "bg-amber-400" : "bg-cyan-400"
                      }`}
                      style={{
                        width: `${Math.min(Math.max(finding.confidence, 0), 100)}%`,
                      }}
                    />
                  </div>
                  <p className="mt-2 text-xs leading-4 text-slate-600">
                    Share of the score based on observed evidence.
                  </p>
                </div>

                {finding.model_version && (
                  <div className="text-xs text-slate-600">
                    Scoring model {finding.model_version} · CVSS unchanged
                  </div>
                )}
              </div>

              <ScoreBreakdown finding={finding} />
            </div>

            <div className="border-t border-slate-800 p-6">
              <div className={ui.label}>Why ASTRA recommends this priority</div>
              {finding.reasons.length > 0 ? (
                <ul className="mt-3 grid gap-x-6 gap-y-2 md:grid-cols-2">
                  {finding.reasons.map((reason, index) => (
                    <li
                      key={`${reason}-${index}`}
                      className="flex items-start gap-2 text-xs leading-5 text-slate-400"
                    >
                      <CircleDot
                        size={12}
                        className="mt-1 shrink-0 text-cyan-400/60"
                      />
                      {reason}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className={`mt-3 ${ui.muted}`}>No reasoning recorded.</p>
              )}
            </div>
          </section>

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <Target size={13} />
                Evidence
              </div>
              <h2 className={ui.sectionTitle}>Signals available to ASTRA</h2>
              <p className={ui.sectionDescription}>
                Unknown values are shown as unknown; ASTRA does not infer them.
              </p>
            </div>
            <div className="p-6">
              <EvidenceGrid finding={finding} />
            </div>
          </section>

          <MitreEvidencePanel finding={finding} />
        </div>

        <div className="space-y-6">
          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <Clock3 size={13} />
                Analyst decision
              </div>
              <h2 className={ui.sectionTitle}>Review this assessment</h2>
            </div>

            <div className="p-6">
              <div className={`mb-4 ${ui.inset} p-4`}>
                <div className={ui.label}>Current state</div>

                {reviewStatus === "reviewed" ? (
                  <>
                    <div className="mt-2 flex items-center gap-2 text-xs text-emerald-400">
                      <CheckCircle2 size={13} />
                      Review saved
                    </div>
                    <div className="mt-2 text-xs text-slate-500">
                      Decision:{" "}
                      <span className="capitalize text-slate-300">
                        {reviewDecision}
                      </span>
                    </div>
                    {reviewNotes && (
                      <div className="mt-3 border-t border-slate-800 pt-3 text-xs leading-5 text-slate-500">
                        {reviewNotes}
                      </div>
                    )}
                  </>
                ) : (
                  <div className="mt-2 text-xs text-slate-400">
                    Awaiting analyst decision
                  </div>
                )}
              </div>

              {error && (
                <div className={`mb-4 flex items-start gap-2 ${ui.error}`}>
                  <AlertTriangle size={13} className="mt-0.5 shrink-0" />
                  {error}
                </div>
              )}

              {!overrideOpen ? (
                <div className="space-y-2">
                  <button
                    disabled={loading}
                    onClick={() => saveReview("accept")}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-400/20 bg-emerald-400/[0.05] px-4 py-3 text-xs font-semibold uppercase tracking-[0.12em] text-emerald-300 transition hover:bg-emerald-400/10 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <CheckCircle2 size={13} />
                    {loading ? "Saving..." : "Accept recommendation"}
                  </button>

                  <button
                    disabled={loading}
                    onClick={() => setOverrideOpen(true)}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-4 py-3 text-xs font-semibold uppercase tracking-[0.12em] text-amber-300 transition hover:bg-amber-400/10 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <FileText size={13} />
                    Change priority
                  </button>

                  <button
                    disabled={loading}
                    onClick={() => saveReview("reject")}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-red-400/20 bg-red-400/[0.05] px-4 py-3 text-xs font-semibold uppercase tracking-[0.12em] text-red-300 transition hover:bg-red-400/10 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <XCircle size={13} />
                    Reject finding
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  <label className="block space-y-2">
                    <span className={ui.label}>Decision reason</span>
                    <textarea
                      value={reviewNotes}
                      onChange={(event) => setReviewNotes(event.target.value)}
                      placeholder="Explain why the recommended priority is being changed..."
                      rows={5}
                      className={`${ui.input} resize-none leading-5`}
                    />
                  </label>

                  <button
                    disabled={loading || !reviewNotes.trim()}
                    onClick={() => saveReview("modify", reviewNotes.trim())}
                    className={`w-full ${ui.buttonPrimary}`}
                  >
                    <CheckCircle2 size={13} />
                    {loading ? "Saving..." : "Save decision"}
                  </button>

                  <button
                    disabled={loading}
                    onClick={() => {
                      setOverrideOpen(false);
                      setReviewNotes(finding.analyst_notes ?? "");
                      setError(null);
                    }}
                    className={`w-full ${ui.buttonSecondary}`}
                  >
                    Cancel
                  </button>
                </div>
              )}

              <div className="mt-4 flex items-start gap-2 text-xs leading-4 text-slate-600">
                <LockKeyhole size={12} className="mt-0.5 shrink-0" />
                The analyst decision is recorded separately; it never changes
                the automated assessment or CVSS.
              </div>
            </div>
          </section>

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <Zap size={13} />
                Record
              </div>
            </div>

            <dl className="space-y-3 p-6 text-xs">
              {[
                ["Finding ID", finding.finding_id || UNKNOWN],
                ["Review status", reviewStatus],
                ["Scoring model", finding.model_version ?? "Pre-2.0"],
                [
                  "Last reviewed",
                  finding.reviewed_at
                    ? new Date(finding.reviewed_at).toLocaleString()
                    : "Not reviewed",
                ],
              ].map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-4">
                  <dt className="text-slate-500">{label}</dt>
                  <dd className="max-w-[180px] truncate font-mono capitalize text-slate-300">
                    {value}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        </div>
      </div>
    </PageContainer>
  );
}
