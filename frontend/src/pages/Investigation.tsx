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
import { useEffect, useState } from "react";
import { getFindingMitre, reviewFinding } from "../api/findings";
import type { Finding } from "../api/findings";

interface InvestigationProps {
  finding: Finding;
  onBack: () => void;
}

function Signal({
  label,
  value,
  active = true,
}: {
  label: string;
  value: string;
  active?: boolean;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#080e17] p-4">
      <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
        {label}
      </div>
      <div
        className={`mt-2 text-sm font-medium ${
          active ? "text-slate-200" : "text-slate-600"
        }`}
      >
        {value}
      </div>
    </div>
  );
}

function PriorityBadge({ priority }: { priority: Finding["priority"] }) {
  const styles = {
    HIGH: "border-red-500/30 bg-red-500/10 text-red-400",
    MEDIUM: "border-amber-500/30 bg-amber-500/10 text-amber-400",
    LOW: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  };

  return (
    <span
      className={`rounded-md border px-2 py-1 text-[9px] font-semibold uppercase tracking-[0.14em] ${styles[priority]}`}
    >
      {priority}
    </span>
  );
}

function MitreEvidencePanel({ finding }: { finding: Finding }) {
  const [mitre, setMitre] = useState<
    import("../api/findings").MitreEvidence | null
  >(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false

    setMitre(null)
    setError(null)

    if (!finding.finding_id || !finding.attack_technique) {
      return
    }

    setLoading(true)

    getFindingMitre(finding.finding_id)
      .then((result) => {
        if (!cancelled) {
          setMitre(result)
        }
      })
      .catch((err) => {
        if (!cancelled) {
          const message =
            err instanceof Error
              ? err.message
              : "MITRE evidence unavailable."

          setError(
            message.includes("HTTP 404")
              ? "No verified ATT&CK mapping is available."
              : message,
          )
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [finding.finding_id, finding.attack_technique])

  return (
    <section className="rounded-xl border border-cyan-400/10 bg-[#0a1019]">
      <div className="border-b border-slate-800 px-5 py-4">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
              MITRE ATT&CK Evidence
            </h2>
            <p className="mt-1 text-[9px] text-slate-600">
              Verified technique context associated with this finding
            </p>
          </div>

          <span className="rounded border border-cyan-400/20 px-2 py-1 text-[8px] font-semibold uppercase tracking-[0.12em] text-cyan-400">
            {finding.attack_technique || "No mapping"}
          </span>
        </div>
      </div>

      <div className="p-5">
        {loading && (
          <div className="text-[10px] text-slate-500">
            Loading ATT&CK evidence...
          </div>
        )}

        {!loading && error && (
          <div className="text-[10px] text-slate-500">
            {error}
          </div>
        )}

        {!loading && !error && !mitre && (
          <div className="text-[10px] text-slate-600">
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
                <p className="mt-2 text-[10px] leading-5 text-slate-500">
                  {mitre.description}
                </p>
              )}
            </div>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Mapping
                </div>
                <div className="mt-1 text-[10px] font-semibold text-slate-300">
                  {mitre.mapping_type}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Confidence
                </div>
                <div className="mt-1 text-[10px] font-semibold text-slate-300">
                  {mitre.confidence}%
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Tactics
                </div>
                <div className="mt-1 text-[10px] text-slate-300">
                  {mitre.tactics.length
                    ? mitre.tactics.join(", ")
                    : "Not available"}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Version
                </div>
                <div className="mt-1 text-[10px] text-slate-300">
                  {mitre.version || "Not available"}
                </div>
              </div>
            </div>

            {mitre.platforms.length > 0 && (
              <div>
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Platforms
                </div>

                <div className="mt-2 flex flex-wrap gap-1.5">
                  {mitre.platforms.map((platform) => (
                    <span
                      key={platform}
                      className="rounded border border-slate-800 bg-[#080e17] px-2 py-1 text-[8px] text-slate-400"
                    >
                      {platform}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {mitre.rationale && (
              <div className="rounded-lg border border-slate-800 bg-[#080e17] p-3">
                <div className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Analyst rationale
                </div>

                <div className="mt-2 text-[10px] leading-4 text-slate-400">
                  {mitre.rationale}
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-4 text-[8px] text-slate-600">
              {mitre.source && <span>Source: {mitre.source}</span>}
              {mitre.version && <span>ATT&CK {mitre.version}</span>}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
function EvidencePanel({ finding }: { finding: Finding }) {
  const evidence = [
    {
      label: "CVSS",
      value: finding.cvss_score !== null ? finding.cvss_score.toFixed(1) : "Unavailable",
      detail: finding.cvss_score !== null ? "Technical severity" : "No CVSS score",
      active: finding.cvss_score !== null,
    },
    {
      label: "EPSS",
      value: finding.epss_score !== null ? finding.epss_score.toFixed(4) : "Unavailable",
      detail: finding.epss_score !== null ? "Exploitation likelihood" : "No EPSS data",
      active: finding.epss_score !== null,
    },
    {
      label: "KEV",
      value: finding.kev_listed ? "Listed" : "Not listed",
      detail: finding.kev_listed
        ? "Known exploited vulnerability"
        : "Not present in KEV",
      active: finding.kev_listed,
    },
    {
      label: "Internet exposure",
      value: finding.internet_facing ? "Exposed" : "Not exposed",
      detail: finding.internet_facing
        ? "Externally reachable asset"
        : "No internet exposure",
      active: finding.internet_facing,
    },
    {
      label: "Asset criticality",
      value: finding.asset_criticality,
      detail: "Business/asset importance",
      active: finding.asset_criticality !== "unknown",
    },
    {
      label: "Data sensitivity",
      value: finding.data_sensitivity,
      detail: "Potential information impact",
      active: finding.data_sensitivity !== "unknown",
    },
    {
      label: "CTI",
      value: finding.cti_available ? "Available" : "Unavailable",
      detail: finding.cti_available
        ? "Threat intelligence context available"
        : "No CTI context available",
      active: finding.cti_available,
    },
  ]

  return (
    <section className="rounded-xl border border-cyan-400/15 bg-[#0a1019]">
      <div className="border-b border-slate-800 px-5 py-4">
        <div className="flex items-center gap-2">
          <Shield size={15} className="text-cyan-400/70" />
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
              Evidence & Decision
            </h2>
            <p className="mt-1 text-[9px] text-slate-600">
              Factors contributing to the ASTRA prioritisation
            </p>
          </div>
        </div>
      </div>

      <div className="p-5">
        <div className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {evidence.map((item) => (
            <div
              key={item.label}
              className={`rounded-lg border p-3 ${
                item.active
                  ? "border-slate-800 bg-[#080e17]"
                  : "border-slate-800/60 bg-[#070c13]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  {item.label}
                </span>
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    item.active ? "bg-cyan-400" : "bg-slate-700"
                  }`}
                />
              </div>

              <div
                className={`mt-2 text-sm font-semibold ${
                  item.active ? "text-slate-200" : "text-slate-600"
                }`}
              >
                {item.value}
              </div>

              <div className="mt-1 text-[9px] leading-4 text-slate-600">
                {item.detail}
              </div>
            </div>
          ))}
        </div>

        <div className="grid gap-3 lg:grid-cols-2">
          <div className="rounded-lg border border-cyan-400/10 bg-cyan-400/[0.025] p-4">
            <div className="text-[8px] uppercase tracking-[0.16em] text-cyan-400/60">
              ASTRA outcome
            </div>

            <div className="mt-3 flex items-end justify-between gap-4">
              <div>
                <div className="text-2xl font-semibold text-cyan-400">
                  {finding.astra_score}
                </div>
                <div className="mt-1 text-[9px] text-slate-600">
                  Contextual ASTRA score
                </div>
              </div>

              <PriorityBadge priority={finding.priority} />
            </div>

            <div className="mt-4">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-[8px] uppercase tracking-[0.14em] text-slate-600">
                  Confidence
                </span>
                <span className="text-[9px] font-semibold text-slate-300">
                  {finding.confidence}%
                </span>
              </div>

              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-cyan-400"
                  style={{
                    width: `${Math.min(Math.max(finding.confidence, 0), 100)}%`,
                  }}
                />
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#080e17] p-4">
            <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
              Priority drivers
            </div>

            <div className="mt-3 space-y-2">
              {finding.reasons.length > 0 ? (
                finding.reasons.slice(0, 5).map((reason, index) => (
                  <div
                    key={`${reason}-${index}`}
                    className="flex items-start gap-2 text-[10px] leading-4 text-slate-400"
                  >
                    <CircleDot
                      size={11}
                      className="mt-0.5 shrink-0 text-cyan-400/60"
                    />
                    <span>{reason}</span>
                  </div>
                ))
              ) : (
                <div className="text-[10px] text-slate-600">
                  No priority drivers recorded.
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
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

  return (
    <div className="min-h-screen bg-[#060b12] text-slate-200">
      <div className="mx-auto max-w-7xl px-6 py-6">
        <button
          onClick={onBack}
          className="mb-6 flex items-center gap-2 text-xs text-slate-500 transition hover:text-slate-200"
        >
          <ArrowLeft size={14} />
          Back to findings
        </button>

        <div className="mb-6 flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
          <div>
            <div className="mb-2 flex items-center gap-2">
              <span className="text-[9px] uppercase tracking-[0.18em] text-cyan-400/70">
                Investigation
              </span>
              <PriorityBadge priority={finding.priority} />
            </div>

            <h1 className="text-xl font-semibold text-slate-100">
              {finding.title || "Untitled finding"}
            </h1>

            <p className="mt-2 max-w-3xl text-xs leading-5 text-slate-500">
              {finding.description ||
                "No vulnerability description is available."}
            </p>
          </div>

          <div className="flex items-center gap-3 rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3">
            <div>
              <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
                ASTRA score
              </div>
              <div className="mt-1 text-xl font-semibold text-cyan-400">
                {finding.astra_score}
              </div>
            </div>

            <div className="h-8 w-px bg-slate-800" />

            <div>
              <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
                Confidence
              </div>
              <div className="mt-1 text-xl font-semibold text-slate-200">
                {finding.confidence}%
              </div>
            </div>
          </div>
        </div>

        <div className="grid gap-5 lg:grid-cols-[1fr_320px]">
          <div className="space-y-5">
            <EvidencePanel finding={finding} />

            <MitreEvidencePanel finding={finding} />

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Shield size={15} className="text-cyan-400/70" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Vulnerability signals
                  </h2>
                </div>
              </div>

              <div className="grid gap-3 p-5 sm:grid-cols-2 lg:grid-cols-3">
                <Signal
                  label="CVE"
                  value={finding.cve_id || "Not available"}
                  active={Boolean(finding.cve_id)}
                />
                <Signal
                  label="CWE"
                  value={finding.cwe_id || "Not available"}
                  active={Boolean(finding.cwe_id)}
                />
                <Signal
                  label="CVSS"
                  value={
                    finding.cvss_score !== null
                      ? finding.cvss_score.toFixed(1)
                      : "Not available"
                  }
                  active={finding.cvss_score !== null}
                />
                <Signal
                  label="EPSS"
                  value={
                    finding.epss_score !== null
                      ? finding.epss_score.toFixed(4)
                      : "Not available"
                  }
                  active={finding.epss_score !== null}
                />
                <Signal
                  label="CISA KEV"
                  value={finding.kev_listed ? "Listed" : "Not listed"}
                  active={finding.kev_listed}
                />
                <Signal
                  label="CTI"
                  value={
                    finding.cti_available
                      ? "Available"
                      : "Not available"
                  }
                  active={finding.cti_available}
                />
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Target size={15} className="text-cyan-400/70" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Asset context
                  </h2>
                </div>
              </div>

              <div className="grid gap-3 p-5 sm:grid-cols-2">
                <Signal label="Asset" value={finding.asset_name} />
                <Signal
                  label="IP address"
                  value={finding.asset_ip || "Not available"}
                  active={Boolean(finding.asset_ip)}
                />
                <Signal
                  label="Criticality"
                  value={finding.asset_criticality}
                />
                <Signal
                  label="Data sensitivity"
                  value={finding.data_sensitivity}
                />
                <Signal
                  label="Internet facing"
                  value={finding.internet_facing ? "Yes" : "No"}
                  active={finding.internet_facing}
                />
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <TrendingUp size={15} className="text-cyan-400/70" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    ASTRA reasoning
                  </h2>
                </div>
              </div>

              <div className="p-5">
                <div className="space-y-2">
                  {finding.reasons.length > 0 ? (
                    finding.reasons.map((reason, index) => (
                      <div
                        key={`${reason}-${index}`}
                        className="flex items-start gap-3 rounded-lg border border-slate-800 bg-[#080e17] p-3"
                      >
                        <CircleDot
                          size={13}
                          className="mt-0.5 shrink-0 text-cyan-400/60"
                        />
                        <span className="text-xs leading-5 text-slate-400">
                          {reason}
                        </span>
                      </div>
                    ))
                  ) : (
                    <div className="text-xs text-slate-600">
                      No reasoning signals recorded.
                    </div>
                  )}
                </div>
              </div>
            </section>
          </div>

          <div className="space-y-5">
            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Clock3 size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Analyst review
                  </h2>
                </div>
              </div>

              <div className="p-5">
                <div className="mb-4 rounded-lg border border-slate-800 bg-[#080e17] p-3">
                  <div className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
                    Current state
                  </div>

                  {reviewStatus === "reviewed" ? (
                    <>
                      <div className="mt-2 flex items-center gap-2 text-xs text-emerald-400">
                        <CheckCircle2 size={13} />
                        Review saved
                      </div>

                      <div className="mt-2 text-[10px] uppercase tracking-[0.12em] text-slate-500">
                        Decision:{" "}
                        <span className="text-slate-300">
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
                  <div className="mb-4 flex items-start gap-2 rounded-lg border border-red-500/20 bg-red-500/5 p-3 text-xs leading-5 text-red-400">
                    <AlertTriangle
                      size={13}
                      className="mt-0.5 shrink-0"
                    />
                    {error}
                  </div>
                )}

                {!overrideOpen ? (
                  <div className="space-y-2">
                    <button
                      disabled={loading}
                      onClick={() => saveReview("accept")}
                      className="flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-4 py-3 text-xs font-medium text-emerald-400 transition hover:bg-emerald-500/10 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <CheckCircle2 size={13} />
                      {loading ? "Saving..." : "Accept assessment"}
                    </button>

                    <button
                      disabled={loading}
                      onClick={() => setOverrideOpen(true)}
                      className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 px-4 py-3 text-xs font-medium text-amber-400 transition hover:bg-amber-500/10 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <FileText size={13} />
                      Override assessment
                    </button>

                    <button
                      disabled={loading}
                      onClick={() => saveReview("reject")}
                      className="flex w-full items-center justify-center gap-2 rounded-lg border border-red-500/20 bg-red-500/5 px-4 py-3 text-xs font-medium text-red-400 transition hover:bg-red-500/10 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <XCircle size={13} />
                      Reject assessment
                    </button>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div>
                      <label className="text-[8px] uppercase tracking-[0.16em] text-slate-600">
                        Analyst override notes
                      </label>

                      <textarea
                        value={reviewNotes}
                        onChange={(event) =>
                          setReviewNotes(event.target.value)
                        }
                        placeholder="Explain why the automated assessment is being modified..."
                        rows={5}
                        className="mt-2 w-full resize-none rounded-lg border border-slate-800 bg-[#080e17] px-3 py-3 text-xs leading-5 text-slate-300 outline-none transition placeholder:text-slate-700 focus:border-cyan-500/40"
                      />
                    </div>

                    <button
                      disabled={loading || !reviewNotes.trim()}
                      onClick={() =>
                        saveReview("modify", reviewNotes.trim())
                      }
                      className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 px-4 py-3 text-xs font-medium text-amber-400 transition hover:bg-amber-500/10 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <CheckCircle2 size={13} />
                      {loading ? "Saving..." : "Save override"}
                    </button>

                    <button
                      disabled={loading}
                      onClick={() => {
                        setOverrideOpen(false);
                        setReviewNotes(finding.analyst_notes ?? "");
                        setError(null);
                      }}
                      className="w-full rounded-lg border border-slate-800 px-4 py-3 text-xs text-slate-500 transition hover:bg-slate-900 hover:text-slate-300 disabled:opacity-50"
                    >
                      Cancel
                    </button>
                  </div>
                )}

                <div className="mt-4 flex items-start gap-2 text-[9px] leading-4 text-slate-700">
                  <LockKeyhole size={12} className="mt-0.5 shrink-0" />
                  Analyst review remains separate from the automated ASTRA
                  assessment.
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-[#0a1019]">
              <div className="border-b border-slate-800 px-5 py-4">
                <div className="flex items-center gap-2">
                  <Zap size={15} className="text-cyan-400/60" />
                  <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">
                    Review metadata
                  </h2>
                </div>
              </div>

              <div className="space-y-3 p-5">
                <div className="flex items-center justify-between">
                  <span className="text-[9px] uppercase tracking-[0.14em] text-slate-600">
                    Finding ID
                  </span>
                  <span className="max-w-[170px] truncate text-[10px] text-slate-400">
                    {finding.finding_id || "Unknown"}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-[9px] uppercase tracking-[0.14em] text-slate-600">
                    Review status
                  </span>
                  <span
                    className={
                      reviewStatus === "reviewed"
                        ? "text-[10px] text-emerald-400"
                        : "text-[10px] text-amber-400"
                    }
                  >
                    {reviewStatus}
                  </span>
                </div>

                {finding.reviewed_at && (
                  <div className="flex items-center justify-between">
                    <span className="text-[9px] uppercase tracking-[0.14em] text-slate-600">
                      Last reviewed
                    </span>
                    <span className="text-[10px] text-slate-500">
                      {new Date(finding.reviewed_at).toLocaleString()}
                    </span>
                  </div>
                )}
              </div>
            </section>
          </div>
        </div>
      </div>
    </div>
  );
}




