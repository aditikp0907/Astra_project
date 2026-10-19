import WorkedOut from "../components/WorkedOut";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Trash2,
  CheckCircle2,
  CircleDot,
  Clock3,
  Database,
  FileText,
  FlaskConical,
  LockKeyhole,
  Shield,
  Target,
  TrendingUp,
  Wrench,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import { useAsyncData } from "../hooks/useAsyncData";
import { getFindingMitre, reviewFinding, setFindingStatus } from "../api/findings";
import type { Finding, FindingStatus, Priority, ReviewDecision } from "../api/findings";
import type { Page } from "../lib/routes";
import CountUp from "../components/CountUp";
import FactorBar from "../components/FactorBar";
import { FindingPriority, KevBadge, PriorityBadge } from "../components/Badges";
import { STATUS_LABELS } from "../lib/labels";
import { useToast } from "../components/Toast";
import PageContainer from "../components/PageContainer";
import TracePanel from "../components/TracePanel";
import RemediationPanel from "../components/RemediationPanel";
import ConfirmDialog from "../components/ConfirmDialog";
import { deleteFinding } from "../api/deletion";
import { ui } from "../components/ui";
import { FACTOR_LABELS, UNKNOWN, availabilityLabel, cvssLabel, epssLabel, exposureLabel, kevLabel, levelLabel } from "../lib/format";

interface InvestigationProps {
  finding: Finding;
  onBack: () => void;
  onChanged: () => void;
  onNavigate: (page: Page, options?: { findingId?: string | null }) => void;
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
    <section className="rounded-xl border border-cyan-400/10 bg-surface">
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
              <div className="rounded-lg border border-slate-800 bg-inset p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Mapping
                </div>
                <div className="mt-1 text-[11px] font-semibold text-slate-300">
                  {mitre.mapping_type}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-inset p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Confidence
                </div>
                <div className="mt-1 text-[11px] font-semibold text-slate-300">
                  {mitre.confidence}%
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-inset p-3">
                <div className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                  Tactics
                </div>
                <div className="mt-1 text-[11px] text-slate-300">
                  {mitre.tactics.length
                    ? mitre.tactics.join(", ")
                    : "Not available"}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-inset p-3">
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
                      className="rounded border border-slate-800 bg-inset px-2 py-1 text-[10px] text-slate-400"
                    >
                      {platform}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {mitre.rationale && (
              <div className="rounded-lg border border-slate-800 bg-inset p-3">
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

const STEPS: { status: FindingStatus; label: string; hint: string }[] = [
  { status: "open", label: "Open", hint: "Awaiting a fix or a risk decision" },
  { status: "in_progress", label: "In remediation", hint: "A fix is under way" },
  { status: "remediated", label: "Remediated", hint: "Fixed; no longer refreshed" },
];

function Lifecycle({
  status,
  busy,
  onChange,
}: {
  status: FindingStatus;
  busy: boolean;
  onChange: (status: FindingStatus) => void;
}) {
  const falsePositive = status === "false_positive";
  const reached = STEPS.findIndex((step) => step.status === status);

  return (
    <section className={`${ui.panel} p-5`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className={ui.eyebrow}>
          <Wrench size={13} />
          Lifecycle
        </div>
        {falsePositive && (
          <span className="text-xs text-slate-500">Closed as a false positive. Agree with the assessment to reopen it.</span>
        )}
      </div>

      <ol className="mt-4 grid gap-2 sm:grid-cols-3">
        {STEPS.map((step, index) => {
          const done = !falsePositive && index < reached;
          const current = !falsePositive && index === reached;
          return (
            <li key={step.status}>
              <button
                type="button"
                disabled={busy || current || falsePositive}
                onClick={() => onChange(step.status)}
                className={`group flex w-full items-center gap-3 rounded-lg border p-3 text-left transition disabled:cursor-default ${
                  current
                    ? "border-cyan-400/30 bg-cyan-400/[0.07]"
                    : done
                      ? "border-emerald-400/20 bg-emerald-400/[0.03]"
                      : "border-slate-800 bg-inset enabled:hover:border-slate-700"
                } ${falsePositive ? "opacity-40" : ""}`}
              >
                <span
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold ${
                    current
                      ? "border-cyan-400/40 text-cyan-300"
                      : done
                        ? "border-emerald-400/40 bg-emerald-400/10 text-emerald-300"
                        : "border-slate-700 text-slate-500"
                  }`}
                >
                  {done ? <CheckCircle2 size={14} /> : index + 1}
                </span>
                <span className="min-w-0">
                  <span className={`block text-xs font-medium ${current ? "text-cyan-200" : "text-slate-300"}`}>
                    {step.label}
                  </span>
                  <span className="block truncate text-[11px] text-slate-500">
                    {current ? step.hint : done ? "Done" : `Move to ${step.label.toLowerCase()}`}
                  </span>
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

const CHOICE_STYLES: Record<Priority, string> = {
  HIGH: "border-red-400/40 bg-red-400/10 text-red-300",
  MEDIUM: "border-amber-400/40 bg-amber-400/10 text-amber-300",
  LOW: "border-emerald-400/40 bg-emerald-400/10 text-emerald-300",
};

export default function Investigation({
  finding: initial,
  onBack,
  onChanged,
  onNavigate,
}: InvestigationProps) {
  const toast = useToast();
  const [finding, setFinding] = useState(initial);
  const [mode, setMode] = useState<"idle" | "modify" | "reject">("idle");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [notes, setNotes] = useState(initial.analyst_notes ?? "");
  const [chosen, setChosen] = useState<Priority>(initial.analyst_priority ?? initial.priority);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const saveReview = async (decision: ReviewDecision) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await reviewFinding(
        finding.finding_id,
        decision,
        notes.trim() || undefined,
        decision === "modify" ? chosen : undefined,
      );
      setFinding(updated);
      setMode("idle");
      onChanged();
      toast({
        tone: decision === "reject" ? "warning" : "success",
        title:
          decision === "accept"
            ? `ASTRA priority ${updated.priority} confirmed`
            : decision === "modify"
              ? `Priority changed to ${updated.analyst_priority}`
              : "Closed as false positive",
        message:
          decision === "reject"
            ? "It no longer counts toward open risk. Agreeing with the assessment reopens it."
            : "Your review is recorded in the history beside ASTRA's recommendation.",
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save analyst review.");
    } finally {
      setBusy(false);
    }
  };

  const changeStatus = async (status: FindingStatus) => {
    setBusy(true);
    try {
      const updated = await setFindingStatus(finding.finding_id, status);
      setFinding(updated);
      onChanged();
      toast({
        tone: status === "remediated" ? "success" : "info",
        title: `Marked ${STATUS_LABELS[status].toLowerCase()}`,
        message:
          status === "remediated"
            ? "Closed findings are no longer refreshed or counted as open risk."
            : status === "in_progress"
              ? "Track actions and SLA in Risk Operations."
              : undefined,
        action:
          status === "in_progress"
            ? {
                label: "Open Risk Operations",
                onClick: () => onNavigate("risk-operations", { findingId: finding.finding_id }),
              }
            : undefined,
      });
    } catch (err) {
      toast({ tone: "error", title: "Status not changed", message: err instanceof Error ? err.message : undefined });
    } finally {
      setBusy(false);
    }
  };

  const lowConfidence = finding.confidence < 50;
  const reviewed = finding.review_status === "reviewed";

  return (
    <PageContainer
      eyebrow={
        <>
          Investigation
          <FindingPriority finding={finding} />
          {finding.kev_listed && <KevBadge />}
          {finding.requires_review && (
            <span className="rounded border border-amber-400/20 bg-amber-400/[0.06] px-1.5 py-0.5 text-[11px] tracking-[0.12em] text-amber-300">
              Review required
            </span>
          )}
        </>
      }
      icon={<Shield size={13} />}
      title={finding.title || finding.cve_id || "Untitled finding"}
      description={finding.description || "No vulnerability description is available."}
      actions={
        <>
          <button
            type="button"
            onClick={() => onNavigate("decision-lab")}
            className={ui.buttonSecondary}
            title="Simulate context or record a risk acceptance"
          >
            <FlaskConical size={13} />
            Decision Lab
          </button>
          <button type="button" onClick={onBack} className={ui.buttonSecondary}>
            <ArrowLeft size={13} />
            Back
          </button>
          <button
            type="button"
            onClick={() => setConfirmDelete(true)}
            className={`${ui.buttonSecondary} hover:border-red-400/30 hover:text-red-300`}
            title="Delete this finding"
          >
            <Trash2 size={13} />
            Delete
          </button>
        </>
      }
    >
      {confirmDelete && (
        <ConfirmDialog
          title="Delete this finding?"
          onClose={() => setConfirmDelete(false)}
          choices={[
            {
              label: "Delete the finding",
              danger: true,
              onChoose: async () => {
                await deleteFinding(finding.finding_id);
                toast({ tone: "success", title: "Finding deleted", message: finding.title ?? undefined });
                onBack();
              },
            },
          ]}
        >
          <p>
            <b className="text-slate-200">{finding.title ?? "This finding"}</b> and everything ASTRA recorded about it
            (score history, decisions, remediation plans, deadlines and version records) will be removed. This cannot
            be undone.
          </p>
        </ConfirmDialog>
      )}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-6">
          <Lifecycle status={finding.status} busy={busy} onChange={changeStatus} />

          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <TrendingUp size={13} />
                ASTRA assessment
              </div>
              <h2 className={ui.sectionTitle}>How this priority was calculated</h2>
              <p className={ui.sectionDescription}>
                Each factor contributes up to its weight. Defaults are used where evidence is missing and lower the
                confidence.
              </p>
            </div>

            <div className="grid gap-6 p-6 lg:grid-cols-[240px_minmax(0,1fr)]">
              <div className="space-y-4">
                <div className="rounded-lg border border-cyan-400/15 bg-gradient-to-br from-cyan-400/[0.06] to-transparent p-5">
                  <div className={ui.label}>ASTRA score</div>
                  <div className="mt-2 flex items-baseline gap-1">
                    <span className="font-mono text-5xl font-semibold tracking-tight text-white">
                      <CountUp value={finding.astra_score} />
                    </span>
                    <span className="text-sm text-slate-600">/100</span>
                  </div>
                  <div className="mt-3">
                    <PriorityBadge priority={finding.priority} />
                  </div>
                  <div className="mt-4">
                    <FactorBar finding={finding} height="h-2" />
                  </div>
                </div>

                <div className={`${ui.inset} p-4`}>
                  <div className="flex items-baseline justify-between">
                    <span className={ui.label}>Confidence</span>
                    <span className={`font-mono text-sm font-semibold ${lowConfidence ? "text-amber-300" : "text-slate-200"}`}>
                      {finding.confidence}%
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${lowConfidence ? "bg-amber-400" : "bg-cyan-400"}`}
                      style={{ width: `${Math.min(Math.max(finding.confidence, 0), 100)}%` }}
                    />
                  </div>
                  <p className="mt-2 text-xs leading-4 text-slate-600">Share of the score based on observed evidence.</p>
                </div>

                {finding.model_version && (
                  <div className="text-xs text-slate-600">Scoring model {finding.model_version} · CVSS unchanged</div>
                )}
              </div>

              <ScoreBreakdown finding={finding} />
            </div>

            <div className="border-t border-slate-800 p-6">
              <div className={ui.label}>Why ASTRA recommends this priority</div>
              {finding.reasons.length > 0 ? (
                <ul className="mt-3 grid gap-x-6 gap-y-2 md:grid-cols-2">
                  {finding.reasons.map((reason, index) => (
                    <li key={`${reason}-${index}`} className="flex items-start gap-2 text-xs leading-5 text-slate-400">
                      <CircleDot size={12} className="mt-1 shrink-0 text-cyan-400/60" />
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
            <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
              <div>
                <div className={ui.eyebrow}>
                  <Target size={13} />
                  Evidence
                </div>
                <h2 className={ui.sectionTitle}>Signals available to ASTRA</h2>
                <p className={ui.sectionDescription}>Unknown values are shown as unknown; ASTRA does not infer them.</p>
              </div>
              {(finding.internet_facing === null || !finding.asset_criticality) && (
                <button type="button" onClick={() => onNavigate("assets")} className={ui.buttonSecondary}>
                  <Database size={13} />
                  Add asset context
                </button>
              )}
            </div>
            <div className="p-6">
              <EvidenceGrid finding={finding} />
            </div>
          </section>

          <WorkedOut
            finding={finding}
            onConfirmed={(techniqueId) => {
              setFinding((current) => ({ ...current, attack_technique: techniqueId }));
              onChanged?.();
            }}
          />

          <ReportEvidencePanel finding={finding} />

          <RemediationPanel
            findingId={finding.finding_id}
            refreshKey={`${finding.analyst_priority ?? ""}${finding.status}${finding.astra_score}`}
          />

          <TracePanel findingId={finding.finding_id} />

          <MitreEvidencePanel finding={finding} />
        </div>

        <div className="space-y-6 xl:sticky xl:top-6 xl:self-start">
          <section className={ui.panel}>
            <div className={ui.panelHeader}>
              <div className={ui.eyebrow}>
                <Clock3 size={13} />
                Analyst review
              </div>
              <h2 className={ui.sectionTitle}>Do you agree with ASTRA?</h2>
              <p className={ui.sectionDescription}>
                Your decision is stored beside ASTRA's. It never changes the score or CVSS.
              </p>
            </div>

            <div className="p-6">
              <div className={`mb-4 ${ui.inset} p-4`}>
                {reviewed ? (
                  <>
                    <div className="flex items-center gap-2 text-xs text-emerald-300">
                      <CheckCircle2 size={13} />
                      {finding.analyst_decision === "accept"
                        ? "Priority confirmed"
                        : finding.analyst_decision === "modify"
                          ? "Priority changed"
                          : "Rejected as false positive"}
                    </div>
                    {finding.analyst_decision === "modify" && finding.analyst_priority && (
                      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                        ASTRA <PriorityBadge priority={finding.priority} size="sm" />
                        <ArrowRight size={12} />
                        Analyst <PriorityBadge priority={finding.analyst_priority} size="sm" />
                      </div>
                    )}
                    {finding.analyst_notes && (
                      <div className="mt-3 border-t border-slate-800 pt-3 text-xs leading-5 text-slate-400">
                        “{finding.analyst_notes}”
                      </div>
                    )}
                    {finding.reviewed_at && (
                      <div className="mt-2 text-[10.5px] text-slate-600">{new Date(finding.reviewed_at).toLocaleString()}</div>
                    )}
                  </>
                ) : (
                  <div className="flex items-center gap-2 text-xs text-amber-300">
                    <span className="live-dot h-1.5 w-1.5 rounded-full bg-amber-400" />
                    Awaiting your decision
                  </div>
                )}
              </div>

              {error && (
                <div className={`mb-4 flex items-start gap-2 ${ui.error}`}>
                  <AlertTriangle size={13} className="mt-0.5 shrink-0" />
                  {error}
                </div>
              )}

              {mode === "idle" ? (
                <div className="space-y-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => saveReview("accept")}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-400/20 bg-emerald-400/[0.06] px-4 py-3 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-400/10 disabled:opacity-50"
                  >
                    <CheckCircle2 size={14} />
                    Agree: keep {finding.priority}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => setMode("modify")}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-4 py-3 text-xs font-semibold text-amber-300 transition hover:bg-amber-400/10 disabled:opacity-50"
                  >
                    <FileText size={14} />
                    Change the priority
                  </button>
                  <button
                    type="button"
                    disabled={busy || finding.status === "false_positive"}
                    onClick={() => setMode("reject")}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-4 py-3 text-xs font-semibold text-slate-400 transition hover:border-red-400/20 hover:text-red-300 disabled:opacity-50"
                  >
                    <XCircle size={14} />
                    Not a real vulnerability
                  </button>
                </div>
              ) : (
                <div className="animate-pop space-y-4">
                  {mode === "modify" && (
                    <div>
                      <div className={ui.label}>Your priority</div>
                      <div className="mt-2 grid grid-cols-3 gap-2">
                        {(["HIGH", "MEDIUM", "LOW"] as Priority[]).map((level) => (
                          <button
                            key={level}
                            type="button"
                            onClick={() => setChosen(level)}
                            className={`rounded-lg border py-2.5 text-xs font-bold tracking-wider transition ${
                              chosen === level ? CHOICE_STYLES[level] : "border-slate-800 text-slate-500 hover:text-slate-300"
                            }`}
                          >
                            {level}
                          </button>
                        ))}
                      </div>
                      {chosen === finding.priority && (
                        <p className="mt-2 text-[11px] text-slate-500">
                          That is ASTRA's priority. Pick a different one, or use Agree.
                        </p>
                      )}
                    </div>
                  )}

                  <label className="block space-y-2">
                    <span className={ui.label}>{mode === "modify" ? "Why?" : "Why is it not real?"}</span>
                    <textarea
                      value={notes}
                      onChange={(event) => setNotes(event.target.value)}
                      placeholder={
                        mode === "modify"
                          ? "e.g. Handles card payments; the compensating WAF rule is not in place..."
                          : "e.g. Installed version is not affected; the scanner matched on the banner only..."
                      }
                      rows={4}
                      autoFocus
                      className={`${ui.input} resize-none leading-5`}
                    />
                  </label>

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        setMode("idle");
                        setError(null);
                      }}
                      className={ui.buttonSecondary}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={busy || !notes.trim() || (mode === "modify" && chosen === finding.priority)}
                      onClick={() => saveReview(mode === "modify" ? "modify" : "reject")}
                      className={ui.buttonPrimary}
                    >
                      {busy ? "Saving…" : "Save"}
                    </button>
                  </div>
                </div>
              )}

              <div className="mt-4 flex items-start gap-2 text-xs leading-4 text-slate-600">
                <LockKeyhole size={12} className="mt-0.5 shrink-0" />
                Accepting or deferring the risk itself is done in Decision Lab, where ASTRA keeps re-checking it.
              </div>
            </div>
          </section>

          <section className={ui.panel}>
            <dl className="space-y-3 p-6 text-xs">
              {[
                ["Finding ID", finding.finding_id || UNKNOWN],
                ["Status", STATUS_LABELS[finding.status]],
                ["Source", finding.source_name ?? UNKNOWN],
                ["Scoring model", finding.model_version ?? "Pre-2.0"],
                ["Added", finding.created_at ? new Date(finding.created_at).toLocaleDateString() : UNKNOWN],
              ].map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-4">
                  <dt className="text-slate-500">{label}</dt>
                  <dd className="max-w-[200px] truncate font-mono text-slate-300" title={value}>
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

/** What the VAPT report itself said about the finding. */
function ReportEvidencePanel({ finding }: { finding: Finding }) {
  const report = finding.report;
  const related = report.related_cves.filter((item) => !item.primary);
  const hasContent =
    report.severity ||
    report.exploitation_demonstrated ||
    report.remediation ||
    report.proof_of_concept ||
    related.length ||
    report.ruled_out_cves.length ||
    finding.description;

  const fromReport = finding.source_name === "VAPT_REPORT";
  const manual = Boolean(report.entered_by);
  if (!(fromReport && hasContent) && !manual && !report.organisation) return null;

  const rows: [string, string][] = [];
  const day = (value: string | null) => (value ? new Date(value).toLocaleDateString() : null);
  if (report.certin)
    rows.push([
      "CERT-In (India)",
      [
        report.certin.code,
        report.certin.severity ? `${report.certin.severity.charAt(0)}${report.certin.severity.slice(1).toLowerCase()} severity` : null,
        report.certin.exploited ? "reports active exploitation" : null,
      ]
        .filter(Boolean)
        .join(" · "),
    ]);
  if (report.organisation) rows.push(["Organisation", report.organisation]);
  if (report.engagement) rows.push(["Engagement", report.engagement]);
  if (report.assessor) rows.push(["Testing firm", report.assessor]);
  if (report.test_date) rows.push(["Test date", report.test_date]);
  if (manual) rows.push(["Entered by", [report.entered_by, day(report.entered_at)].filter(Boolean).join(" · ")]);
  if (report.uploaded_by || report.uploaded_at)
    rows.push(["Last uploaded", [report.uploaded_by, day(report.uploaded_at)].filter(Boolean).join(" · ")]);
  if (report.first_uploaded_by && report.first_uploaded_by !== report.uploaded_by)
    rows.push(["First reported by", [report.first_uploaded_by, day(report.first_uploaded_at)].filter(Boolean).join(" · ")]);
  if (report.severity) rows.push(["Report severity", report.severity === "INFO" ? "Informational" : report.severity]);
  if (fromReport)
    rows.push([
      "Exploited during the test",
      report.exploitation_demonstrated
        ? report.source_tool
          ? `Yes, according to ${report.source_tool}`
          : "Yes, stated in the report"
        : "Not stated",
    ]);
  if (report.cvss_source === "computed from report vector") rows.push(["CVSS", "Computed from the report's CVSS vector"]);
  if (related.length)
    rows.push([
      "Other CVEs listed",
      related.map((item) => `${item.cve_id}${item.kev_listed ? " (KEV)" : ""}`).join(", "),
    ]);
  if (report.ruled_out_cves.length) rows.push(["CVEs the report rules out", report.ruled_out_cves.join(", ")]);
  if (report.source_tool)
    rows.push(["Imported from", [report.source_tool, report.tool_id].filter(Boolean).join(" · ")]);
  if (finding.source_document) rows.push(["Source document", finding.source_document]);

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <FileText size={13} />
          {fromReport ? "From the report" : "Source"}
        </div>
        <h2 className={ui.sectionTitle}>{fromReport ? "What the assessors reported" : "Where this finding came from"}</h2>
        <p className={ui.sectionDescription}>
          {fromReport
            ? "Extracted from the uploaded report and kept beside ASTRA's assessment, never in place of it."
            : "Entered by hand in ASTRA."}
        </p>
      </div>
      <div className="space-y-5 p-6">
        <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
          {rows.map(([label, value]) => (
            <div key={label} className="flex items-start justify-between gap-4 border-b border-slate-800/70 pb-2 text-xs">
              <span className="text-slate-500">{label}</span>
              <span className="text-right text-slate-300">{value}</span>
            </div>
          ))}
        </div>
        {finding.description && (
          <div>
            <div className={ui.label}>Description</div>
            <p className="mt-1.5 text-xs leading-5 text-slate-400">{finding.description}</p>
          </div>
        )}
        {report.proof_of_concept && (
          <div>
            <div className={ui.label}>Proof of concept</div>
            <p className="mt-1.5 text-xs leading-5 text-slate-400">{report.proof_of_concept}</p>
          </div>
        )}
        {report.remediation && (
          <div>
            <div className={ui.label}>Recommendation</div>
            <p className="mt-1.5 text-xs leading-5 text-slate-400">{report.remediation}</p>
          </div>
        )}
      </div>
    </section>
  );
}
