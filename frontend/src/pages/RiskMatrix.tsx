import React, { useMemo, useState } from "react";
import { AlertTriangle, BarChart3, Network, ShieldAlert, Workflow } from "lucide-react";
import type { Finding } from "../api/findings";
import PageContainer from "../components/PageContainer";
import RelationshipMap from "../components/RelationshipMap";

interface RiskMatrixProps {
  findings: Finding[];
  onInvestigate: (finding: Finding) => void;
}

interface PlotPoint {
  finding: Finding;
  x: number;
  y: number;
}

const clamp = (value: number, min: number, max: number) =>
  Math.min(Math.max(value, min), max);

const getPointColor = (finding: Finding) => {
  if (finding.priority === "HIGH") return "bg-red-400";
  if (finding.priority === "MEDIUM") return "bg-amber-400";
  return "bg-emerald-400";
};

const RiskMatrix: React.FC<RiskMatrixProps> = ({
  findings,
  onInvestigate,
}) => {
  const [actionError, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mapMode, setMapMode] = useState<"mindmap" | "flow">("mindmap");

  // Data errors are derived during render; setting state inside useMemo
  // can trigger render loops.
  const { validPoints, dataError } = useMemo<{
    validPoints: PlotPoint[];
    dataError: string | null;
  }>(() => {
    try {
      if (!Array.isArray(findings)) {
        return {
          validPoints: [],
          dataError: "Risk Matrix could not load the findings data.",
        };
      }

      const points = findings
        .filter((finding) => {
          const cvss = Number(finding.cvss_score);
          const astra = Number(finding.astra_score);

          return (
            Number.isFinite(cvss) &&
            Number.isFinite(astra) &&
            cvss >= 0 &&
            cvss <= 10 &&
            astra >= 0 &&
            astra <= 100
          );
        })
        .map((finding) => {
          const cvss = clamp(Number(finding.cvss_score), 0, 10);
          const astra = clamp(Number(finding.astra_score), 0, 100);

          return {
            finding,
            x: (cvss / 10) * 100,
            y: 100 - astra,
          };
        });

      return { validPoints: points, dataError: null };
    } catch (err) {
      console.error("Risk Matrix processing error:", err);
      return {
        validPoints: [],
        dataError: "Unable to process findings for the Risk Matrix.",
      };
    }
  }, [findings]);

  const error = actionError ?? dataError;

  const invalidCount = Math.max(findings.length - validPoints.length, 0);

  const highContextCount = validPoints.filter(
    (point) => point.finding.priority === "HIGH"
  ).length;

  const divergenceCount = validPoints.filter((point) => {
    const cvss = Number(point.finding.cvss_score);
    const astraEquivalent = Number(point.finding.astra_score) / 10;

    return Math.abs(astraEquivalent - cvss) >= 2;
  }).length;

  const handleInvestigate = (finding: Finding) => {
    try {
      if (!finding) {
        setError("The selected finding is unavailable.");
        return;
      }

      setError(null);
      onInvestigate(finding);
    } catch (err) {
      console.error("Risk Matrix investigation error:", err);
      setError("Unable to open the selected finding.");
    }
  };

  return (
    <PageContainer
      eyebrow="Risk matrix"
      icon={<BarChart3 size={13} />}
      title="Security Analysis"
      description="Compare technical severity with ASTRA's contextual priority. CVSS is never modified."
    >
      <div className="space-y-6">
        {error && (
          <div className="flex items-start gap-3 rounded-xl border border-red-400/20 bg-red-400/[0.04] p-4">
            <AlertTriangle size={16} className="mt-0.5 shrink-0 text-red-400" />
            <div>
              <div className="text-sm font-medium text-red-300">
                Risk Matrix error
              </div>
              <div className="mt-1 text-xs text-slate-500">{error}</div>
            </div>
          </div>
        )}

        <section className="grid gap-4 md:grid-cols-3">
          {[
            ["Findings plotted", validPoints.length, "Findings with CVSS and ASTRA scores", "text-white"],
            ["High contextual risk", highContextCount, "Findings ASTRA rates HIGH", "text-red-300"],
            ["Significant divergence", divergenceCount, "ASTRA and CVSS differ by 2+ points", "text-amber-300"],
          ].map(([label, value, detail, color]) => (
            <div
              key={String(label)}
              className="rounded-xl border border-slate-800 bg-surface p-5"
            >
              <span className="text-[10.5px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                {label}
              </span>
              <div className={`mt-4 text-3xl font-semibold tracking-tight ${color}`}>
                {value}
              </div>
              <div className="mt-2 text-xs text-slate-600">{detail}</div>
            </div>
          ))}
        </section>

        {invalidCount > 0 && (
          <div className="flex items-center gap-3 rounded-xl border border-amber-400/10 bg-amber-400/[0.025] px-4 py-3 text-xs text-amber-200/80">
            <ShieldAlert size={14} className="shrink-0 text-amber-300" />
            {invalidCount} finding(s) could not be plotted because CVSS or
            ASTRA score data is missing or outside the valid range.
          </div>
        )}

        <section className="rounded-xl border border-slate-800 bg-surface">
          <div className="border-b border-slate-800 px-6 py-5">
            <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
              <BarChart3 size={13} />
              Prioritisation comparison
            </div>
            <h2 className="mt-2 text-lg font-medium text-white">
              Technical severity vs contextual priority
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Findings above the midline receive more attention from ASTRA
              than their CVSS score alone suggests.
            </p>
          </div>

          <div className="p-6">
            <div className="flex gap-3">
              <div className="flex w-6 flex-col items-center justify-between py-1 text-[10.5px] text-slate-600">
                <span>100</span>
                <span className="-rotate-90 whitespace-nowrap uppercase tracking-[0.16em]">
                  ASTRA score
                </span>
                <span>0</span>
              </div>

              <div className="min-w-0 flex-1">
                <div className="relative aspect-[16/8] overflow-hidden rounded-lg border border-slate-800 bg-inset">
                  <div className="absolute inset-x-0 top-0 h-1/2 bg-red-400/[0.03]" />
                  <div className="absolute inset-0 bg-[linear-gradient(to_right,rgba(148,163,184,0.07)_1px,transparent_1px),linear-gradient(to_bottom,rgba(148,163,184,0.07)_1px,transparent_1px)] bg-[size:10%_10%]" />
                  <div className="absolute bottom-0 left-1/2 top-0 border-l border-dashed border-slate-700" />
                  <div className="absolute left-0 right-0 top-1/2 border-t border-dashed border-slate-700" />

                  <div className="absolute left-3 top-3 text-[10.5px] font-semibold uppercase tracking-[0.16em] text-red-300/70">
                    Higher contextual priority
                  </div>
                  <div className="absolute bottom-3 right-3 text-[10.5px] font-semibold uppercase tracking-[0.16em] text-emerald-300/70">
                    Lower contextual priority
                  </div>

                  {/* Inset so points at CVSS 0/10 or ASTRA 0/100 are not clipped. */}
                  <div className="absolute inset-4">
                    {validPoints.map((point) => {
                      const isSelected =
                        selectedId === point.finding.finding_id;

                      return (
                        <button
                          key={point.finding.finding_id ?? `${point.x}-${point.y}`}
                          type="button"
                          title={`${point.finding.title ?? "Finding"} · CVSS ${point.finding.cvss_score} · ASTRA ${point.finding.astra_score}`}
                          onClick={() => {
                            setSelectedId(point.finding.finding_id ?? null);
                            handleInvestigate(point.finding);
                          }}
                          className={`absolute h-3.5 w-3.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-inset transition hover:scale-150 ${getPointColor(
                            point.finding
                          )} ${isSelected ? "ring-4 ring-cyan-400/40" : ""}`}
                          style={{
                            left: `${point.x}%`,
                            top: `${point.y}%`,
                          }}
                        />
                      );
                    })}
                  </div>
                </div>

                <div className="mt-2 flex justify-between text-[10.5px] text-slate-600">
                  <span>0</span>
                  <span className="uppercase tracking-[0.16em]">
                    CVSS technical severity
                  </span>
                  <span>10</span>
                </div>
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-5 border-t border-slate-800 pt-4 text-[11px] text-slate-500">
              <span className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-red-400" />
                HIGH
              </span>
              <span className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-amber-400" />
                MEDIUM
              </span>
              <span className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
                LOW
              </span>
              <span className="text-slate-600">
                Select a point to open its investigation.
              </span>
            </div>
            {findings.length > validPoints.length && (
              <p className="mt-3 text-[11px] text-slate-500">
                {findings.length - validPoints.length} finding
                {findings.length - validPoints.length === 1 ? " has" : "s have"} no CVSS score (typical for
                web-application findings) and {findings.length - validPoints.length === 1 ? "is" : "are"} not
                plotted here; they appear in the relationship map below.
              </p>
            )}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-surface">
          <div className="flex flex-col gap-3 border-b border-slate-800 px-6 py-5 md:flex-row md:items-end md:justify-between">
            <div>
              <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80">
                <Network size={13} />
                Relationships
              </div>
              <h2 className="mt-2 text-lg font-medium text-white">How the findings connect</h2>
              <p className="mt-1 max-w-2xl text-xs leading-5 text-slate-500">
                Assets, their findings, shared weaknesses and threat evidence. Findings that share a CWE or CVE
                usually share a root cause, so one fix can close several. Hover to trace, click a finding to open it.
              </p>
            </div>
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
                  className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-[11px] font-semibold transition ${
                    mapMode === mode ? "bg-surface text-cyan-300 shadow-sm" : "text-slate-500 hover:text-slate-200"
                  }`}
                >
                  <Icon size={12} />
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="p-4 sm:p-6">
            <RelationshipMap
              findings={findings}
              mode={mapMode}
              onOpen={(id) => {
                const finding = findings.find((item) => item.finding_id === id);
                if (finding) onInvestigate(finding);
              }}
            />
          </div>
        </section>
      </div>
    </PageContainer>
  );
};

export default RiskMatrix;
