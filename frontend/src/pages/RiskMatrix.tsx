import React, { useMemo, useState } from "react";
import { AlertTriangle, BarChart3, ShieldAlert } from "lucide-react";
import type { Finding } from "../api/findings";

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
  if (finding.priority === "HIGH") return "bg-red-500";
  if (finding.priority === "MEDIUM") return "bg-amber-400";
  return "bg-emerald-400";
};

const RiskMatrix: React.FC<RiskMatrixProps> = ({
  findings,
  onInvestigate,
}) => {
  const [actionError, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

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
    (point) => point.finding.astra_score >= 70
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
    <div className="space-y-6">
      <div>
        <div className="flex items-center gap-3">
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-2.5">
            <BarChart3 className="h-5 w-5 text-cyan-400" />
          </div>

          <div>
            <h1 className="text-2xl font-semibold text-white">
              Risk Matrix
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Compare technical severity with contextual ASTRA risk.
            </p>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <div>
            <p className="font-medium text-red-300">
              Risk Matrix error
            </p>
            <p className="mt-1 text-sm text-red-200/80">
              {error}
            </p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500">
            Findings plotted
          </p>
          <p className="mt-2 text-2xl font-semibold text-white">
            {validPoints.length}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500">
            High contextual risk
          </p>
          <p className="mt-2 text-2xl font-semibold text-red-400">
            {highContextCount}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500">
            Significant divergence
          </p>
          <p className="mt-2 text-2xl font-semibold text-amber-400">
            {divergenceCount}
          </p>
        </div>
      </div>

      {invalidCount > 0 && (
        <div className="flex items-center gap-3 rounded-xl border border-amber-500/20 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          {invalidCount} finding(s) could not be plotted because CVSS or
          ASTRA score data is missing or outside the valid range.
        </div>
      )}

      <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
        <div className="mb-5">
          <h2 className="text-base font-semibold text-white">
            Technical Severity vs Contextual Risk
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            CVSS remains unchanged. ASTRA is plotted separately to show how
            contextual factors can alter prioritisation.
          </p>
        </div>

        <div className="relative mx-auto aspect-[16/10] max-w-5xl overflow-hidden rounded-xl border border-slate-700 bg-slate-900">
          <div className="absolute inset-0 bg-[linear-gradient(to_right,rgba(148,163,184,0.12)_1px,transparent_1px),linear-gradient(to_bottom,rgba(148,163,184,0.12)_1px,transparent_1px)] bg-[size:10%_10%]" />

          <div className="absolute inset-x-0 bottom-0 h-1/2 bg-emerald-500/[0.03]" />
          <div className="absolute inset-x-0 top-0 h-1/2 bg-red-500/[0.04]" />

          <div className="absolute left-1/2 top-0 bottom-0 border-l border-dashed border-slate-600" />
          <div className="absolute left-0 right-0 top-1/2 border-t border-dashed border-slate-600" />

          <div className="absolute left-3 top-3 text-xs font-medium text-red-300">
            HIGH CONTEXTUAL RISK
          </div>

          <div className="absolute bottom-3 right-3 text-xs font-medium text-emerald-300">
            LOWER CONTEXTUAL RISK
          </div>

          {validPoints.map((point) => {
            const isSelected =
              selectedId === point.finding.finding_id;

            return (
              <button
                key={point.finding.finding_id ?? `${point.x}-${point.y}`}
                type="button"
                title={`${point.finding.title ?? "Finding"} — CVSS ${point.finding.cvss_score}, ASTRA ${point.finding.astra_score}`}
                onClick={() => {
                  setSelectedId(point.finding.finding_id ?? null);
                  handleInvestigate(point.finding);
                }}
                className={`absolute h-4 w-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white shadow-lg transition hover:scale-150 ${getPointColor(
                  point.finding
                )} ${
                  isSelected ? "ring-4 ring-cyan-400/40" : ""
                }`}
                style={{
                  left: `${point.x}%`,
                  top: `${point.y}%`,
                }}
              />
            );
          })}

          <div className="absolute bottom-2 left-1/2 -translate-x-1/2 text-xs font-medium text-slate-300">
            CVSS Technical Severity →
          </div>

          <div className="absolute left-2 top-1/2 -translate-y-1/2 -rotate-90 text-xs font-medium text-slate-300">
            ASTRA Contextual Risk →
          </div>

          <div className="absolute bottom-3 left-3 text-[10px] text-slate-500">
            0
          </div>

          <div className="absolute bottom-3 right-3 text-[10px] text-slate-500">
            10
          </div>

          <div className="absolute left-3 top-1/2 -translate-y-1/2 text-[10px] text-slate-500">
            50
          </div>

          <div className="absolute left-3 top-3 text-[10px] text-slate-500">
            100
          </div>
        </div>

        <div className="mt-5 flex flex-wrap gap-5 text-xs text-slate-400">
          <div className="flex items-center gap-2">
            <span className="h-3 w-3 rounded-full bg-red-500" />
            HIGH
          </div>

          <div className="flex items-center gap-2">
            <span className="h-3 w-3 rounded-full bg-amber-400" />
            MEDIUM
          </div>

          <div className="flex items-center gap-2">
            <span className="h-3 w-3 rounded-full bg-emerald-400" />
            LOW
          </div>

          <span className="text-slate-500">
            Click a finding to investigate it.
          </span>
        </div>
      </div>
    </div>
  );
};

export default RiskMatrix;
