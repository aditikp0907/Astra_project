import type { Finding } from "../api/findings";
import { FACTOR_LABELS } from "../lib/format";

// eslint-disable-next-line react-refresh/only-export-components
export const FACTOR_COLORS: Record<string, { bar: string; dot: string }> = {
  technical_severity: { bar: "bg-violet-400", dot: "bg-violet-400" },
  exploitation_likelihood: { bar: "bg-red-400", dot: "bg-red-400" },
  exposure: { bar: "bg-amber-400", dot: "bg-amber-400" },
  business_impact: { bar: "bg-cyan-400", dot: "bg-cyan-400" },
};

/** Four coloured segments: how much each factor adds to the score. */
export default function FactorBar({ finding, height = "h-1.5" }: { finding: Finding; height?: string }) {
  if (!finding.factors.length) {
    return <div className={`${height} rounded-full bg-slate-800`} />;
  }
  return (
    <div className={`flex ${height} overflow-hidden rounded-full bg-slate-800`}>
      {finding.factors.map((factor) => (
        <div
          key={factor.name}
          className={`${FACTOR_COLORS[factor.name]?.bar ?? "bg-slate-500"} ${
            factor.source === "default" ? "opacity-35" : ""
          } border-r border-surface last:border-r-0`}
          style={{ width: `${factor.contribution}%` }}
          title={`${FACTOR_LABELS[factor.name] ?? factor.name}: ${factor.contribution.toFixed(1)} pts${
            factor.source === "default" ? " (default)" : ""
          }`}
        />
      ))}
    </div>
  );
}

