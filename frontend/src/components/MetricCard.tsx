import type { ReactNode } from "react";

interface MetricCardProps {
  label: string;
  value: string | number;
  description?: string;
  icon?: ReactNode;
  accent?: "blue" | "red" | "amber" | "emerald" | "violet";
}

export default function MetricCard({
  label,
  value,
  description,
  icon,
  accent = "blue",
}: MetricCardProps) {
  const accents = {
    blue: "text-blue-400 bg-blue-500/10 border-blue-500/20",
    red: "text-red-400 bg-red-500/10 border-red-500/20",
    amber: "text-amber-400 bg-amber-500/10 border-amber-500/20",
    emerald: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    violet: "text-violet-400 bg-violet-500/10 border-violet-500/20",
  };

  return (
    <div className="premium-panel group p-5 transition-all duration-200 hover:-translate-y-0.5 hover:border-slate-700">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            {label}
          </p>

          <p className="mt-3 text-3xl font-semibold tracking-tight text-slate-100">
            {value}
          </p>

          {description && (
            <p className="mt-1 text-xs text-slate-500">
              {description}
            </p>
          )}
        </div>

        {icon && (
          <div
            className={`flex h-10 w-10 items-center justify-center rounded-xl border ${accents[accent]}`}
          >
            {icon}
          </div>
        )}
      </div>
    </div>
  );
}
