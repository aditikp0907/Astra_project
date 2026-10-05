import { useState } from "react";
import { FileText, PenLine } from "lucide-react";
import ManualFinding from "./ManualFinding";
import VAPTUpload from "./VAPTUpload";

interface FindingIntakeProps {
  onInvestigate: () => void;
}

export default function FindingIntake({ onInvestigate }: FindingIntakeProps) {
  const [mode, setMode] = useState<"manual" | "vapt">("manual");

  return (
    <div className="min-h-full bg-slate-950 p-6 text-white">
      <div className="mx-auto max-w-6xl">
        <div className="mb-6">
          <h1 className="text-2xl font-semibold">Add Finding</h1>
          <p className="mt-1 text-sm text-slate-400">
            Add a vulnerability manually or upload a VAPT report for ASTRA analysis.
          </p>
        </div>

        <div className="mb-6 flex gap-3">
          <button
            type="button"
            onClick={() => setMode("manual")}
            className={`flex items-center gap-2 rounded-lg px-5 py-3 text-sm font-medium transition ${
              mode === "manual"
                ? "bg-indigo-600 text-white"
                : "bg-slate-800 text-slate-300 hover:bg-slate-700"
            }`}
          >
            <PenLine size={18} />
            Manual Finding
          </button>

          <button
            type="button"
            onClick={() => setMode("vapt")}
            className={`flex items-center gap-2 rounded-lg px-5 py-3 text-sm font-medium transition ${
              mode === "vapt"
                ? "bg-indigo-600 text-white"
                : "bg-slate-800 text-slate-300 hover:bg-slate-700"
            }`}
          >
            <FileText size={18} />
            VAPT Report
          </button>
        </div>

        {mode === "manual" ? (
          <ManualFinding onInvestigate={onInvestigate} />
        ) : (
          <VAPTUpload onInvestigate={onInvestigate} />
        )}
      </div>
    </div>
  );
}
