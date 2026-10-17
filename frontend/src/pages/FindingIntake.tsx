import { useState } from "react";
import { FileText, PenLine, PlusCircle } from "lucide-react";
import PageContainer from "../components/PageContainer";
import ManualFinding from "./ManualFinding";
import VAPTUpload from "./VAPTUpload";

interface FindingIntakeProps {
  onInvestigate: () => void;
}

const MODES = [
  { id: "manual", label: "Manual finding", icon: PenLine },
  { id: "vapt", label: "VAPT report", icon: FileText },
] as const;

export default function FindingIntake({ onInvestigate }: FindingIntakeProps) {
  const [mode, setMode] = useState<"manual" | "vapt">("manual");

  return (
    <PageContainer
      eyebrow="Assessment intake"
      icon={<PlusCircle size={13} />}
      title="Add Finding"
      description={
        mode === "manual"
          ? "Provide vulnerability and asset context for an ASTRA assessment."
          : "Upload a VAPT report. ASTRA extracts findings, enriches available intelligence and calculates contextual priority."
      }
      actions={
        <div className="flex rounded-lg border border-slate-800 bg-[#0a1019] p-1">
          {MODES.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setMode(id)}
              className={`flex items-center gap-2 rounded-md px-4 py-2 text-[11px] font-semibold uppercase tracking-[0.14em] transition ${
                mode === id
                  ? "border border-cyan-400/20 bg-cyan-400/[0.07] text-cyan-300"
                  : "border border-transparent text-slate-500 hover:text-slate-200"
              }`}
            >
              <Icon size={13} />
              {label}
            </button>
          ))}
        </div>
      }
    >
      {mode === "manual" ? (
        <ManualFinding onInvestigate={onInvestigate} />
      ) : (
        <VAPTUpload onInvestigate={onInvestigate} />
      )}
    </PageContainer>
  );
}
