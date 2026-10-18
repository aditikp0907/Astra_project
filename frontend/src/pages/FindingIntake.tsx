import { useState } from "react";
import { FileText, PenLine, PlusCircle } from "lucide-react";
import PageContainer from "../components/PageContainer";
import ManualFinding from "./ManualFinding";
import VAPTUpload from "./VAPTUpload";

interface FindingIntakeProps {
  /** Opens the findings list, or one finding when its ID is given. */
  onInvestigate: (findingId?: string) => void;
  onDataChanged?: () => void;
  onOpenReports?: () => void;
  onOpenJourney?: () => void;
}

const MODES = [
  { id: "vapt", label: "VAPT report", icon: FileText },
  { id: "manual", label: "Manual finding", icon: PenLine },
] as const;

export default function FindingIntake({ onInvestigate, onDataChanged, onOpenReports, onOpenJourney }: FindingIntakeProps) {
  // Most findings arrive in reports, so the report upload is the default.
  const [mode, setMode] = useState<"manual" | "vapt">("vapt");

  return (
    <PageContainer
      eyebrow="Assessment intake"
      icon={<PlusCircle size={13} />}
      title="Add Findings"
      description={
        mode === "manual"
          ? "Provide vulnerability and asset context for an ASTRA assessment."
          : "Upload a VAPT report (typed or scanned PDF). ASTRA reads it, separates the individual findings, enriches them with CVSS, EPSS and CISA KEV, and prioritises each one."
      }
      actions={
        <div className="flex rounded-lg border border-slate-800 bg-surface p-1">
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
        <ManualFinding onInvestigate={(finding) => onInvestigate(finding.finding_id)} />
      ) : (
        <VAPTUpload
          onInvestigate={() => onInvestigate()}
          onDataChanged={onDataChanged}
          onOpenReports={onOpenReports}
          onOpenJourney={onOpenJourney}
        />
      )}
    </PageContainer>
  );
}
