import { useState } from "react";
import {
  Download,
  FileText,
  Printer,
  ShieldCheck,
} from "lucide-react";
import type { Finding } from "../api/findings";

interface ReportsProps {
  findings: Finding[];
}

function priorityClass(priority: Finding["priority"]) {
  if (priority === "HIGH") {
    return "border-red-400/20 bg-red-400/10 text-red-300";
  }

  if (priority === "MEDIUM") {
    return "border-amber-400/20 bg-amber-400/10 text-amber-300";
  }

  return "border-emerald-400/20 bg-emerald-400/10 text-emerald-300";
}

export default function Reports({ findings }: ReportsProps) {
  const [selectedId, setSelectedId] = useState(
    findings[0]?.finding_id ?? "",
  );

  const selectedFinding =
    findings.find(
      (finding) => finding.finding_id === selectedId,
    ) ?? findings[0] ?? null;

  const highCount = findings.filter(
    (finding) => finding.priority === "HIGH",
  ).length;

  const mediumCount = findings.filter(
    (finding) => finding.priority === "MEDIUM",
  ).length;

  const lowCount = findings.filter(
    (finding) => finding.priority === "LOW",
  ).length;

  const reviewedCount = findings.filter(
    (finding) => finding.review_status === "reviewed",
  ).length;

  const reportDate = new Date().toLocaleString();

  function printReport() {
    window.print();
  }

  function downloadReport() {
    if (!selectedFinding) return;

    const report = [
      "ASTRA SECURITY ASSESSMENT REPORT",
      "Adaptive Security Threat Reasoning and Assessment",
      "",
      `Generated: ${reportDate}`,
      "",
      "ASSESSMENT",
      `Finding ID: ${selectedFinding.finding_id ?? "N/A"}`,
      `Title: ${selectedFinding.title ?? "Untitled finding"}`,
      `CVE: ${selectedFinding.cve_id ?? "N/A"}`,
      `CWE: ${selectedFinding.cwe_id ?? "N/A"}`,
      `CVSS: ${selectedFinding.cvss_score ?? "N/A"}`,
      `ASTRA Score: ${selectedFinding.astra_score}`,
      `Priority: ${selectedFinding.priority}`,
      `Confidence: ${selectedFinding.confidence}%`,
      "",
      "ASSET CONTEXT",
      `Asset: ${selectedFinding.asset_name}`,
      `IP: ${selectedFinding.asset_ip ?? "N/A"}`,
      `Internet-facing: ${
        selectedFinding.internet_facing ? "Yes" : "No"
      }`,
      `Asset criticality: ${selectedFinding.asset_criticality}`,
      `Data sensitivity: ${selectedFinding.data_sensitivity}`,
      "",
      "THREAT EVIDENCE",
      `EPSS: ${selectedFinding.epss_score ?? "N/A"}`,
      `CISA KEV: ${
        selectedFinding.kev_listed ? "Listed" : "Not listed"
      }`,
      `CTI: ${
        selectedFinding.cti_available ? "Available" : "Unavailable"
      }`,
      "",
      "ASTRA REASONING",
      ...(selectedFinding.reasons.length > 0
        ? selectedFinding.reasons.map(
            (reason) => `- ${reason}`,
          )
        : ["- No reasoning factors recorded."]),
      "",
      "ANALYST REVIEW",
      `Status: ${selectedFinding.review_status}`,
      `Decision: ${
        selectedFinding.analyst_decision ?? "Not recorded"
      }`,
      `Notes: ${
        selectedFinding.analyst_notes ?? "None"
      }`,
      "",
      "Authoritative CVSS values are not modified by ASTRA.",
    ].join("\n");

    const blob = new Blob([report], {
      type: "text/plain;charset=utf-8",
    });

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;
    anchor.download =
      `ASTRA-Report-${selectedFinding.finding_id ?? "assessment"}.txt`;

    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();

    URL.revokeObjectURL(url);
  }

  return (
    <div className="min-h-full bg-[#050910] px-6 py-6 text-slate-200">
      <div className="mx-auto max-w-7xl">

        <div className="mb-6 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between print:hidden">
          <div>
            <div className="mb-2 flex items-center gap-2">
              <FileText
                size={18}
                className="text-cyan-400"
              />

              <span className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-400">
                Reporting
              </span>
            </div>

            <h1 className="text-2xl font-semibold tracking-tight text-white">
              Reports
            </h1>

            <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-500">
              Generate documented ASTRA assessments from
              processed findings. Reports summarize evidence,
              context, reasoning, priority and analyst review.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              type="button"
              onClick={downloadReport}
              disabled={!selectedFinding}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0a1019] px-4 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download size={14} />
              Export TXT
            </button>

            <button
              type="button"
              onClick={printReport}
              disabled={!selectedFinding}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Printer size={14} />
              Print / Save PDF
            </button>
          </div>
        </div>

        <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-5 print:hidden">

          <div className="rounded-xl border border-slate-800 bg-[#070d15] p-4">
            <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
              Findings
            </div>
            <div className="mt-2 text-2xl font-semibold text-white">
              {findings.length}
            </div>
          </div>

          <div className="rounded-xl border border-red-400/10 bg-[#070d15] p-4">
            <div className="text-[9px] uppercase tracking-[0.16em] text-red-400/70">
              High
            </div>
            <div className="mt-2 text-2xl font-semibold text-red-300">
              {highCount}
            </div>
          </div>

          <div className="rounded-xl border border-amber-400/10 bg-[#070d15] p-4">
            <div className="text-[9px] uppercase tracking-[0.16em] text-amber-400/70">
              Medium
            </div>
            <div className="mt-2 text-2xl font-semibold text-amber-300">
              {mediumCount}
            </div>
          </div>

          <div className="rounded-xl border border-emerald-400/10 bg-[#070d15] p-4">
            <div className="text-[9px] uppercase tracking-[0.16em] text-emerald-400/70">
              Low
            </div>
            <div className="mt-2 text-2xl font-semibold text-emerald-300">
              {lowCount}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#070d15] p-4">
            <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
              Reviewed
            </div>
            <div className="mt-2 text-2xl font-semibold text-white">
              {reviewedCount}/{findings.length}
            </div>
          </div>

        </section>

        <div className="grid gap-6 lg:grid-cols-[300px_1fr]">

          <section className="rounded-xl border border-slate-800 bg-[#070d15] print:hidden">

            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-white">
                Assessment Reports
              </h2>

              <p className="mt-1 text-xs text-slate-600">
                Select a finding to generate its report.
              </p>
            </div>

            <div className="max-h-[600px] overflow-auto p-2">

              {findings.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-600">
                  No findings available.
                </div>
              ) : (
                findings.map((finding) => (
                  <button
                    key={finding.finding_id}
                    type="button"
                    onClick={() =>
                      setSelectedId(
                        finding.finding_id ?? "",
                      )
                    }
                    className={`mb-1 w-full rounded-lg p-3 text-left transition ${
                      selectedFinding?.finding_id ===
                      finding.finding_id
                        ? "bg-cyan-400/10 ring-1 ring-cyan-400/20"
                        : "hover:bg-white/[0.025]"
                    }`}
                  >
                    <div className="truncate text-xs font-medium text-slate-200">
                      {finding.title ||
                        finding.finding_id ||
                        "Untitled finding"}
                    </div>

                    <div className="mt-1 flex items-center justify-between gap-2">
                      <span className="truncate text-[10px] text-slate-600">
                        {finding.cve_id ||
                          finding.finding_id}
                      </span>

                      <span
                        className={`rounded border px-1.5 py-0.5 text-[8px] font-semibold ${priorityClass(
                          finding.priority,
                        )}`}
                      >
                        {finding.priority}
                      </span>
                    </div>
                  </button>
                ))
              )}

            </div>
          </section>

          <section className="rounded-xl border border-slate-800 bg-[#070d15]">

            {!selectedFinding ? (
              <div className="p-12 text-center">
                <FileText
                  size={24}
                  className="mx-auto mb-3 text-slate-700"
                />

                <p className="text-sm text-slate-500">
                  Select a finding to generate an assessment report.
                </p>
              </div>
            ) : (
              <div className="p-6">

                <div className="mb-8 border-b border-slate-800 pb-6">

                  <div className="flex items-start justify-between gap-4">

                    <div>
                      <div className="mb-2 text-[9px] font-semibold uppercase tracking-[0.2em] text-cyan-400">
                        ASTRA Security Assessment Report
                      </div>

                      <h2 className="text-xl font-semibold text-white">
                        {selectedFinding.title ||
                          selectedFinding.finding_id ||
                          "Untitled finding"}
                      </h2>

                      <div className="mt-2 text-xs text-slate-600">
                        {selectedFinding.finding_id}

                        {selectedFinding.cve_id
                          ? ` · ${selectedFinding.cve_id}`
                          : ""}
                      </div>
                    </div>

                    <div
                      className={`rounded-lg border px-3 py-2 text-center ${priorityClass(
                        selectedFinding.priority,
                      )}`}
                    >
                      <div className="text-[8px] uppercase tracking-[0.15em]">
                        Priority
                      </div>

                      <div className="mt-1 text-sm font-bold">
                        {selectedFinding.priority}
                      </div>
                    </div>

                  </div>

                  <div className="mt-4 text-[10px] text-slate-600">
                    Generated {reportDate}
                  </div>

                </div>

                <div className="mb-8 grid gap-3 sm:grid-cols-3">

                  <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      ASTRA Score
                    </div>

                    <div className="mt-2 text-2xl font-semibold text-white">
                      {selectedFinding.astra_score}
                      <span className="ml-1 text-xs text-slate-600">
                        /100
                      </span>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      Confidence
                    </div>

                    <div className="mt-2 text-2xl font-semibold text-white">
                      {selectedFinding.confidence}%
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-[#080e16] p-4">
                    <div className="text-[9px] uppercase tracking-[0.16em] text-slate-600">
                      CVSS
                    </div>

                    <div className="mt-2 text-2xl font-semibold text-white">
                      {selectedFinding.cvss_score ?? "N/A"}
                    </div>
                  </div>

                </div>

                <div className="grid gap-8 md:grid-cols-2">

                  <div>
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                      Vulnerability
                    </h3>

                    <div className="space-y-2 text-sm">

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          CVE
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.cve_id ?? "N/A"}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          CWE
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.cwe_id ?? "N/A"}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          CVSS
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.cvss_score ?? "N/A"}
                        </span>
                      </div>

                    </div>
                  </div>

                  <div>
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                      Asset Context
                    </h3>

                    <div className="space-y-2 text-sm">

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Asset
                        </span>
                        <span className="text-right text-slate-300">
                          {selectedFinding.asset_name}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          IP
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.asset_ip ?? "N/A"}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Internet-facing
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.internet_facing
                            ? "Yes"
                            : "No"}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Criticality
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.asset_criticality}
                        </span>
                      </div>

                      <div className="flex justify-between gap-4 border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Data sensitivity
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.data_sensitivity}
                        </span>
                      </div>

                    </div>
                  </div>

                  <div>
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                      Threat Evidence
                    </h3>

                    <div className="space-y-2 text-sm">

                      <div className="flex justify-between border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          EPSS
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.epss_score ?? "N/A"}
                        </span>
                      </div>

                      <div className="flex justify-between border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          CISA KEV
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.kev_listed
                            ? "Listed"
                            : "Not listed"}
                        </span>
                      </div>

                      <div className="flex justify-between border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          CTI
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.cti_available
                            ? "Available"
                            : "Unavailable"}
                        </span>
                      </div>

                    </div>
                  </div>

                  <div>
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                      Analyst Review
                    </h3>

                    <div className="space-y-2 text-sm">

                      <div className="flex justify-between border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Status
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.review_status}
                        </span>
                      </div>

                      <div className="flex justify-between border-b border-slate-800/60 py-2">
                        <span className="text-slate-600">
                          Decision
                        </span>
                        <span className="text-slate-300">
                          {selectedFinding.analyst_decision ??
                            "Not recorded"}
                        </span>
                      </div>

                      <div className="border-b border-slate-800/60 py-2">
                        <div className="text-slate-600">
                          Notes
                        </div>

                        <div className="mt-1 text-slate-300">
                          {selectedFinding.analyst_notes ||
                            "No analyst notes."}
                        </div>
                      </div>

                    </div>
                  </div>

                </div>

                <div className="mt-8">

                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">
                    ASTRA Reasoning
                  </h3>

                  <div className="rounded-xl border border-cyan-400/10 bg-cyan-400/[0.025] p-5">

                    {selectedFinding.reasons.length > 0 ? (
                      <ul className="space-y-3">
                        {selectedFinding.reasons.map(
                          (reason, index) => (
                            <li
                              key={`${reason}-${index}`}
                              className="flex gap-3 text-sm leading-6 text-slate-300"
                            >
                              <ShieldCheck
                                size={15}
                                className="mt-1 shrink-0 text-cyan-400"
                              />

                              <span>{reason}</span>
                            </li>
                          ),
                        )}
                      </ul>
                    ) : (
                      <p className="text-sm text-slate-600">
                        No reasoning factors recorded.
                      </p>
                    )}

                  </div>
                </div>

                <div className="mt-8 border-t border-slate-800 pt-5 text-[10px] leading-5 text-slate-600">
                  ASTRA reports document assessment evidence and
                  reasoning. Authoritative CVSS values remain
                  unchanged.
                </div>

              </div>
            )}

          </section>

        </div>

        <div className="mt-6 text-center text-[9px] uppercase tracking-[0.18em] text-slate-700 print:hidden">
          ASTRA v0.2.0 · Assessment reporting layer
        </div>

      </div>
    </div>
  );
}
