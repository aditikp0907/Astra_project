import { useMemo, useState } from "react";
import { Building2, History, ScanText } from "lucide-react";

import { getUploads } from "../api/uploads";
import type { UploadRecord } from "../api/uploads";
import { useAsyncData } from "../hooks/useAsyncData";
import { ui } from "./ui";

/**
 * The upload register: every report brought into ASTRA, who uploaded it,
 * for which organisation and engagement, and what it produced.
 */
export default function UploadHistory({ refreshKey = 0 }: { refreshKey?: number }) {
  const { data, error, loading } = useAsyncData(
    (signal) => getUploads(undefined, signal),
    [refreshKey],
    "Upload history is unavailable",
  );
  const [organisation, setOrganisation] = useState("");

  const uploads = useMemo(() => data?.uploads ?? [], [data]);
  const organisations = useMemo(
    () => [...new Set(uploads.map((item) => item.organisation).filter(Boolean))] as string[],
    [uploads],
  );
  const shown = organisation
    ? uploads.filter((item) => item.organisation === organisation)
    : uploads;

  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-col gap-3 md:flex-row md:items-end md:justify-between`}>
        <div>
          <div className={ui.eyebrow}>
            <History size={13} />
            Upload register
          </div>
          <h2 className={ui.sectionTitle}>Who uploaded what, for whom</h2>
          <p className={ui.sectionDescription}>
            Every report brought into ASTRA with its organisation, engagement and uploader. Names are as entered; the
            audit log also records each request's origin.
          </p>
        </div>
        {organisations.length > 1 && (
          <label className="flex h-10 items-center gap-2 rounded-lg border border-slate-800 bg-field px-3 text-xs text-slate-500">
            <Building2 size={14} />
            <select
              value={organisation}
              onChange={(event) => setOrganisation(event.target.value)}
              className="bg-transparent text-slate-300 outline-none"
              aria-label="Filter by organisation"
            >
              <option value="">All organisations</option>
              {organisations.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {error ? (
        <div className="p-6 text-xs text-red-300">{error}</div>
      ) : loading && !data ? (
        <div className="p-6 text-xs text-slate-500">Loading…</div>
      ) : shown.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-500">No reports uploaded yet.</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-inset text-left text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                <th className="px-5 py-2.5">Uploaded</th>
                <th className="px-3 py-2.5">Organisation</th>
                <th className="px-3 py-2.5">Engagement</th>
                <th className="px-3 py-2.5">Report</th>
                <th className="px-3 py-2.5">Uploaded by</th>
                <th className="px-3 py-2.5 text-right">Findings</th>
                <th className="px-5 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((item) => (
                <Row key={item.document_id} item={item} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Row({ item }: { item: UploadRecord }) {
  const when = new Date(item.uploaded_at);
  return (
    <tr className="border-b border-slate-800/70 last:border-0">
      <td className="px-5 py-3 text-slate-400">
        <div>{when.toLocaleDateString()}</div>
        <div className="text-[10.5px] text-slate-600">{when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</div>
      </td>
      <td className="px-3 py-3 font-medium text-slate-200">{item.organisation ?? <Missing />}</td>
      <td className="px-3 py-3 text-slate-400">
        <div>{item.engagement ?? <Missing />}</div>
        {(item.assessor || item.test_date) && (
          <div className="text-[10.5px] text-slate-600">
            {[item.assessor, item.test_date ? `tested ${item.test_date}` : null].filter(Boolean).join(" · ")}
          </div>
        )}
      </td>
      <td className="max-w-[220px] px-3 py-3 text-slate-400">
        <div className="truncate" title={item.filename}>
          {item.filename}
        </div>
        <div className="flex items-center gap-1 text-[10.5px] text-slate-600">
          {item.page_count ? `${item.page_count} pages` : ""}
          {item.ocr_pages ? (
            <>
              <ScanText size={10} /> {item.ocr_pages} OCR
            </>
          ) : null}
        </div>
      </td>
      <td className="px-3 py-3 text-slate-300">{item.uploaded_by ?? <Missing />}</td>
      <td className="px-3 py-3 text-right font-mono text-slate-200">
        {item.findings_found ?? "—"}
        {item.findings_updated ? (
          <div className="font-sans text-[10.5px] text-slate-600">{item.findings_updated} updated</div>
        ) : null}
      </td>
      <td className="px-5 py-3">
        <span
          className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-[0.1em] ${
            item.status === "completed"
              ? "border-emerald-400/25 text-emerald-300"
              : item.status === "failed"
                ? "border-red-400/25 text-red-300"
                : "border-slate-700 text-slate-400"
          }`}
        >
          {item.status}
        </span>
      </td>
    </tr>
  );
}

function Missing() {
  return <span className="text-slate-600">Not recorded</span>;
}
