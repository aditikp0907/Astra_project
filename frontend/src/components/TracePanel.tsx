import { useState } from "react";
import { CheckCircle2, GitBranch, RotateCcw, Save } from "lucide-react";

import { useAsyncData } from "../hooks/useAsyncData";
import { SDLC_STAGES, getJourney, getTrace, listProducts, saveTrace, versionLabel } from "../api/software";
import type { Journey, Trace } from "../api/software";
import { ui } from "./ui";

interface Draft {
  product_id: string;
  feature_id: string;
  introduced_version_id: string;
  found_version_id: string;
  found_stage: string;
  fixed_version_id: string;
  fix_confirmed: boolean;
  cause: string;
}

function draftFrom(trace: Trace | null, productId: string): Draft {
  return {
    product_id: trace?.product_id ?? productId,
    feature_id: trace?.feature_id ?? "",
    introduced_version_id: trace?.introduced_version_id ?? "",
    found_version_id: trace?.found_version_id ?? "",
    found_stage: trace?.found_stage ?? "",
    fixed_version_id: trace?.fixed_version_id ?? "",
    fix_confirmed: trace?.fix_confirmed ?? false,
    cause: trace?.cause ?? "",
  };
}

/**
 * A finding's place in the software journey: the feature that introduced
 * it, the versions it was introduced, found and fixed in, the SDLC stage
 * it was caught at, and why it happened.
 */
export default function TracePanel({ findingId }: { findingId: string }) {
  const [reloadKey, setReloadKey] = useState(0);
  const loaded = useAsyncData(
    async (signal) => {
      const [{ trace }, { products }] = await Promise.all([getTrace(findingId, signal), listProducts(signal)]);
      return { trace, products };
    },
    [findingId, reloadKey],
    "Unable to load the software trace.",
  );
  const [draft, setDraft] = useState<Draft | null>(null);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const trace = loaded.data?.trace ?? null;
  const products = loaded.data?.products ?? [];
  const current = draft ?? draftFrom(trace, products[0]?.product_id ?? "");

  const journey = useAsyncData<Journey | null>(
    (signal) => (current.product_id ? getJourney(current.product_id, signal) : Promise.resolve(null)),
    [current.product_id],
    "Unable to load the product.",
  );
  const versions = journey.data?.versions ?? [];
  const features = journey.data?.features ?? [];

  if (loaded.loading && !loaded.data) return null;
  // Nothing to trace against yet and nothing recorded: stay out of the way.
  if (!trace && products.length === 0) {
    return (
      <section className={`${ui.panel} p-5`}>
        <div className={ui.eyebrow}>
          <GitBranch size={12} />
          Software journey
        </div>
        <p className="mt-2 text-xs leading-5 text-slate-500">
          Not linked to a product version. Upload reports with a <b className="text-slate-300">Software version</b>, or create a
          product on <b className="text-slate-300">Software Journey</b>, to trace this finding across versions.
        </p>
      </section>
    );
  }

  const set = <K extends keyof Draft>(field: K, value: Draft[K]) => {
    setMessage(null);
    setDraft({ ...current, [field]: value, ...(field === "product_id" ? { feature_id: "", introduced_version_id: "", found_version_id: "", fixed_version_id: "" } : {}) });
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await saveTrace(findingId, {
        product_id: current.product_id,
        feature_id: current.feature_id || null,
        introduced_version_id: current.introduced_version_id || null,
        found_version_id: current.found_version_id || null,
        found_stage: (current.found_stage || null) as Trace["found_stage"],
        fixed_version_id: current.fixed_version_id || null,
        fix_confirmed: Boolean(current.fixed_version_id) && current.fix_confirmed,
        cause: current.cause || null,
      });
      setDraft(null);
      setReloadKey((n) => n + 1);
      setMessage("Saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the trace.");
    } finally {
      setSaving(false);
    }
  };

  const versionSelect = (field: "introduced_version_id" | "found_version_id" | "fixed_version_id", label: string, empty: string) => (
    <label className="block">
      <span className={ui.label}>{label}</span>
      <select className={`${ui.input} mt-1.5`} value={current[field]} onChange={(e) => set(field, e.target.value)}>
        <option value="">{empty}</option>
        {versions.map((v) => (
          <option key={v.version_id} value={v.version_id}>
            {versionLabel(v)}
          </option>
        ))}
      </select>
    </label>
  );

  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
        <div>
          <div className={ui.eyebrow}>
            <GitBranch size={12} />
            Software journey
          </div>
          <h2 className={ui.sectionTitle}>Where it came from, where it was found</h2>
        </div>
        {trace?.reopened && !trace.fixed_version_id && (
          <span className="inline-flex items-center gap-1 rounded-md border border-violet-400/20 px-2 py-1 text-[11px] text-violet-300">
            <RotateCcw size={11} /> Came back after a fix
          </span>
        )}
      </div>

      {trace && trace.seen_in.length > 0 && (
        <div className="flex flex-wrap gap-2 border-b border-slate-800 px-6 py-3">
          {trace.seen_in.map((seen) => (
            <span
              key={seen.version_id}
              className={`rounded border px-2 py-1 text-[11px] ${seen.state === "present" ? "border-red-400/20 text-red-300" : "border-emerald-400/20 text-emerald-300"}`}
              title={seen.state === "present" ? "Found in this version" : "Not found in this version"}
            >
              {versionLabel(seen)} · {seen.state === "present" ? "found" : "not found"}
            </span>
          ))}
        </div>
      )}

      <div className="grid gap-3 p-6 md:grid-cols-2">
        <label className="block">
          <span className={ui.label}>Product</span>
          <select className={`${ui.input} mt-1.5`} value={current.product_id} onChange={(e) => set("product_id", e.target.value)}>
            {!current.product_id && <option value="">Choose a product</option>}
            {products.map((p) => (
              <option key={p.product_id} value={p.product_id}>
                {p.name}
                {p.organisation ? ` · ${p.organisation}` : ""}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className={ui.label}>Feature that introduced it</span>
          <select className={`${ui.input} mt-1.5`} value={current.feature_id} onChange={(e) => set("feature_id", e.target.value)}>
            <option value="">Not known</option>
            {features.map((f) => (
              <option key={f.feature_id} value={f.feature_id}>
                {f.name}
                {f.segment ? ` (${f.segment})` : ""}
              </option>
            ))}
          </select>
        </label>
        {versionSelect("introduced_version_id", "Introduced in", "Not known")}
        {versionSelect("found_version_id", "Found in", "Not set")}
        <label className="block">
          <span className={ui.label}>SDLC stage when found</span>
          <select className={`${ui.input} mt-1.5`} value={current.found_stage} onChange={(e) => set("found_stage", e.target.value)}>
            <option value="">Not set</option>
            {SDLC_STAGES.map((s) => (
              <option key={s.stage} value={s.stage}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        <div>
          {versionSelect("fixed_version_id", "Fixed in", "Still open")}
          {current.fixed_version_id && (
            <label className="mt-2 flex items-center gap-2 text-[11px] text-slate-400">
              <input type="checkbox" checked={current.fix_confirmed} onChange={(e) => set("fix_confirmed", e.target.checked)} className="accent-emerald-400" />
              Fix confirmed (retested), not just missing from the latest report
            </label>
          )}
        </div>
        <label className="block md:col-span-2">
          <span className={ui.label}>What caused it</span>
          <textarea
            className={`${ui.input} mt-1.5 min-h-[70px]`}
            maxLength={1000}
            placeholder="e.g. Search added in 1.2 built the SQL query from user input; no code review for the change."
            value={current.cause}
            onChange={(e) => set("cause", e.target.value)}
          />
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-3 border-t border-slate-800 px-6 py-4">
        <button onClick={() => void save()} disabled={saving || !current.product_id} className={ui.buttonPrimary}>
          <Save size={13} />
          {saving ? "Saving…" : "Save trace"}
        </button>
        {message && (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-300">
            <CheckCircle2 size={13} /> {message}
          </span>
        )}
        {(error || loaded.error || journey.error) && <span className="text-xs text-red-300">{error ?? loaded.error ?? journey.error}</span>}
        {trace?.updated_by && <span className="ml-auto text-[11px] text-slate-600">Last changed by {trace.updated_by}</span>}
      </div>
    </section>
  );
}
