import { useEffect, useState } from "react";
import { ChevronDown, GitBranch, RotateCcw } from "lucide-react";

import { SDLC_STAGES, listProducts, softwareProblem, stageLabel, versionLabel } from "../api/software";
import type { SoftwareDetails, VersionComparison } from "../api/software";
import { ui } from "./ui";

/**
 * Optional upload fields: which product version, build and SDLC stage the
 * report tested. Filled in, ASTRA compares the findings with the previous
 * version (Software Journey).
 */
export function SoftwareVersionFields({
  value,
  onChange,
}: {
  value: SoftwareDetails;
  onChange: (value: SoftwareDetails) => void;
}) {
  const [open, setOpen] = useState(Boolean(value.product || value.product_version));
  const [products, setProducts] = useState<string[]>([]);

  useEffect(() => {
    const controller = new AbortController();
    listProducts(controller.signal)
      .then((r) => setProducts(r.products.map((p) => p.name)))
      .catch(() => {
        // Suggestions only.
      });
    return () => controller.abort();
  }, []);

  const set = (field: keyof SoftwareDetails, next: string) => onChange({ ...value, [field]: next });
  const problem = softwareProblem(value);

  return (
    <div className="mb-5 rounded-lg border border-slate-800">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left"
        aria-expanded={open}
      >
        <span className="flex items-center gap-2">
          <GitBranch size={13} className="text-cyan-300" />
          <span className="text-xs font-medium text-slate-200">Software version</span>
          <span className="text-[11px] text-slate-500">
            optional · trace findings across versions, builds and SDLC stages
          </span>
        </span>
        <ChevronDown size={14} className={`text-slate-500 transition ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div className="border-t border-slate-800 p-4">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <Field label="Product" placeholder="e.g. Contoso Shop" value={value.product} list="astra-products" onChange={(v) => set("product", v)} />
            <Field label="Version" placeholder="e.g. 1.5" value={value.product_version} onChange={(v) => set("product_version", v)} />
            <Field label="Build" placeholder="e.g. 2026.10.3 or #418" value={value.build} onChange={(v) => set("build", v)} />
            <label className="block">
              <span className={ui.label}>SDLC stage tested</span>
              <select className={`${ui.input} mt-1.5`} value={value.sdlc_stage} onChange={(e) => set("sdlc_stage", e.target.value)}>
                <option value="">Not set</option>
                {SDLC_STAGES.map((s) => (
                  <option key={s.stage} value={s.stage}>
                    {s.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <datalist id="astra-products">
            {products.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
          <p className={`mt-3 text-[11px] leading-5 ${problem ? "text-amber-300" : "text-slate-500"}`}>
            {problem ??
              "ASTRA compares this report with the product's previous version: what is new, still open, gone (likely fixed) or back again."}
          </p>
        </div>
      )}
    </div>
  );
}

function Field({
  label,
  value,
  placeholder,
  list,
  onChange,
}: {
  label: string;
  value: string;
  placeholder: string;
  list?: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="block">
      <span className={ui.label}>{label}</span>
      <input
        className={`${ui.input} mt-1.5`}
        value={value}
        placeholder={placeholder}
        list={list}
        maxLength={label === "Product" ? 120 : 60}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

/** Upload result: this version compared with the previous one. */
export function VersionComparisonCard({
  comparison,
  onOpenJourney,
}: {
  comparison: VersionComparison;
  onOpenJourney?: () => void;
}) {
  const groups = [
    { key: "new", label: "New in this version", items: comparison.new, tone: "text-red-300", border: "border-red-400/20" },
    { key: "still_open", label: "Still open", items: comparison.still_open, tone: "text-amber-300", border: "border-amber-400/20" },
    { key: "likely_fixed", label: "Gone: likely fixed", items: comparison.likely_fixed, tone: "text-emerald-300", border: "border-emerald-400/20" },
    { key: "reopened", label: "Came back", items: comparison.reopened, tone: "text-violet-300", border: "border-violet-400/20" },
  ];
  return (
    <section className={`${ui.panel} mt-6`}>
      <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
        <div>
          <div className={ui.eyebrow}>
            <GitBranch size={12} />
            Software journey
          </div>
          <h2 className={ui.sectionTitle}>
            {comparison.product.name} {versionLabel(comparison.version)}
            <span className="ml-2 text-sm font-normal text-slate-500">{stageLabel(comparison.version.stage)}</span>
          </h2>
          <p className={ui.sectionDescription}>
            {comparison.previous_version
              ? `Compared with ${versionLabel(comparison.previous_version)}. "Gone" findings are only likely fixed: confirm them on the finding, because a smaller test scope also hides findings.`
              : "The first tested version of this product: every finding starts its journey here."}
          </p>
        </div>
        {onOpenJourney && (
          <button onClick={onOpenJourney} className={ui.buttonSecondary}>
            Open the journey
          </button>
        )}
      </div>
      <div className="grid gap-3 p-6 md:grid-cols-2 xl:grid-cols-4">
        {groups.map((group) => (
          <div key={group.key} className={`rounded-lg border ${group.border} bg-inset p-4`}>
            <div className={`flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-[0.14em] ${group.tone}`}>
              {group.key === "reopened" && <RotateCcw size={11} />}
              {group.label}
            </div>
            <div className="mt-2 text-2xl font-semibold text-white">{group.items.length}</div>
            <ul className="mt-2 space-y-1">
              {group.items.slice(0, 5).map((item) => (
                <li key={item.finding_id} className="truncate text-[11px] text-slate-400" title={item.title ?? ""}>
                  {item.title ?? item.finding_id}
                </li>
              ))}
              {group.items.length > 5 && <li className="text-[11px] text-slate-600">and {group.items.length - 5} more</li>}
            </ul>
          </div>
        ))}
      </div>
    </section>
  );
}
