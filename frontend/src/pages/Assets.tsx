import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Database,
  Globe,
  Lock,
  Pencil,
  Search,
  Server,
  TrendingDown,
  TrendingUp,
  X,
} from "lucide-react";

import { getAssets, saveAssetContext } from "../api/findings";
import type { AssetRecord, Finding, Priority, RescoredFinding } from "../api/findings";
import { useAsyncData } from "../hooks/useAsyncData";
import PageContainer from "../components/PageContainer";
import CountUp from "../components/CountUp";
import { PriorityBadge } from "../components/Badges";
import { PRIORITY_DOT } from "../lib/labels";
import { useToast } from "../components/Toast";
import { ui } from "../components/ui";
import { exposureLabel, levelLabel } from "../lib/format";

interface AssetsProps {
  findings: Finding[];
  onChanged: () => void;
  onOpenFinding: (findingId: string) => void;
}

type Filter = "all" | "missing" | "internet";
const LEVELS = ["low", "medium", "high", "critical"] as const;

const missingContext = (asset: AssetRecord) =>
  asset.context.internet_facing === null || !asset.context.criticality;

function topPriority(asset: AssetRecord): Priority | null {
  if (asset.priorities.HIGH) return "HIGH";
  if (asset.priorities.MEDIUM) return "MEDIUM";
  if (asset.priorities.LOW) return "LOW";
  return null;
}

function Chip({ icon, label, value, known }: { icon: ReactNode; label: string; value: string; known: boolean }) {
  return (
    <div className={`rounded-lg border px-3 py-2 ${known ? "border-slate-800 bg-inset" : "border-dashed border-slate-700"}`}>
      <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-[0.14em] text-slate-600">
        {icon}
        {label}
      </div>
      <div className={`mt-1 text-xs font-medium ${known ? "text-slate-200" : "text-slate-500"}`}>{value}</div>
    </div>
  );
}

function Segmented<T extends string | boolean | null>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="flex flex-wrap gap-1 rounded-lg border border-slate-800 bg-field p-1">
      {options.map((option) => (
        <button
          key={String(option.value)}
          type="button"
          onClick={() => onChange(option.value)}
          className={`flex-1 rounded-md px-3 py-2 text-xs transition ${
            value === option.value
              ? option.value === null
                ? "bg-slate-800 text-slate-200"
                : "bg-cyan-400/[0.12] text-cyan-200 shadow-sm"
              : "text-slate-500 hover:text-slate-300"
          }`}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

function ContextDrawer({
  asset,
  onClose,
  onSaved,
  onOpenFinding,
}: {
  asset: AssetRecord;
  onClose: () => void;
  onSaved: () => void;
  onOpenFinding: (findingId: string) => void;
}) {
  const toast = useToast();
  const [internetFacing, setInternetFacing] = useState<boolean | null>(asset.context.internet_facing);
  const [criticality, setCriticality] = useState<string | null>(asset.context.criticality);
  const [sensitivity, setSensitivity] = useState<string | null>(asset.context.data_sensitivity);
  const [owner, setOwner] = useState(asset.owner ?? "");
  const [notes, setNotes] = useState(asset.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RescoredFinding[] | null>(null);

  const levelOptions = [
    { value: null, label: "Unknown" },
    ...LEVELS.map((level) => ({ value: level as string | null, label: level[0].toUpperCase() + level.slice(1) })),
  ];

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const response = await saveAssetContext(asset.asset_key, {
        asset_name: asset.asset_name,
        asset_ip: asset.asset_ip,
        internet_facing: internetFacing,
        criticality,
        data_sensitivity: sensitivity,
        owner: owner.trim() || null,
        notes: notes.trim() || null,
      });
      setResult(response.rescored);
      onSaved();
      const raised = response.rescored.filter((item) => item.direction === "up").length;
      toast({
        tone: response.decisions_flagged ? "warning" : "success",
        title: `Context saved for ${asset.asset_name}`,
        message: response.rescored.length
          ? `${response.rescored.length} finding${response.rescored.length === 1 ? "" : "s"} re-scored (${raised} raised).${
              response.decisions_flagged
                ? ` ${response.decisions_flagged} accepted risk${response.decisions_flagged === 1 ? "" : "s"} flagged for re-review.`
                : ""
            }`
          : "No priorities changed.",
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Context could not be saved.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[65]">
      <button type="button" aria-label="Close" className="animate-fade absolute inset-0 bg-black/50 backdrop-blur-sm" onClick={onClose} />
      <aside className="animate-drawer absolute inset-y-0 right-0 flex w-full max-w-md flex-col border-l border-slate-800 bg-surface shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 p-6">
          <div className="min-w-0">
            <div className={ui.eyebrow}>
              <Server size={13} />
              Asset context
            </div>
            <h2 className="mt-2 truncate text-xl font-semibold text-white">{asset.asset_name}</h2>
            <p className="mt-1 text-xs text-slate-500">
              Applies to all {asset.finding_count} finding{asset.finding_count === 1 ? "" : "s"} on this asset, now and in
              future reports.
            </p>
          </div>
          <button type="button" onClick={onClose} className="rounded p-1.5 text-slate-500 hover:text-slate-200" aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          {result ? (
            <div className="animate-enter space-y-4">
              <div className={ui.success}>
                <div className="flex items-center gap-2 font-medium">
                  <CheckCircle2 size={14} /> Saved and re-scored
                </div>
              </div>
              {result.length === 0 ? (
                <p className={ui.muted}>No finding's score changed with this context.</p>
              ) : (
                <div className="stagger space-y-2">
                  {result.map((item) => (
                    <button
                      key={item.finding_id}
                      type="button"
                      onClick={() => onOpenFinding(item.finding_id)}
                      className="flex w-full items-center gap-3 rounded-lg border border-slate-800 bg-inset p-3 text-left transition hover:border-slate-700"
                    >
                      {item.direction === "up" ? (
                        <TrendingUp size={16} className="shrink-0 text-red-300" />
                      ) : (
                        <TrendingDown size={16} className="shrink-0 text-emerald-300" />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs font-medium text-slate-200">{item.cve_id ?? item.title ?? item.finding_id}</div>
                        <div className="mt-1 flex items-center gap-2 font-mono text-[11px] text-slate-500">
                          {item.previous_score ?? "?"} <ArrowRight size={11} /> <span className="text-white">{item.new_score}</span>
                        </div>
                      </div>
                      {item.previous_priority !== item.new_priority && item.previous_priority && (
                        <span className="flex items-center gap-1">
                          <PriorityBadge priority={item.previous_priority} size="sm" />
                          <ArrowRight size={11} className="text-slate-500" />
                        </span>
                      )}
                      <PriorityBadge priority={item.new_priority} size="sm" />
                    </button>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <>
              <div className="space-y-2">
                <div className={ui.label}>Exposure</div>
                <Segmented
                  value={internetFacing}
                  onChange={setInternetFacing}
                  options={[
                    { value: null, label: "Unknown" },
                    { value: false, label: "Internal" },
                    { value: true, label: "Internet-facing" },
                  ]}
                />
                <p className="text-[11px] leading-4 text-slate-600">Reachable from the internet, or only from inside the network.</p>
              </div>

              <div className="space-y-2">
                <div className={ui.label}>Business criticality</div>
                <Segmented value={criticality} onChange={setCriticality} options={levelOptions} />
                <p className="text-[11px] leading-4 text-slate-600">How much the organisation depends on this asset.</p>
              </div>

              <div className="space-y-2">
                <div className={ui.label}>Data sensitivity</div>
                <Segmented value={sensitivity} onChange={setSensitivity} options={levelOptions} />
                <p className="text-[11px] leading-4 text-slate-600">The most sensitive data the asset stores or processes.</p>
              </div>

              <label className="block space-y-2">
                <span className={ui.label}>Owner</span>
                <input value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="Team or person responsible" className={ui.input} />
              </label>

              <label className="block space-y-2">
                <span className={ui.label}>Notes</span>
                <textarea
                  value={notes}
                  onChange={(event) => setNotes(event.target.value)}
                  rows={3}
                  placeholder="Where this context comes from (CMDB, architecture review, data-flow diagram...)"
                  className={`${ui.input} resize-none leading-5`}
                />
              </label>

              <div className="rounded-lg border border-slate-800 bg-inset p-3 text-[11px] leading-5 text-slate-500">
                Unknown is a valid answer. ASTRA uses a documented neutral default for unknown context and lowers its
                confidence, rather than assuming the asset is safe.
              </div>

              {error && <div className={ui.error}>{error}</div>}
            </>
          )}
        </div>

        <div className="flex gap-2 border-t border-slate-800 p-4">
          {result ? (
            <button type="button" onClick={onClose} className={`flex-1 ${ui.buttonPrimary}`}>
              Done
            </button>
          ) : (
            <>
              <button type="button" onClick={onClose} className={`flex-1 ${ui.buttonSecondary}`}>
                Cancel
              </button>
              <button type="button" onClick={save} disabled={busy} className={`flex-1 ${ui.buttonPrimary}`}>
                {busy ? "Re-scoring…" : "Save and re-score"}
              </button>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}

function AssetCard({ asset, onEdit }: { asset: AssetRecord; onEdit: () => void }) {
  const top = topPriority(asset);
  const ctx = asset.context;
  return (
    <div className="lift relative overflow-hidden rounded-xl border border-slate-800 bg-surface hover:border-slate-700">
      <span className={`absolute inset-y-0 left-0 w-1 ${top ? PRIORITY_DOT[top] : "bg-slate-800"}`} />
      <div className="p-5 pl-6">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Server size={14} className="shrink-0 text-slate-500" />
              <span className="truncate text-sm font-semibold text-white">{asset.asset_name}</span>
            </div>
            <div className="mt-1 font-mono text-[11px] text-slate-500">{asset.asset_ip ?? "No IP recorded"}</div>
          </div>
          <div className="text-right">
            <div className="font-mono text-2xl font-semibold text-white">{asset.max_score ?? "—"}</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-600">top score</div>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-3 gap-2">
          <Chip icon={<Globe size={10} />} label="Exposure" value={exposureLabel(ctx.internet_facing)} known={ctx.internet_facing !== null} />
          <Chip icon={<Database size={10} />} label="Criticality" value={levelLabel(ctx.criticality)} known={!!ctx.criticality} />
          <Chip icon={<Lock size={10} />} label="Data" value={levelLabel(ctx.data_sensitivity)} known={!!ctx.data_sensitivity} />
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-[11px] text-slate-500">
            {(["HIGH", "MEDIUM", "LOW"] as Priority[]).map((priority) => (
              <span key={priority} className="flex items-center gap-1.5">
                <span className={`h-1.5 w-1.5 rounded-full ${PRIORITY_DOT[priority]}`} />
                <span className="font-mono text-slate-300">{asset.priorities[priority]}</span>
              </span>
            ))}
            {asset.kev_count > 0 && <span className="font-semibold text-red-300">{asset.kev_count} KEV</span>}
            <span>{asset.open_count} open</span>
          </div>
          <button
            type="button"
            onClick={onEdit}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[11px] font-semibold transition ${
              missingContext(asset)
                ? "border-cyan-400/30 bg-cyan-400/[0.08] text-cyan-200 hover:bg-cyan-400/[0.14]"
                : "border-slate-800 text-slate-400 hover:text-cyan-300"
            }`}
          >
            <Pencil size={11} />
            {missingContext(asset) ? "Add context" : "Edit"}
          </button>
        </div>

        {(asset.owner || asset.in_inventory) && (
          <div className="mt-3 border-t border-slate-800 pt-3 text-[11px] text-slate-500">
            {asset.owner ? `Owner: ${asset.owner}` : "In inventory"}
            {asset.updated_at && ` · updated ${new Date(asset.updated_at).toLocaleDateString()}`}
          </div>
        )}
      </div>
    </div>
  );
}

export default function Assets({ findings, onChanged, onOpenFinding }: AssetsProps) {
  const findingsVersion = findings.map((f) => `${f.finding_id}:${f.updated_at}`).join("|");
  const { data: assets, error, loading, reload } = useAsyncData(() => getAssets(), [findingsVersion], "Assets unavailable.");
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<AssetRecord | null>(null);

  const list = useMemo(() => assets ?? [], [assets]);
  const counts = useMemo(
    () => ({
      all: list.length,
      missing: list.filter(missingContext).length,
      internet: list.filter((asset) => asset.context.internet_facing === true).length,
    }),
    [list],
  );

  const visible = list
    .filter((asset) => (filter === "missing" ? missingContext(asset) : filter === "internet" ? asset.context.internet_facing === true : true))
    .filter((asset) => {
      const q = query.trim().toLowerCase();
      return !q || `${asset.asset_name} ${asset.asset_ip ?? ""} ${asset.owner ?? ""}`.toLowerCase().includes(q);
    });

  const complete = counts.all ? Math.round(((counts.all - counts.missing) / counts.all) * 100) : 0;

  return (
    <PageContainer
      eyebrow="Understand"
      icon={<Database size={13} />}
      title="Asset Inventory"
      description="Exposure and business impact are 35% of every ASTRA score. Record them once per asset; ASTRA applies them to all its findings and re-scores."
    >
      <section className="stagger mb-6 grid gap-4 sm:grid-cols-3">
        <div className={`${ui.panel} p-5`}>
          <div className={ui.label}>Assets</div>
          <div className="mt-3 text-3xl font-semibold text-white"><CountUp value={counts.all} /></div>
          <div className="mt-1 text-xs text-slate-500">{counts.internet} internet-facing</div>
        </div>
        <div className={`${ui.panel} p-5`}>
          <div className={ui.label}>Context coverage</div>
          <div className="mt-3 text-3xl font-semibold text-white"><CountUp value={complete} suffix="%" /></div>
          <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-800">
            <div className="h-full rounded-full bg-cyan-400 transition-all duration-700" style={{ width: `${complete}%` }} />
          </div>
        </div>
        <button
          type="button"
          onClick={() => setFilter("missing")}
          className={`lift rounded-xl border p-5 text-left ${counts.missing ? "border-amber-400/20 bg-amber-400/[0.04]" : "border-slate-800 bg-surface"}`}
        >
          <div className={ui.label}>Missing context</div>
          <div className={`mt-3 text-3xl font-semibold ${counts.missing ? "text-amber-300" : "text-white"}`}><CountUp value={counts.missing} /></div>
          <div className="mt-1 text-xs text-slate-500">
            {counts.missing ? "These scores rely on defaults. Click to fill them in." : "Every asset has exposure and criticality."}
          </div>
        </button>
      </section>

      <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="flex rounded-lg border border-slate-800 bg-field p-0.5">
          {([
            ["all", "All"],
            ["missing", "Missing context"],
            ["internet", "Internet-facing"],
          ] as [Filter, string][]).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`rounded-md px-3 py-1.5 text-xs transition ${filter === key ? "bg-surface text-slate-100 shadow-sm" : "text-slate-500 hover:text-slate-300"}`}
            >
              {label} <span className="ml-1 font-mono text-slate-500">{counts[key]}</span>
            </button>
          ))}
        </div>
        <div className="relative flex-1 sm:max-w-xs">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Find an asset..." className={`${ui.input} pl-9`} />
        </div>
      </div>

      {error && <div className={`mb-4 ${ui.error}`}>{error}</div>}

      {loading && !assets ? (
        <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {[0, 1, 2, 3, 4, 5].map((i) => <div key={i} className="skeleton h-52" />)}
        </div>
      ) : visible.length ? (
        <div className="stagger grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {visible.map((asset) => (
            <AssetCard key={asset.asset_key} asset={asset} onEdit={() => setEditing(asset)} />
          ))}
        </div>
      ) : (
        <div className={`${ui.panel} flex flex-col items-center gap-2 p-14 text-center`}>
          <Server size={24} className="text-slate-600" />
          <div className="text-sm text-slate-400">{list.length ? "No assets match." : "No assets yet."}</div>
          <div className="text-xs text-slate-500">Assets appear here as soon as findings name them.</div>
        </div>
      )}

      {editing && (
        <ContextDrawer
          asset={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            reload();
            onChanged();
          }}
          onOpenFinding={(id) => {
            setEditing(null);
            onOpenFinding(id);
          }}
        />
      )}
    </PageContainer>
  );
}
