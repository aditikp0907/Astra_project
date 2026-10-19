import { useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CircleDashed,
  GitBranch,
  Layers,
  Plus,
  RefreshCw,
  RotateCcw,
  Sparkles,
  Telescope,
  Trash2,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import { deleteProduct } from "../api/deletion";

import PageContainer from "../components/PageContainer";
import { ui } from "../components/ui";
import { useAsyncData } from "../hooks/useAsyncData";
import {
  SDLC_STAGES,
  VERSION_STATUSES,
  addFeature,
  addVersion,
  createProduct,
  getJourney,
  listProducts,
  stageLabel,
  updateVersion,
  versionLabel,
} from "../api/software";
import type { Journey, ProductVersion, TracedFinding } from "../api/software";

const PRODUCT_KEY = "astra-journey-product";

const PRIORITY_TONE: Record<string, string> = {
  HIGH: "bg-red-400",
  MEDIUM: "bg-amber-400",
  LOW: "bg-emerald-400",
};

function rememberedProduct(): string | null {
  try {
    return localStorage.getItem(PRODUCT_KEY);
  } catch {
    return null;
  }
}

export default function SoftwareJourney({ onOpenFinding }: { onOpenFinding: (findingId: string) => void }) {
  const [selected, setSelected] = useState<string | null>(rememberedProduct());
  const [productsVersion, setProductsVersion] = useState(0);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const products = useAsyncData(
    (signal) => listProducts(signal).then((r) => r.products),
    [productsVersion],
    "Unable to load products.",
  );
  const list = useMemo(() => products.data ?? [], [products.data]);
  const productId = selected && list.some((p) => p.product_id === selected) ? selected : (list[0]?.product_id ?? null);

  const journey = useAsyncData<Journey | null>(
    (signal) => (productId ? getJourney(productId, signal) : Promise.resolve(null)),
    [productId],
    "Unable to load the software journey.",
  );

  const choose = (id: string) => {
    setSelected(id);
    try {
      localStorage.setItem(PRODUCT_KEY, id);
    } catch {
      // Remembering the choice is a convenience only.
    }
  };

  const reload = () => {
    products.reload();
    journey.reload();
  };

  return (
    <PageContainer
      eyebrow="Software lifecycle"
      icon={<GitBranch size={13} />}
      title="Software Journey"
      description="Follow each vulnerability across versions and builds: which feature introduced it, in which build and SDLC stage it was found, when it was fixed, and how the next version could look."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {list.length > 0 && (
            <select
              value={productId ?? ""}
              onChange={(event) => choose(event.target.value)}
              className={`${ui.input} w-auto min-w-[220px]`}
              aria-label="Product"
            >
              {list.map((product) => (
                <option key={product.product_id} value={product.product_id}>
                  {product.name}
                  {product.organisation ? ` · ${product.organisation}` : ""}
                </option>
              ))}
            </select>
          )}
          <button onClick={reload} className={ui.buttonSecondary} disabled={journey.loading}>
            <RefreshCw size={13} className={journey.loading ? "animate-spin" : ""} />
            Refresh
          </button>
          {productId && (
            <button
              onClick={() => setConfirmDelete(true)}
              className={`${ui.buttonSecondary} hover:border-red-400/30 hover:text-red-300`}
              title="Delete this product's journey"
            >
              <Trash2 size={13} />
              Delete
            </button>
          )}
        </div>
      }
    >
      {confirmDelete && productId && (
        <ConfirmDialog
          title="Delete this product's journey?"
          onClose={() => setConfirmDelete(false)}
          choices={[
            {
              label: "Delete the product, its versions and features",
              danger: true,
              onChoose: async () => {
                await deleteProduct(productId);
                setSelected(null);
                setProductsVersion((n) => n + 1);
              },
            },
          ]}
        >
          <p>
            The product <b className="text-slate-200">{list.find((p) => p.product_id === productId)?.name}</b>, its
            versions, features and the version history of its findings will be removed. The findings themselves stay in
            ASTRA. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
      {(products.error || journey.error) && (
        <div className={`${ui.error} mb-6`}>{products.error ?? journey.error}</div>
      )}

      {!products.loading && list.length === 0 ? (
        <GettingStarted
          onCreated={(id) => {
            choose(id);
            setProductsVersion((n) => n + 1);
          }}
        />
      ) : journey.data ? (
        <JourneyView key={journey.data.product.product_id} journey={journey.data} onChanged={reload} onOpenFinding={onOpenFinding} onNewProduct={(id) => { choose(id); setProductsVersion((n) => n + 1); }} />
      ) : (
        <div className={`${ui.panel} p-10 text-center text-xs text-slate-600`}>Loading the journey…</div>
      )}
    </PageContainer>
  );
}

// ============================================================
// Getting started
// ============================================================

function GettingStarted({ onCreated }: { onCreated: (productId: string) => void }) {
  return (
    <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
      <section className={ui.panel}>
        <div className={ui.panelHeader}>
          <div className={ui.eyebrow}>How it works</div>
          <h2 className={ui.sectionTitle}>Trace vulnerabilities through your software's versions</h2>
        </div>
        <ol className="space-y-4 p-6 text-xs leading-5 text-slate-400">
          <Step n={1} title="Name the product">
            For example "Contoso Shop". Create it here, or type it when you upload a report.
          </Step>
          <Step n={2} title="Upload each version's test report">
            On <b className="text-slate-200">Add Findings</b>, open <b className="text-slate-200">Software version</b> and
            fill in the product, the version (1.0, 1.5 …), the build and the SDLC stage it was tested in.
          </Step>
          <Step n={3} title="ASTRA compares versions">
            Each upload is compared with the previous version: what is <b className="text-red-300">new</b>, what is{" "}
            <b className="text-amber-300">still open</b>, what has <b className="text-emerald-300">gone</b> (likely fixed),
            and what came <b className="text-violet-300">back</b>.
          </Step>
          <Step n={4} title="Add features and causes">
            List the product's features and their segment, then on each finding record which feature introduced it and
            why. The journey, the where-found funnel and the next-version forecast fill in as you go.
          </Step>
        </ol>
      </section>
      <NewProductForm onCreated={onCreated} />
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-cyan-400/30 text-[11px] font-semibold text-cyan-300">
        {n}
      </span>
      <div>
        <div className="text-sm font-medium text-slate-200">{title}</div>
        <p className="mt-1">{children}</p>
      </div>
    </li>
  );
}

function NewProductForm({ onCreated, compact = false }: { onCreated: (productId: string) => void; compact?: boolean }) {
  const [name, setName] = useState("");
  const [organisation, setOrganisation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const product = await createProduct({ name, organisation: organisation || null });
      setName("");
      setOrganisation("");
      onCreated(product.product_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create the product.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className={compact ? "space-y-2" : `${ui.panel} space-y-3 p-6`}>
      {!compact && (
        <>
          <div className={ui.eyebrow}>New product</div>
          <h2 className="text-sm font-medium text-white">Start with a product</h2>
        </>
      )}
      <input className={ui.input} placeholder="Product name, e.g. Contoso Shop" value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
      <input className={ui.input} placeholder="Organisation (optional)" value={organisation} onChange={(e) => setOrganisation(e.target.value)} maxLength={120} />
      {error && <div className={ui.error}>{error}</div>}
      <button className={ui.buttonPrimary} disabled={busy || !name.trim()}>
        <Plus size={13} />
        Create product
      </button>
    </form>
  );
}

// ============================================================
// Journey
// ============================================================

function JourneyView({
  journey,
  onChanged,
  onOpenFinding,
  onNewProduct,
}: {
  journey: Journey;
  onChanged: () => void;
  onOpenFinding: (findingId: string) => void;
  onNewProduct: (productId: string) => void;
}) {
  const openNow = useMemo(
    () => journey.findings.filter((f) => journey.open_finding_ids.includes(f.finding_id)),
    [journey],
  );
  // Which open findings the next version is assumed to fix. Starts with
  // ASTRA's suggestion (the open High findings); null = not edited yet.
  const [chosen, setChosen] = useState<Set<string> | null>(null);
  const fixes = chosen ?? new Set(journey.forecast.suggested_fix_ids);

  const projectedRisk = openNow.filter((f) => !fixes.has(f.finding_id)).reduce((sum, f) => sum + (f.astra_score ?? 0), 0);
  const projectedOpen = openNow.length - openNow.filter((f) => fixes.has(f.finding_id)).length;
  const reopened = journey.findings.filter((f) => f.reopened).length;
  const tested = journey.versions.filter((v) => v.tested);
  const latest = tested[tested.length - 1];

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Tile label="Versions" value={journey.versions.length} hint={`${tested.length} tested`} />
        <Tile label="Latest tested" value={latest ? versionLabel(latest) : "—"} hint={latest ? stageLabel(latest.stage) : "Upload a report"} small />
        <Tile label="Open now" value={journey.forecast.open_now} hint="in the latest tested version" tone={journey.forecast.open_now ? "text-amber-300" : "text-emerald-300"} />
        <Tile label="Risk load" value={journey.forecast.risk_now} hint="sum of ASTRA scores of open findings" />
        <Tile
          label="Found before production"
          value={journey.shift_left_percent === null ? "—" : `${journey.shift_left_percent}%`}
          hint="higher is better (shift left)"
          tone={journey.shift_left_percent !== null && journey.shift_left_percent >= 70 ? "text-emerald-300" : undefined}
        />
        <Tile label="Came back" value={reopened} hint="fixed, then found again" tone={reopened ? "text-violet-300" : undefined} />
      </section>

      <Timeline
        journey={journey}
        forecast={{ open: projectedOpen, risk: projectedRisk, fixes: fixes.size }}
        onChanged={onChanged}
      />

      <div className="grid gap-6 xl:grid-cols-[1.25fr_1fr]">
        <Forecast
          openNow={openNow}
          fixes={fixes}
          onToggle={(id) => {
            const next = new Set(fixes);
            if (next.has(id)) next.delete(id);
            else next.add(id);
            setChosen(next);
          }}
          onSuggested={() => setChosen(null)}
          riskNow={journey.forecast.risk_now}
          projectedRisk={projectedRisk}
          onOpenFinding={onOpenFinding}
        />
        <Funnel journey={journey} />
      </div>

      <Traceability journey={journey} onOpenFinding={onOpenFinding} />

      <div className="grid gap-6 xl:grid-cols-2">
        <Features journey={journey} onChanged={onChanged} />
        <section className={ui.panel}>
          <div className={ui.panelHeader}>
            <div className={ui.eyebrow}>
              <Plus size={12} />
              Add
            </div>
            <h2 className={ui.sectionTitle}>Versions and products</h2>
            <p className={ui.sectionDescription}>
              Versions are also added automatically when you upload a report with a product version.
            </p>
          </div>
          <div className="grid gap-6 p-6 md:grid-cols-2">
            <NewVersionForm productId={journey.product.product_id} onAdded={onChanged} />
            <div>
              <div className={`${ui.label} mb-2`}>Another product</div>
              <NewProductForm compact onCreated={onNewProduct} />
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

function Tile({ label, value, hint, tone, small }: { label: string; value: ReactNode; hint?: string; tone?: string; small?: boolean }) {
  return (
    <div className={`${ui.panel} p-4`}>
      <div className={ui.label}>{label}</div>
      <div className={`mt-2 truncate font-semibold ${small ? "text-base" : "text-2xl"} ${tone ?? "text-white"}`}>{value}</div>
      {hint && <div className="mt-1 truncate text-[10.5px] text-slate-600">{hint}</div>}
    </div>
  );
}

// ------------------------------------------------------------ timeline

function Timeline({
  journey,
  forecast,
  onChanged,
}: {
  journey: Journey;
  forecast: { open: number; risk: number; fixes: number };
  onChanged: () => void;
}) {
  const versions = journey.versions;
  const tested = versions.filter((v) => v.tested);
  const hasForecast = tested.length > 0;

  // Risk line over the tested versions, then a dashed step to the forecast.
  const points = tested.map((v) => ({ id: v.version_id, risk: v.risk ?? 0 }));
  const all = hasForecast ? [...points, { id: "forecast", risk: forecast.risk }] : points;
  const max = Math.max(1, ...all.map((p) => p.risk));
  const width = 100;
  const step = all.length > 1 ? width / (all.length - 1) : 0;
  const y = (risk: number) => 38 - (risk / max) * 32;

  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
        <div>
          <div className={ui.eyebrow}>
            <GitBranch size={12} />
            Version journey
          </div>
          <h2 className={ui.sectionTitle}>
            {journey.product.name}
            {journey.product.organisation && <span className="text-slate-500"> · {journey.product.organisation}</span>}
          </h2>
          <p className={ui.sectionDescription}>
            Each card is a version or build. <span className="text-red-300">+new</span> appeared since the previous tested
            version, <span className="text-emerald-300">−gone</span> were not found again. The line is the risk load.
          </p>
        </div>
      </div>

      {versions.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-600">
          No versions yet. Upload a report with a product version, or add a version below.
        </div>
      ) : (
        <div className="overflow-x-auto p-6">
          <div style={{ minWidth: `${Math.max(versions.length + (hasForecast ? 1 : 0), 3) * 190}px` }}>
            {all.length > 1 && (
              <svg viewBox="0 0 100 42" preserveAspectRatio="none" className="mb-2 h-20 w-full overflow-visible" aria-hidden>
                {points.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="currentColor"
                    className="text-cyan-400"
                    strokeWidth="0.6"
                    vectorEffect="non-scaling-stroke"
                    points={points.map((p, i) => `${i * step},${y(p.risk)}`).join(" ")}
                  />
                )}
                {hasForecast && (
                  <line
                    x1={(points.length - 1) * step}
                    y1={y(points[points.length - 1].risk)}
                    x2={(all.length - 1) * step}
                    y2={y(forecast.risk)}
                    stroke="currentColor"
                    className="text-emerald-400"
                    strokeWidth="0.6"
                    strokeDasharray="2 2"
                    vectorEffect="non-scaling-stroke"
                  />
                )}
              </svg>
            )}
            <div className="flex gap-3">
              {versions.map((version) => (
                <VersionCard key={version.version_id} version={version} onChanged={onChanged} />
              ))}
              {hasForecast && (
                <div className="w-[180px] shrink-0 rounded-xl border border-dashed border-emerald-400/30 bg-emerald-400/[0.03] p-4">
                  <div className="flex items-center gap-1.5 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-emerald-300">
                    <Telescope size={12} />
                    Next version
                  </div>
                  <div className="mt-1 text-[10.5px] text-slate-500">forecast if {forecast.fixes} fix{forecast.fixes === 1 ? "" : "es"} ship</div>
                  <div className="mt-3 text-2xl font-semibold text-white">{forecast.open}</div>
                  <div className="text-[10.5px] text-slate-500">open findings</div>
                  <div className="mt-2 text-xs text-slate-300">
                    Risk load <span className="font-mono text-emerald-300">{forecast.risk}</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

function VersionCard({ version, onChanged }: { version: ProductVersion; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const total = (version.by_priority?.HIGH ?? 0) + (version.by_priority?.MEDIUM ?? 0) + (version.by_priority?.LOW ?? 0);

  const change = async (field: "stage" | "status", value: string) => {
    setError(null);
    try {
      await updateVersion(version.version_id, { [field]: value || null });
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the version.");
    }
  };

  return (
    <div className={`w-[180px] shrink-0 rounded-xl border p-4 ${version.tested ? "border-slate-700 bg-inset" : "border-slate-800 bg-surface opacity-80"}`}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold text-white" title={versionLabel(version)}>
            v{version.version}
          </div>
          {version.build && <div className="truncate text-[10.5px] text-slate-500">build {version.build}</div>}
        </div>
        <button onClick={() => setEditing(!editing)} className="text-[10px] uppercase tracking-[0.12em] text-slate-500 hover:text-cyan-300">
          {editing ? "Done" : "Edit"}
        </button>
      </div>

      {editing ? (
        <div className="mt-3 space-y-2">
          <select className={ui.input} value={version.stage ?? ""} onChange={(e) => void change("stage", e.target.value)} aria-label="SDLC stage">
            <option value="">Stage not set</option>
            {SDLC_STAGES.map((s) => (
              <option key={s.stage} value={s.stage}>
                {s.label}
              </option>
            ))}
          </select>
          <select className={ui.input} value={version.status ?? ""} onChange={(e) => void change("status", e.target.value)} aria-label="Status">
            <option value="">Status not set</option>
            {VERSION_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          {error && <div className="text-[10.5px] text-red-300">{error}</div>}
        </div>
      ) : (
        <div className="mt-2 flex flex-wrap gap-1">
          <Chip>{stageLabel(version.stage)}</Chip>
          {version.status && <Chip>{version.status}</Chip>}
        </div>
      )}

      {version.tested ? (
        <>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-white">{version.open}</span>
            <span className="text-[10.5px] text-slate-500">open · risk {version.risk}</span>
          </div>
          <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-slate-800">
            {total > 0 &&
              (["HIGH", "MEDIUM", "LOW"] as const).map((level) => (
                <div key={level} className={PRIORITY_TONE[level]} style={{ width: `${((version.by_priority?.[level] ?? 0) / total) * 100}%` }} />
              ))}
          </div>
          <div className="mt-2 flex gap-3 font-mono text-[11px]">
            <span className="text-red-300">+{version.new ?? 0}</span>
            <span className="text-emerald-300">−{version.gone ?? 0}</span>
            {(version.introduced ?? 0) > 0 && <span className="text-slate-500" title="introduced in this version">◆{version.introduced}</span>}
          </div>
        </>
      ) : (
        <div className="mt-4 flex items-center gap-1.5 text-[11px] text-slate-500">
          <CircleDashed size={12} />
          Not tested yet
        </div>
      )}
    </div>
  );
}

function Chip({ children }: { children: ReactNode }) {
  return <span className="rounded border border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-400">{children}</span>;
}

// ------------------------------------------------------------ forecast

function Forecast({
  openNow,
  fixes,
  onToggle,
  onSuggested,
  riskNow,
  projectedRisk,
  onOpenFinding,
}: {
  openNow: TracedFinding[];
  fixes: Set<string>;
  onToggle: (id: string) => void;
  onSuggested: () => void;
  riskNow: number;
  projectedRisk: number;
  onOpenFinding: (id: string) => void;
}) {
  const drop = riskNow ? Math.round(((riskNow - projectedRisk) / riskNow) * 100) : 0;
  return (
    <section className={ui.panel}>
      <div className={`${ui.panelHeader} flex flex-wrap items-end justify-between gap-3`}>
        <div>
          <div className={ui.eyebrow}>
            <Telescope size={12} />
            What if
          </div>
          <h2 className={ui.sectionTitle}>The next version if these are fixed</h2>
          <p className={ui.sectionDescription}>Tick what the next release will fix. ASTRA suggests the open High findings.</p>
        </div>
        <div className="text-right">
          <div className="text-2xl font-semibold text-emerald-300">−{drop}%</div>
          <div className="text-[10.5px] text-slate-500">
            risk load {riskNow} → {projectedRisk}
          </div>
        </div>
      </div>
      {openNow.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-600">Nothing open in the latest tested version.</div>
      ) : (
        <>
          <ul className="max-h-[340px] divide-y divide-slate-800 overflow-auto">
            {openNow.map((finding) => (
              <li key={finding.finding_id} className="flex items-center gap-3 px-6 py-2.5">
                <input
                  type="checkbox"
                  checked={fixes.has(finding.finding_id)}
                  onChange={() => onToggle(finding.finding_id)}
                  className="h-3.5 w-3.5 accent-emerald-400"
                  aria-label={`Fix ${finding.title ?? "finding"} in the next version`}
                />
                <span className={`h-2 w-2 shrink-0 rounded-full ${PRIORITY_TONE[finding.priority]}`} />
                <button onClick={() => onOpenFinding(finding.finding_id)} className="min-w-0 flex-1 truncate text-left text-xs text-slate-200 hover:text-cyan-300">
                  {finding.title ?? finding.finding_id}
                </button>
                <span className="font-mono text-xs text-slate-400">{finding.astra_score ?? 0}</span>
              </li>
            ))}
          </ul>
          <div className="border-t border-slate-800 px-6 py-3">
            <button onClick={onSuggested} className="text-[11px] text-slate-500 hover:text-cyan-300">
              <Sparkles size={11} className="mr-1 inline" />
              Reset to ASTRA's suggestion
            </button>
          </div>
        </>
      )}
    </section>
  );
}

// ------------------------------------------------------------ funnel

function Funnel({ journey }: { journey: Journey }) {
  const max = Math.max(1, ...journey.funnel.map((row) => row.count));
  const staged = journey.funnel.reduce((sum, row) => sum + row.count, 0);
  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <Layers size={12} />
          SDLC
        </div>
        <h2 className={ui.sectionTitle}>Where vulnerabilities were caught</h2>
        <p className={ui.sectionDescription}>
          The earlier a vulnerability is found, the cheaper it is to fix. Production finds are the ones that escaped.
        </p>
      </div>
      <div className="space-y-2.5 p-6">
        {journey.funnel.map((row) => (
          <div key={row.stage} className="grid grid-cols-[110px_1fr_32px] items-center gap-3 text-xs">
            <span className={row.stage === "production" ? "text-red-300" : "text-slate-400"}>{row.label}</span>
            <div className="h-2.5 rounded bg-slate-800/60">
              <div
                className={`h-2.5 rounded ${row.stage === "production" ? "bg-red-400/70" : "bg-cyan-400/70"}`}
                style={{ width: `${(row.count / max) * 100}%` }}
              />
            </div>
            <span className="text-right font-mono text-slate-300">{row.count}</span>
          </div>
        ))}
        <p className="pt-2 text-[11.5px] leading-5 text-slate-500">
          {staged === 0
            ? "Set the SDLC stage when you upload a report, or on a version card, to fill this in."
            : `${journey.shift_left_percent}% of ${staged} traced finding${staged === 1 ? " was" : "s were"} found before production.`}
        </p>
      </div>
    </section>
  );
}

// ------------------------------------------------------------ traceability

function Traceability({ journey, onOpenFinding }: { journey: Journey; onOpenFinding: (id: string) => void }) {
  const versions = journey.versions;
  const versionById = Object.fromEntries(versions.map((v) => [v.version_id, v]));
  const featureById = Object.fromEntries(journey.features.map((f) => [f.feature_id, f]));

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <ArrowRight size={12} />
          Traceability
        </div>
        <h2 className={ui.sectionTitle}>Every vulnerability, version by version</h2>
        <p className={ui.sectionDescription}>
          <Dot className="bg-red-400" /> found in that version · <CheckCircle2 size={11} className="inline text-emerald-400" /> not
          found again · blank: not tested. Open a finding to record the feature, the cause or the fix.
        </p>
      </div>
      {journey.findings.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-600">No findings are linked to this product yet.</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase tracking-[0.14em] text-slate-500">
                <th className="px-6 py-2.5 font-semibold">Finding</th>
                {versions.map((v) => (
                  <th key={v.version_id} className="px-2 py-2.5 text-center font-semibold" title={versionLabel(v)}>
                    {v.version}
                  </th>
                ))}
                <th className="px-3 py-2.5 font-semibold">Feature</th>
                <th className="px-3 py-2.5 font-semibold">Introduced</th>
                <th className="px-3 py-2.5 font-semibold">Found</th>
                <th className="px-3 py-2.5 font-semibold">Fixed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {journey.findings.map((f) => {
                const found = f.found_version_id ? versionById[f.found_version_id] : null;
                const fixed = f.fixed_version_id ? versionById[f.fixed_version_id] : null;
                const introduced = f.introduced_version_id ? versionById[f.introduced_version_id] : null;
                return (
                  <tr key={f.finding_id} className="hover:bg-slate-800/20">
                    <td className="max-w-[320px] px-6 py-2.5">
                      <button onClick={() => onOpenFinding(f.finding_id)} className="flex min-w-0 items-center gap-2 text-left hover:text-cyan-300">
                        <Dot className={PRIORITY_TONE[f.priority]} />
                        <span className="truncate text-slate-200">{f.title ?? f.finding_id}</span>
                        <span className="font-mono text-slate-500">{f.astra_score ?? 0}</span>
                      </button>
                      {f.cause && <div className="mt-0.5 truncate pl-4 text-[10.5px] text-slate-500" title={f.cause}>Cause: {f.cause}</div>}
                    </td>
                    {versions.map((v) => (
                      <td key={v.version_id} className="px-2 py-2.5 text-center">
                        {f.states[v.version_id] === "present" ? (
                          <Dot className={PRIORITY_TONE[f.priority]} />
                        ) : f.states[v.version_id] === "absent" ? (
                          <CheckCircle2 size={12} className="inline text-emerald-400" />
                        ) : null}
                      </td>
                    ))}
                    <td className="px-3 py-2.5 text-slate-400">
                      {f.feature_id && featureById[f.feature_id] ? (
                        <>
                          {featureById[f.feature_id].name}
                          {featureById[f.feature_id].segment && <div className="text-[10.5px] text-slate-600">{featureById[f.feature_id].segment}</div>}
                        </>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-slate-400">{introduced ? versionLabel(introduced) : "—"}</td>
                    <td className="px-3 py-2.5 text-slate-400">
                      {found ? versionLabel(found) : "—"}
                      <div className="text-[10.5px] text-slate-600">{f.found_stage ? stageLabel(f.found_stage) : ""}</div>
                    </td>
                    <td className="px-3 py-2.5">
                      {f.reopened && !fixed ? (
                        <span className="inline-flex items-center gap-1 text-violet-300">
                          <RotateCcw size={11} /> Came back
                        </span>
                      ) : fixed ? (
                        <span className={f.fix_confirmed ? "text-emerald-300" : "text-amber-300"}>
                          {versionLabel(fixed)}
                          <div className="text-[10.5px] text-slate-600">{f.fix_confirmed ? "confirmed" : "likely, confirm on the finding"}</div>
                        </span>
                      ) : (
                        <span className="text-slate-600">open</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Dot({ className }: { className: string }) {
  return <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${className}`} />;
}

// ------------------------------------------------------------ features

function Features({ journey, onChanged }: { journey: Journey; onChanged: () => void }) {
  const [name, setName] = useState("");
  const [segment, setSegment] = useState("");
  const [introduced, setIntroduced] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const segments = Array.from(new Set(journey.features.map((f) => f.segment).filter(Boolean))) as string[];
  const versionById = Object.fromEntries(journey.versions.map((v) => [v.version_id, v]));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await addFeature(journey.product.product_id, { name, segment: segment || null, introduced_version_id: introduced || null });
      setName("");
      setSegment("");
      setIntroduced("");
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add the feature.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className={ui.panel}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <Layers size={12} />
          Features and segments
        </div>
        <h2 className={ui.sectionTitle}>What each part of the product carries</h2>
        <p className={ui.sectionDescription}>Each feature belongs to one segment (Payments, Accounts, Mobile app …).</p>
      </div>
      {journey.segments.length > 0 && (
        <div className="flex flex-wrap gap-2 border-b border-slate-800 px-6 py-4">
          {journey.segments.map((s) => (
            <div key={s.segment} className={`${ui.inset} px-3 py-2`}>
              <div className="text-xs font-medium text-slate-200">{s.segment}</div>
              <div className="text-[10.5px] text-slate-500">
                {s.open} open of {s.findings} · risk {s.risk}
              </div>
            </div>
          ))}
        </div>
      )}
      {journey.features.length > 0 && (
        <ul className="divide-y divide-slate-800">
          {journey.features.map((f) => (
            <li key={f.feature_id} className="flex items-center justify-between gap-3 px-6 py-2.5 text-xs">
              <div className="min-w-0">
                <div className="truncate text-slate-200">{f.name}</div>
                <div className="text-[10.5px] text-slate-500">
                  {f.segment ?? "No segment"}
                  {f.introduced_version_id && versionById[f.introduced_version_id] && ` · since ${versionLabel(versionById[f.introduced_version_id])}`}
                </div>
              </div>
              <div className="shrink-0 text-right text-[11px]">
                <span className={f.open ? "text-amber-300" : "text-slate-500"}>{f.open} open</span>
                <span className="text-slate-600"> / {f.findings}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={submit} className="grid gap-2 border-t border-slate-800 p-6 sm:grid-cols-2">
        <input className={ui.input} placeholder="Feature, e.g. One-click checkout" value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
        <input className={ui.input} placeholder="Segment, e.g. Payments" value={segment} onChange={(e) => setSegment(e.target.value)} list="journey-segments" maxLength={80} />
        <datalist id="journey-segments">
          {segments.map((s) => (
            <option key={s} value={s} />
          ))}
        </datalist>
        <select className={ui.input} value={introduced} onChange={(e) => setIntroduced(e.target.value)} aria-label="Introduced in version">
          <option value="">Introduced in (optional)</option>
          {journey.versions.map((v) => (
            <option key={v.version_id} value={v.version_id}>
              {versionLabel(v)}
            </option>
          ))}
        </select>
        <button className={ui.buttonPrimary} disabled={busy || !name.trim()}>
          <Plus size={13} />
          Add feature
        </button>
        {error && <div className={`${ui.error} sm:col-span-2`}>{error}</div>}
      </form>
    </section>
  );
}

function NewVersionForm({ productId, onAdded }: { productId: string; onAdded: () => void }) {
  const [version, setVersion] = useState("");
  const [build, setBuild] = useState("");
  const [stage, setStage] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await addVersion(productId, { version, build: build || null, stage: stage || null });
      setVersion("");
      setBuild("");
      setStage("");
      onAdded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add the version.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-2">
      <div className={ui.label}>New version or build</div>
      <div className="grid grid-cols-2 gap-2">
        <input className={ui.input} placeholder="Version, e.g. 1.6" value={version} onChange={(e) => setVersion(e.target.value)} required maxLength={40} />
        <input className={ui.input} placeholder="Build (optional)" value={build} onChange={(e) => setBuild(e.target.value)} maxLength={60} />
      </div>
      <select className={ui.input} value={stage} onChange={(e) => setStage(e.target.value)} aria-label="SDLC stage">
        <option value="">SDLC stage (optional)</option>
        {SDLC_STAGES.map((s) => (
          <option key={s.stage} value={s.stage}>
            {s.label}
          </option>
        ))}
      </select>
      {error && (
        <div className={`${ui.error} flex items-start gap-2`}>
          <AlertTriangle size={13} className="mt-0.5 shrink-0" />
          {error}
        </div>
      )}
      <button className={ui.buttonPrimary} disabled={busy || !version.trim()}>
        <Plus size={13} />
        Add version
      </button>
    </form>
  );
}
