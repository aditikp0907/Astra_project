import { useMemo, useState } from "react";
import type { ReactNode } from "react";

import { effectivePriority } from "../api/findings";
import type { Finding, Priority } from "../api/findings";

/**
 * How the findings of an assessment relate: which assets carry them,
 * which weaknesses (CWE) and CVEs they share, and which carry threat
 * evidence. Two layouts:
 *
 * - "mindmap": the assessment as the central topic, assets as branches
 *   to the left and right, findings as leaves; dashed links join findings
 *   that share a CWE or CVE.
 * - "flow": columns. Asset -> finding -> weakness / CVE -> threat signal,
 *   with shared weaknesses and signals drawn once.
 *
 * Pure SVG with an explicit palette, so the same drawing works in the
 * app (theme colours) and in the exported report (print colours).
 */

export interface MapPalette {
  text: string;
  muted: string;
  line: string;
  surface: string;
  centre: string;
  centreText: string;
  asset: string;
  link: string;
  priority: Record<Priority, string>;
  kev: string;
  exploited: string;
}

// eslint-disable-next-line react-refresh/only-export-components
export const THEME_PALETTE: MapPalette = {
  text: "var(--color-slate-200)",
  muted: "var(--color-slate-500)",
  line: "var(--color-slate-700)",
  surface: "var(--color-surface)",
  centre: "var(--color-cyan-400)",
  centreText: "#ffffff",
  asset: "var(--color-cyan-300)",
  link: "var(--color-violet-400)",
  priority: {
    HIGH: "var(--color-red-400)",
    MEDIUM: "var(--color-amber-400)",
    LOW: "var(--color-emerald-400)",
  },
  kev: "var(--color-red-400)",
  exploited: "var(--color-violet-400)",
};

// eslint-disable-next-line react-refresh/only-export-components
export const PRINT_PALETTE: MapPalette = {
  text: "#1b2436",
  muted: "#616d85",
  line: "#c6cdd9",
  surface: "#ffffff",
  centre: "#2145d6",
  centreText: "#ffffff",
  asset: "#2145d6",
  link: "#7c3aed",
  priority: { HIGH: "#d92d20", MEDIUM: "#dc8a06", LOW: "#12a15d" },
  kev: "#d92d20",
  exploited: "#7c3aed",
};

const MAX_FINDINGS = 48;

interface MapProps {
  findings: Finding[];
  mode: "mindmap" | "flow";
  palette?: MapPalette;
  centreLabel?: string;
  /** All branches on one side: a portrait shape for printed pages. */
  oneSided?: boolean;
  onOpen?: (findingId: string) => void;
}

export default function RelationshipMap({
  findings,
  mode,
  palette = THEME_PALETTE,
  centreLabel = "Assessment",
  oneSided = false,
  onOpen,
}: MapProps) {
  const shown = useMemo(
    () =>
      [...findings]
        .sort((a, b) => b.astra_score - a.astra_score)
        .slice(0, MAX_FINDINGS),
    [findings],
  );

  if (shown.length === 0) {
    return (
      <div style={{ padding: "40px 0", textAlign: "center", fontSize: 12, color: palette.muted }}>
        No findings to map.
      </div>
    );
  }

  return (
    <div>
      {mode === "mindmap" ? (
        <MindMap findings={shown} palette={palette} centreLabel={centreLabel} oneSided={oneSided} onOpen={onOpen} />
      ) : (
        <FlowMap findings={shown} palette={palette} onOpen={onOpen} />
      )}
      <Legend palette={palette} mode={mode} />
      {findings.length > shown.length && (
        <p style={{ marginTop: 8, textAlign: "center", fontSize: 11, color: palette.muted }}>
          Showing the {shown.length} highest-scoring of {findings.length} findings.
        </p>
      )}
    </div>
  );
}

// ============================================================
// Shared helpers
// ============================================================

function assetKey(finding: Finding): string {
  return finding.asset_name || finding.asset_ip || finding.hostname || "Unknown asset";
}

function truncate(text: string, length: number): string {
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

/**
 * Split a label over up to `maxLines` lines of about `perLine` characters,
 * breaking after spaces, dots, hyphens or slashes ("shop.contoso-" /
 * "retail.example"), so names are shown in full instead of cut.
 */
function wrapLabel(text: string, perLine: number, maxLines = 2): string[] {
  const parts = text.match(/[^s.-/]+[s.-/]*|[s.-/]+/g) ?? [text];
  const lines: string[] = [];
  let line = "";
  for (const part of parts) {
    if (line && (line + part).trimEnd().length > perLine) {
      lines.push(line.trimEnd());
      line = "";
    }
    line += part;
    while (line.length > perLine + 4) {
      lines.push(line.slice(0, perLine));
      line = line.slice(perLine);
    }
  }
  if (line.trim()) lines.push(line.trimEnd());
  if (lines.length <= maxLines) return lines;
  const kept = lines.slice(0, maxLines);
  kept[maxLines - 1] = truncate(`${kept[maxLines - 1]} ${lines.slice(maxLines).join(" ")}`, perLine);
  return kept;
}

function findingTitle(finding: Finding): string {
  return finding.title || finding.cve_id || finding.finding_id;
}

/** CWE and CVE identifiers a finding carries (primary and related CVEs). */
function identifiers(finding: Finding): string[] {
  const ids = new Set<string>();
  if (finding.cwe_id) ids.add(finding.cwe_id);
  if (finding.cve_id) ids.add(finding.cve_id);
  for (const related of finding.report.related_cves) ids.add(related.cve_id);
  return [...ids];
}

// ============================================================
// Mind map
// ============================================================

const ASSET_GAP = 0.7; // extra rows between asset groups
const ASSET_X = 205; // centre of the asset topics
const LEAF_X = 375; // finding nodes
const TITLE_CHARS = 30;
const CHAR_WIDTH = 8; // generous glyph width at 13.5px semibold, for layout bounds

type Side = 1 | -1;

interface MindAsset {
  key: string;
  side: Side;
  x: number;
  y: number;
  count: number;
  exposed: boolean;
}

interface MindLeaf {
  finding: Finding;
  asset: string;
  side: Side;
  x: number;
  y: number;
  radius: number;
  priority: Priority;
  meta: string;
}

function MindMap({
  findings,
  palette,
  centreLabel,
  oneSided,
  onOpen,
}: {
  findings: Finding[];
  palette: MapPalette;
  centreLabel: string;
  oneSided: boolean;
  onOpen?: (findingId: string) => void;
}) {
  const [hover, setHover] = useState<string | null>(null);

  const layout = useMemo(() => {
    // Vertical space per finding: roomier when there are few.
    // Titles may wrap onto two lines, so leave room for three text lines.
    const ROW = findings.length <= 12 ? 64 : 52;

    // Group by asset; place the largest groups first, each on the side
    // that has fewer findings so far, so the two halves balance.
    const groups = new Map<string, Finding[]>();
    for (const finding of findings) {
      const key = assetKey(finding);
      groups.set(key, [...(groups.get(key) ?? []), finding]);
    }
    const ordered = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
    const sides: Record<Side, [string, Finding[]][]> = { 1: [], [-1]: [] } as Record<Side, [string, Finding[]][]>;
    const load = { 1: 0, [-1]: 0 } as Record<Side, number>;
    for (const entry of ordered) {
      const side: Side = oneSided || load[1] <= load[-1] ? 1 : -1;
      sides[side].push(entry);
      load[side] += entry[1].length + ASSET_GAP;
    }

    const assets: MindAsset[] = [];
    const leaves: MindLeaf[] = [];

    for (const side of [1, -1] as Side[]) {
      const groupsOnSide = sides[side];
      const rows =
        groupsOnSide.reduce((sum, [, group]) => sum + group.length, 0) +
        Math.max(groupsOnSide.length - 1, 0) * ASSET_GAP;
      let y = (-(rows - 1) * ROW) / 2;

      for (const [key, group] of groupsOnSide) {
        const sorted = [...group].sort((a, b) => b.astra_score - a.astra_score);
        const firstY = y;
        for (const finding of sorted) {
          leaves.push({
            finding,
            asset: key,
            side,
            x: side * LEAF_X,
            y,
            radius: 6 + (finding.astra_score / 100) * 6,
            priority: effectivePriority(finding),
            meta: [
              finding.cve_id ?? finding.cwe_id,
              finding.kev_listed ? "KEV" : null,
              finding.report.exploitation_demonstrated ? "exploited in test" : null,
              `score ${finding.astra_score}`,
            ]
              .filter(Boolean)
              .join(" · "),
          });
          y += ROW;
        }
        assets.push({
          key,
          side,
          x: side * ASSET_X,
          y: (firstY + y - ROW) / 2,
          count: group.length,
          exposed: group.some((finding) => finding.internet_facing === true),
        });
        y += ASSET_GAP * ROW;
      }
    }

    // Findings that share a CWE or CVE.
    const byId = new Map<string, number[]>();
    leaves.forEach((leaf, index) => {
      for (const id of identifiers(leaf.finding)) {
        byId.set(id, [...(byId.get(id) ?? []), index]);
      }
    });
    const links: { a: number; b: number; label: string }[] = [];
    const seen = new Set<string>();
    for (const [id, members] of byId) {
      for (let i = 0; i < members.length - 1; i += 1) {
        const pair = `${members[i]}-${members[i + 1]}`;
        if (seen.has(pair)) continue;
        seen.add(pair);
        links.push({ a: members[i], b: members[i + 1], label: id });
      }
    }

    const labelWidth = TITLE_CHARS * CHAR_WIDTH;
    const halfWidth = LEAF_X + 24 + labelWidth;
    const usedLeft = sides[-1].length > 0;
    const halfHeight = Math.max(
      ...leaves.map((leaf) => Math.abs(leaf.y) + ROW / 2 + 6),
      90,
    );
    const left = usedLeft ? -halfWidth : -90;
    const viewBox = `${left} ${-halfHeight} ${halfWidth - left} ${halfHeight * 2}`;

    return { assets, leaves, links, viewBox };
  }, [findings, oneSided]);

  const { assets, leaves, links, viewBox } = layout;

  const active = useMemo(() => {
    if (!hover) return null;
    const set = new Set<string>([hover]);
    const hovered = leaves.find((leaf) => leaf.finding.finding_id === hover);
    if (hovered) set.add(hovered.asset);
    for (const leaf of leaves) if (leaf.asset === hover) set.add(leaf.finding.finding_id);
    for (const link of links) {
      const a = leaves[link.a].finding.finding_id;
      const b = leaves[link.b].finding.finding_id;
      if (a === hover || b === hover) {
        set.add(a);
        set.add(b);
      }
    }
    return set;
  }, [hover, leaves, links]);
  const dim = (id: string) => (active && !active.has(id) ? 0.16 : 1);

  const highCount = leaves.filter((leaf) => leaf.priority === "HIGH").length;
  const assetWidth = 168;

  return (
    <svg
      viewBox={viewBox}
      style={{ width: "100%", height: "auto", fontFamily: "Inter, 'Segoe UI', sans-serif" }}
      role="img"
      aria-label="Mind map: the assessment, its assets and their findings, with shared weaknesses linked"
    >
      {/* Shared CWE / CVE links, drawn on the inner side of the leaves */}
      {links.map((link, index) => {
        const a = leaves[link.a];
        const b = leaves[link.b];
        const both = active?.has(a.finding.finding_id) && active?.has(b.finding.finding_id);
        const ax = a.x - a.side * (a.radius + 2);
        const bx = b.x - b.side * (b.radius + 2);
        const path =
          a.side === b.side
            ? `M ${ax} ${a.y} C ${ax - a.side * 70} ${a.y} ${bx - b.side * 70} ${b.y} ${bx} ${b.y}`
            : `M ${ax} ${a.y} C ${ax * 0.35} ${a.y} ${bx * 0.35} ${b.y} ${bx} ${b.y}`;
        return (
          <path
            key={`link-${index}`}
            d={path}
            fill="none"
            stroke={palette.link}
            strokeWidth={1.5}
            strokeDasharray="5 4"
            opacity={active ? (both ? 0.95 : 0.05) : 0.55}
          >
            <title>{`Both involve ${link.label}`}</title>
          </path>
        );
      })}

      {/* Branches: centre -> asset -> finding */}
      {assets.map((asset) => {
        const startX = asset.side * 70;
        const endX = asset.x - asset.side * (assetWidth / 2);
        return (
          <path
            key={`trunk-${asset.key}`}
            d={`M ${startX} 0 C ${(startX + endX) / 2} 0 ${(startX + endX) / 2} ${asset.y} ${endX} ${asset.y}`}
            fill="none"
            stroke={palette.asset}
            strokeWidth={3}
            strokeLinecap="round"
            opacity={0.5 * dim(asset.key)}
          />
        );
      })}
      {leaves.map((leaf) => {
        const asset = assets.find((item) => item.key === leaf.asset)!;
        const startX = asset.x + asset.side * (assetWidth / 2);
        const endX = leaf.x - leaf.side * leaf.radius;
        const midX = (startX + endX) / 2;
        return (
          <path
            key={`branch-${leaf.finding.finding_id}`}
            d={`M ${startX} ${asset.y} C ${midX} ${asset.y} ${midX} ${leaf.y} ${endX} ${leaf.y}`}
            fill="none"
            stroke={palette.priority[leaf.priority]}
            strokeWidth={2}
            opacity={0.55 * dim(leaf.finding.finding_id)}
          />
        );
      })}

      {/* Centre topic */}
      {(() => {
        const lines = wrapLabel(centreLabel, 18);
        const extra = (lines.length - 1) * 17;
        return (
          <>
            <rect x={-82} y={-34 - extra / 2} width={164} height={68 + extra} rx={18} fill={palette.centre} />
            <text x={0} y={-5 - extra / 2} textAnchor="middle" fontSize={15} fontWeight={750} fill={palette.centreText}>
              {lines.map((line, index) => (
                <tspan key={index} x={0} dy={index === 0 ? 0 : 17}>
                  {line}
                </tspan>
              ))}
            </text>
          </>
        );
      })()}
      <text x={0} y={15 + ((wrapLabel(centreLabel, 18).length - 1) * 17) / 2} textAnchor="middle" fontSize={11} fill={palette.centreText} opacity={0.88}>
        {leaves.length} findings · {highCount} high
      </text>

      {/* Asset topics */}
      {assets.map((asset) => {
        const lines = wrapLabel(asset.key, 24);
        const extra = (lines.length - 1) * 14;
        return (
        <g
          key={`asset-${asset.key}`}
          opacity={dim(asset.key)}
          onMouseEnter={() => setHover(asset.key)}
          onMouseLeave={() => setHover(null)}
        >
          <rect
            x={asset.x - assetWidth / 2}
            y={asset.y - 20 - extra / 2}
            width={assetWidth}
            height={40 + extra}
            rx={10}
            fill={palette.surface}
            stroke={palette.asset}
            strokeWidth={2}
          />
          <text x={asset.x} y={asset.y - 3 - extra / 2} textAnchor="middle" fontSize={12} fontWeight={700} fill={palette.text}>
            {lines.map((line, index) => (
              <tspan key={index} x={asset.x} dy={index === 0 ? 0 : 14}>
                {line}
              </tspan>
            ))}
          </text>
          <text x={asset.x} y={asset.y + 12 + extra / 2} textAnchor="middle" fontSize={10} fill={palette.muted}>
            {asset.count} finding{asset.count === 1 ? "" : "s"}
            {asset.exposed ? " · internet-facing" : ""}
          </text>
          <title>{`${asset.key}: ${asset.count} finding(s)${asset.exposed ? " · internet-facing" : ""}`}</title>
        </g>
        );
      })}

      {/* Findings */}
      {leaves.map((leaf) => {
        const id = leaf.finding.finding_id;
        const textX = leaf.x + leaf.side * (leaf.radius + 9);
        const anchor = leaf.side === 1 ? "start" : "end";
        return (
          <g
            key={`finding-${id}`}
            opacity={dim(id)}
            onMouseEnter={() => setHover(id)}
            onMouseLeave={() => setHover(null)}
            onClick={() => onOpen?.(id)}
            style={{ cursor: onOpen ? "pointer" : "default" }}
          >
            {leaf.finding.kev_listed && (
              <circle cx={leaf.x} cy={leaf.y} r={leaf.radius + 4} fill="none" stroke={palette.kev} strokeWidth={2} />
            )}
            <circle cx={leaf.x} cy={leaf.y} r={leaf.radius} fill={palette.priority[leaf.priority]} stroke={palette.surface} strokeWidth={2} />
            {leaf.finding.report.exploitation_demonstrated && (
              <circle
                cx={leaf.x + leaf.radius * 0.75}
                cy={leaf.y - leaf.radius * 0.75}
                r={4.2}
                fill={palette.exploited}
                stroke={palette.surface}
                strokeWidth={1.5}
              />
            )}
            {(() => {
              const lines = wrapLabel(findingTitle(leaf.finding), TITLE_CHARS);
              const shift = (lines.length - 1) * 8;
              return (
                <>
                  <text x={textX} y={leaf.y - 2 - shift} textAnchor={anchor} fontSize={13.5} fontWeight={650} fill={palette.text}>
                    {lines.map((line, index) => (
                      <tspan key={index} x={textX} dy={index === 0 ? 0 : 16}>
                        {line}
                      </tspan>
                    ))}
                  </text>
                </>
              );
            })()}
            <text x={textX} y={leaf.y + 13 + (wrapLabel(findingTitle(leaf.finding), TITLE_CHARS).length - 1) * 8} textAnchor={anchor} fontSize={11} fill={palette.muted}>
              {leaf.meta}
            </text>
            <title>
              {`${findingTitle(leaf.finding)}\n${leaf.priority} · ASTRA ${leaf.finding.astra_score}` +
                `${leaf.finding.cve_id ? `\n${leaf.finding.cve_id}` : ""}` +
                `${leaf.finding.cwe_id ? `\n${leaf.finding.cwe_id}` : ""}` +
                `${leaf.finding.kev_listed ? "\nListed in CISA KEV" : ""}` +
                `${leaf.finding.report.exploitation_demonstrated ? "\nExploited during the assessment" : ""}`}
            </title>
          </g>
        );
      })}
    </svg>
  );
}

// ============================================================
// Flow view
// ============================================================

type Column = 0 | 1 | 2 | 3;

interface FlowNode {
  id: string;
  column: Column;
  label: string;
  sub?: string;
  color: string;
  findingId?: string;
}

const COLUMN_TITLES = ["Assets", "Findings", "Weaknesses & CVEs", "Threat evidence"];

function FlowMap({
  findings,
  palette,
  onOpen,
}: {
  findings: Finding[];
  palette: MapPalette;
  onOpen?: (findingId: string) => void;
}) {
  const [hover, setHover] = useState<string | null>(null);

  const graph = useMemo(() => {
    const nodes = new Map<string, FlowNode>();
    const edges: { from: string; to: string; color: string }[] = [];

    const sorted = [...findings].sort(
      (a, b) => assetKey(a).localeCompare(assetKey(b)) || b.astra_score - a.astra_score,
    );

    for (const finding of sorted) {
      const asset = `asset:${assetKey(finding)}`;
      if (!nodes.has(asset)) {
        nodes.set(asset, {
          id: asset,
          column: 0,
          label: assetKey(finding),
          sub: finding.internet_facing === true ? "internet-facing" : finding.internet_facing === false ? "internal" : undefined,
          color: palette.asset,
        });
      }
      const priority = effectivePriority(finding);
      const id = `finding:${finding.finding_id}`;
      nodes.set(id, {
        id,
        column: 1,
        label: findingTitle(finding),
        sub: `${priority} · ${finding.astra_score}`,
        color: palette.priority[priority],
        findingId: finding.finding_id,
      });
      edges.push({ from: asset, to: id, color: palette.priority[priority] });

      for (const weakness of identifiers(finding)) {
        const key = `id:${weakness}`;
        if (!nodes.has(key)) {
          nodes.set(key, {
            id: key,
            column: 2,
            label: weakness,
            sub: weakness.startsWith("CWE") ? "weakness" : "vulnerability",
            color: palette.link,
          });
        }
        edges.push({ from: id, to: key, color: palette.line });
      }

      const signals: [string, string, string][] = [];
      if (finding.kev_listed) signals.push(["kev", "Listed in CISA KEV", palette.kev]);
      if (finding.report.exploitation_demonstrated)
        signals.push(["exploited", "Exploited during test", palette.exploited]);
      if ((finding.epss_score ?? 0) >= 0.1)
        signals.push(["epss", "EPSS ≥ 10%", palette.priority.MEDIUM]);
      // The confirmed technique, else ASTRA's suggested way in.
      const technique =
        finding.attack_technique ??
        finding.report.attack_mappings.find((mapping) => mapping.role === "exploitation_technique")?.technique_id;
      if (technique) {
        const name = finding.report.attack_mappings.find((mapping) => mapping.technique_id === technique)?.name;
        signals.push([`attack:${technique}`, `ATT&CK ${technique}${name ? ` ${name}` : ""}`, palette.muted]);
      }
      for (const [key, label, color] of signals) {
        const signal = `signal:${key}`;
        if (!nodes.has(signal)) {
          nodes.set(signal, { id: signal, column: 3, label, color });
        }
        edges.push({ from: id, to: signal, color });
      }
    }

    const columns: FlowNode[][] = [[], [], [], []];
    for (const node of nodes.values()) columns[node.column].push(node);

    const rowHeight = 40;
    const rows = Math.max(...columns.map((column) => column.length), 1);
    const height = rows * rowHeight + 60;
    const xs = [20, 300, 620, 860];
    const widths = [210, 250, 170, 170];
    const position = new Map<string, { x: number; y: number; w: number }>();

    columns.forEach((column, index) => {
      const offset = 50 + ((rows - column.length) * rowHeight) / 2;
      column.forEach((node, row) => {
        position.set(node.id, { x: xs[index], y: offset + row * rowHeight, w: widths[index] });
      });
    });

    return { columns, edges, position, height, xs, widths };
  }, [findings, palette]);

  const connected = useMemo(() => {
    if (!hover) return null;
    const set = new Set<string>([hover]);
    // Expand from the hovered node through findings to everything they touch.
    const findingIds = new Set<string>();
    for (const edge of graph.edges) {
      if (edge.from === hover && edge.to.startsWith("finding:")) findingIds.add(edge.to);
      if (edge.to === hover && edge.from.startsWith("finding:")) findingIds.add(edge.from);
    }
    if (hover.startsWith("finding:")) findingIds.add(hover);
    for (const edge of graph.edges) {
      if (findingIds.has(edge.from) || findingIds.has(edge.to)) {
        set.add(edge.from);
        set.add(edge.to);
      }
    }
    return set;
  }, [hover, graph.edges]);

  const { columns, edges, position, height, xs, widths } = graph;
  const opacity = (id: string) => (connected && !connected.has(id) ? 0.15 : 1);

  return (
    <svg
      viewBox={`0 0 1050 ${height}`}
      style={{ width: "100%", height: "auto", fontFamily: "Inter, 'Segoe UI', sans-serif" }}
      role="img"
      aria-label="Relationship flow from assets to findings, weaknesses and threat evidence"
    >
      {COLUMN_TITLES.map((title, index) => (
        <text
          key={title}
          x={xs[index]}
          y={22}
          fontSize={11}
          fontWeight={700}
          letterSpacing={1.4}
          fill={palette.muted}
        >
          {title.toUpperCase()}
        </text>
      ))}

      {edges.map((edge, index) => {
        const from = position.get(edge.from)!;
        const to = position.get(edge.to)!;
        const x1 = from.x + from.w;
        const y1 = from.y + 14;
        const x2 = to.x;
        const y2 = to.y + 14;
        const mid = (x1 + x2) / 2;
        const on = !connected || (connected.has(edge.from) && connected.has(edge.to));
        return (
          <path
            key={`edge-${index}`}
            d={`M ${x1} ${y1} C ${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`}
            fill="none"
            stroke={edge.color}
            strokeWidth={on && connected ? 2 : 1.3}
            opacity={on ? 0.6 : 0.06}
          />
        );
      })}

      {columns.flat().map((node) => {
        const pos = position.get(node.id)!;
        const clickable = Boolean(node.findingId && onOpen);
        return (
          <g
            key={node.id}
            opacity={opacity(node.id)}
            onMouseEnter={() => setHover(node.id)}
            onMouseLeave={() => setHover(null)}
            onClick={() => node.findingId && onOpen?.(node.findingId)}
            style={{ cursor: clickable ? "pointer" : "default" }}
          >
            <rect
              x={pos.x}
              y={pos.y}
              width={pos.w}
              height={28}
              rx={7}
              fill={palette.surface}
              stroke={node.color}
              strokeWidth={1.4}
            />
            <rect x={pos.x} y={pos.y} width={5} height={28} rx={2} fill={node.color} />
            <text x={pos.x + 13} y={pos.y + (node.sub ? 12 : 18)} fontSize={11.5} fontWeight={600} fill={palette.text}>
              {truncate(node.label, Math.floor((widths[node.column] - 16) / 6.2))}
            </text>
            {node.sub && (
              <text x={pos.x + 13} y={pos.y + 23} fontSize={9.5} fill={palette.muted}>
                {node.sub}
              </text>
            )}
            <title>{node.sub ? `${node.label} · ${node.sub}` : node.label}</title>
          </g>
        );
      })}
    </svg>
  );
}

// ============================================================
// Legend
// ============================================================

function Legend({ palette, mode }: { palette: MapPalette; mode: "mindmap" | "flow" }) {
  // Inline styles only: the legend is also exported into the report file.
  const item = (swatch: ReactNode, label: string) => (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
      {swatch}
      {label}
    </span>
  );
  const dot = (color: string) => (
    <span style={{ display: "inline-block", width: 10, height: 10, borderRadius: 99, background: color }} />
  );
  return (
    <div
      style={{
        marginTop: 12,
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        justifyContent: "center",
        gap: "8px 20px",
        fontSize: 11,
        color: palette.muted,
      }}
    >
      {item(dot(palette.priority.HIGH), "High")}
      {item(dot(palette.priority.MEDIUM), "Medium")}
      {item(dot(palette.priority.LOW), "Low")}
      {mode === "mindmap" && (
        <>
          {item(
            <span style={{ display: "inline-block", width: 12, height: 12, borderRadius: 99, border: `2px solid ${palette.kev}` }} />,
            "Ring: listed in CISA KEV",
          )}
          {item(dot(palette.exploited), "Exploited during the test")}
          {item(
            <span style={{ display: "inline-block", width: 20, borderTop: `2px dashed ${palette.link}` }} />,
            "Shares a CWE or CVE",
          )}
          {item(<span>Node size</span>, "= ASTRA score")}
        </>
      )}
      {mode === "flow" && item(<span>Hover</span>, "a node to trace its relationships")}
    </div>
  );
}
