import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ArrowRight, CornerDownLeft, FileSearch, Search, Zap } from "lucide-react";

import type { Finding } from "../api/findings";
import { effectivePriority } from "../api/findings";
import { visiblePages } from "../lib/routes";
import { getUser } from "../lib/auth";
import type { Page } from "../lib/routes";
import { PRIORITY_DOT } from "../lib/labels";

export interface PaletteAction {
  id: string;
  label: string;
  hint: string;
  icon: ReactNode;
  run: () => void;
}

interface Item {
  id: string;
  group: "Actions" | "Pages" | "Findings";
  label: string;
  hint: string;
  icon: ReactNode;
  run: () => void;
}

interface Props {
  open: boolean;
  onClose: () => void;
  findings: Finding[];
  actions: PaletteAction[];
  onNavigate: (page: Page, options?: { findingId?: string | null }) => void;
}

/** Every word of the query must appear somewhere in the text. */
function matches(query: string, text: string) {
  const haystack = text.toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => haystack.includes(word));
}

export default function CommandPalette({ open, onClose, findings, actions, onNavigate }: Props) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const items = useMemo<Item[]>(() => {
    const q = query.trim();
    const result: Item[] = [];

    for (const action of actions) {
      if (!q || matches(q, `${action.label} ${action.hint}`)) {
        result.push({ ...action, group: "Actions" });
      }
    }

    for (const info of visiblePages(getUser()?.role)) {
      if (!q || matches(q, `${info.title} ${info.hint} ${info.keywords ?? ""}`)) {
        result.push({
          id: `page-${info.page}`,
          group: "Pages",
          label: info.title,
          hint: info.hint,
          icon: <ArrowRight size={14} />,
          run: () => onNavigate(info.page),
        });
      }
    }

    if (q) {
      const found = findings
        .filter((finding) =>
          matches(
            q,
            [finding.cve_id, finding.title, finding.asset_name, finding.asset_ip, finding.finding_id]
              .filter(Boolean)
              .join(" "),
          ),
        )
        .slice(0, 8);
      for (const finding of found) {
        const priority = effectivePriority(finding);
        result.push({
          id: `finding-${finding.finding_id}`,
          group: "Findings",
          label: finding.cve_id ?? finding.title ?? finding.finding_id,
          hint: `${priority} · ${finding.asset_name}${finding.title && finding.cve_id ? ` · ${finding.title}` : ""}`,
          icon: <span className={`m-1 block h-2 w-2 rounded-full ${PRIORITY_DOT[priority]}`} />,
          run: () => onNavigate("findings", { findingId: finding.finding_id }),
        });
      }
    }
    return result;
  }, [actions, findings, onNavigate, query]);

  // Reset when the palette opens.
  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => {
      setQuery("");
      setActive(0);
      inputRef.current?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [open]);

  useEffect(() => {
    listRef.current
      ?.querySelector(`[data-index="${active}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [active]);

  if (!open) return null;

  const choose = (item: Item | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => Math.min(index + 1, items.length - 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(index - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(items[active]);
    } else if (event.key === "Escape") {
      onClose();
    }
  };

  let lastGroup = "";

  return (
    <div className="fixed inset-0 z-[70] flex items-start justify-center px-4 pt-[12vh]">
      <button
        type="button"
        aria-label="Close command palette"
        className="animate-fade absolute inset-0 bg-black/50 backdrop-blur-sm"
        onClick={onClose}
      />

      <div
        role="dialog"
        aria-label="Command palette"
        className="animate-pop relative w-full max-w-xl overflow-hidden rounded-2xl border border-slate-800 bg-surface shadow-2xl shadow-black/40"
        onKeyDown={onKeyDown}
      >
        <div className="flex items-center gap-3 border-b border-slate-800 px-4">
          <Search size={16} className="shrink-0 text-slate-500" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActive(0);
            }}
            placeholder="Search pages, findings, CVEs, assets or actions..."
            className="h-14 flex-1 bg-transparent text-sm text-slate-200 outline-none placeholder:text-slate-600 focus-visible:outline-none"
          />
          <kbd>Esc</kbd>
        </div>

        <div ref={listRef} className="max-h-[52vh] overflow-y-auto p-2">
          {items.length === 0 && (
            <div className="flex flex-col items-center gap-2 py-10 text-center">
              <FileSearch size={22} className="text-slate-600" />
              <div className="text-sm text-slate-400">Nothing matches “{query}”</div>
              <div className="text-xs text-slate-600">Try a CVE ID, asset name or page.</div>
            </div>
          )}

          {items.map((item, index) => {
            const header = item.group !== lastGroup ? item.group : null;
            lastGroup = item.group;
            return (
              <div key={item.id}>
                {header && (
                  <div className="px-3 pb-1.5 pt-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                    {header}
                  </div>
                )}
                <button
                  type="button"
                  data-index={index}
                  onMouseMove={() => setActive(index)}
                  onClick={() => choose(item)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition ${
                    index === active ? "bg-cyan-400/[0.08] text-cyan-200" : "text-slate-300"
                  }`}
                >
                  <span
                    className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border ${
                      index === active
                        ? "border-cyan-400/25 text-cyan-300"
                        : "border-slate-800 text-slate-500"
                    }`}
                  >
                    {item.icon}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm">{item.label}</span>
                    <span className="block truncate text-[11px] text-slate-500">{item.hint}</span>
                  </span>
                  {index === active && <CornerDownLeft size={13} className="shrink-0 text-cyan-400/70" />}
                </button>
              </div>
            );
          })}
        </div>

        <div className="flex items-center gap-4 border-t border-slate-800 px-4 py-2.5 text-[10.5px] text-slate-600">
          <span className="flex items-center gap-1.5">
            <kbd>↑</kbd>
            <kbd>↓</kbd> move
          </span>
          <span className="flex items-center gap-1.5">
            <kbd>Enter</kbd> open
          </span>
          <span className="ml-auto flex items-center gap-1.5">
            <Zap size={11} className="text-cyan-400/60" />
            ASTRA command palette
          </span>
        </div>
      </div>
    </div>
  );
}
