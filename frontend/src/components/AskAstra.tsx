import { useEffect, useRef, useState } from "react";
import { ArrowRight, CornerDownLeft, RotateCcw, X } from "lucide-react";

import type { Finding } from "../api/findings";
import { effectivePriority } from "../api/findings";
import { STARTER_QUESTIONS, answer } from "../lib/ask";
import type { AskAnswer, AskContext } from "../lib/ask";
import type { Page } from "../lib/routes";
import { AstraMark } from "./AstraMark";
import { KevBadge, PriorityBadge } from "./Badges";

interface Message {
  id: number;
  role: "user" | "astra";
  text: string;
  answer?: AskAnswer;
}

interface Props {
  open: boolean;
  /** A question to ask as soon as the panel opens; the nonce re-triggers it. */
  seed: { question: string; nonce: number } | null;
  context: AskContext;
  onClose: () => void;
  onNavigate: (page: Page, options?: { findingId?: string | null; view?: string | null }) => void;
}

/** A brief scan while the query resolves, then reveals the answer. */
function Resolving({ onDone }: { onDone: () => void }) {
  const done = useRef(onDone);
  useEffect(() => {
    done.current = onDone;
  });

  useEffect(() => {
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const timer = window.setTimeout(() => done.current(), reduced ? 0 : 520);
    return () => window.clearTimeout(timer);
  }, []);

  return (
    <div className="space-y-2 py-1" aria-label="Resolving query">
      <div className="relative h-0.5 overflow-hidden rounded-full bg-slate-800">
        <div className="scan-line absolute inset-y-0 w-1/3 bg-cyan-400" />
      </div>
      <div className="font-mono text-[11px] text-slate-500">Querying findings and risk decisions…</div>
    </div>
  );
}

function FindingCard({ finding, onOpen }: { finding: Finding; onOpen: () => void }) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className="lift group flex w-full items-center gap-3 rounded-lg border border-slate-800 bg-surface px-3.5 py-2.5 text-left"
    >
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="truncate text-[13px] font-medium text-slate-200">{finding.cve_id ?? finding.title}</span>
          {finding.kev_listed && <KevBadge />}
        </div>
        <div className="mt-0.5 truncate text-[11.5px] text-slate-500">
          {finding.asset_name}
          {finding.cve_id && finding.title ? ` · ${finding.title}` : ""}
        </div>
      </div>
      <span className="font-mono text-sm font-semibold text-slate-200">{finding.astra_score}</span>
      <PriorityBadge priority={effectivePriority(finding)} size="sm" />
      <ArrowRight size={13} className="shrink-0 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-cyan-400" />
    </button>
  );
}

export default function AskAstra({ open, seed, context, onClose, onNavigate }: Props) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [typing, setTyping] = useState<number | null>(null);
  const nextId = useRef(1);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const lastSeed = useRef<number | null>(null);

  const ask = (question: string) => {
    const trimmed = question.trim();
    if (!trimmed) return;
    const reply = answer(trimmed, context);
    const userId = nextId.current++;
    const astraId = nextId.current++;
    setMessages((current) => [
      ...current,
      { id: userId, role: "user", text: trimmed },
      { id: astraId, role: "astra", text: reply.text, answer: reply },
    ]);
    setTyping(astraId);
    setInput("");
  };

  // Ask the seeded question once per nonce.
  useEffect(() => {
    if (!open || !seed || lastSeed.current === seed.nonce) return;
    lastSeed.current = seed.nonce;
    const frame = requestAnimationFrame(() => ask(seed.question));
    return () => cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, seed]);

  useEffect(() => {
    if (open) {
      const frame = requestAnimationFrame(() => inputRef.current?.focus());
      return () => cancelAnimationFrame(frame);
    }
  }, [open]);

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, typing]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const go = (page: Page, options?: { findingId?: string | null; view?: string | null }) => {
    onNavigate(page, options);
  };

  return (
    <aside
      className="animate-drawer fixed inset-y-0 right-0 z-[66] flex w-full max-w-[460px] flex-col border-l border-slate-800 bg-canvas shadow-2xl"
      aria-label="Ask ASTRA"
    >
      <header className="flex items-center justify-between gap-3 border-b border-slate-800 bg-sidebar px-5 py-4">
        <div className="flex items-center gap-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-400/30 bg-cyan-400/10 text-cyan-300">
            <AstraMark size={19} />
          </span>
          <div>
            <div className="font-display text-[15px] font-bold leading-tight text-white">Ask ASTRA</div>
            <div className="text-[11px] text-slate-500">
              Evidence query · {context.findings.length} findings, {context.decisions.length} risk decisions
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => setMessages([])}
              className="rounded-lg p-2 text-slate-500 transition hover:bg-slate-900 hover:text-slate-200"
              title="Clear queries"
              aria-label="Clear queries"
            >
              <RotateCcw size={15} />
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-2 text-slate-500 transition hover:bg-slate-900 hover:text-slate-200"
            aria-label="Close"
          >
            <X size={16} />
          </button>
        </div>
      </header>

      <div ref={listRef} className="flex-1 space-y-5 overflow-y-auto px-5 py-6">
        {messages.length === 0 && (
          <div className="animate-enter pt-2">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.16em] text-cyan-300">Query your risk</div>
            <div className="font-display mt-2 text-2xl font-bold text-white">What do you need to know?</div>
            <p className="mt-2 max-w-sm text-[13px] leading-5 text-slate-500">
              Priorities, exploited vulnerabilities, exposure, accepted risks, or any CVE or asset by name.
            </p>
            <div className="stagger mt-6 divide-y divide-slate-800 overflow-hidden rounded-xl border border-slate-800 bg-surface">
              {STARTER_QUESTIONS.map((question) => (
                <button
                  key={question}
                  type="button"
                  onClick={() => ask(question)}
                  className="group flex w-full items-center gap-3 px-4 py-3 text-left text-[13px] text-slate-300 transition hover:bg-cyan-400/[0.05] hover:text-cyan-300"
                >
                  <span className="font-mono text-cyan-400">›</span>
                  <span className="flex-1">{question}</span>
                  <ArrowRight size={13} className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-cyan-400" />
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((message) =>
          message.role === "user" ? (
            <div key={message.id} className="animate-enter flex items-baseline gap-2.5 pt-1">
              <span className="font-mono text-sm font-semibold text-cyan-400">›</span>
              <span className="text-[14px] font-semibold text-white">{message.text}</span>
            </div>
          ) : (
            <div key={message.id} className="animate-enter -mt-2 border-l-2 border-cyan-400/60 pl-4">
              <div className="min-w-0 space-y-3">
                {typing === message.id ? (
                  <Resolving onDone={() => setTyping(null)} />
                ) : (
                  <p className="animate-fade text-[14px] leading-6 text-slate-200">{message.text}</p>
                )}

                {typing !== message.id && message.answer && (
                  <div className="stagger space-y-3">
                    {message.answer.bullets && message.answer.bullets.length > 0 && (
                      <ul className="space-y-1.5 rounded-lg border border-slate-800 bg-surface p-3.5">
                        {message.answer.bullets.map((bullet) => (
                          <li key={bullet} className="flex gap-2 text-[12.5px] leading-5 text-slate-400">
                            <span className="mt-2 h-1 w-1 shrink-0 rounded-sm bg-cyan-400" />
                            {bullet}
                          </li>
                        ))}
                      </ul>
                    )}

                    {message.answer.findings && message.answer.findings.length > 0 && (
                      <div className="space-y-2">
                        {message.answer.findings.map((finding) => (
                          <FindingCard
                            key={finding.finding_id}
                            finding={finding}
                            onOpen={() => go("findings", { findingId: finding.finding_id })}
                          />
                        ))}
                      </div>
                    )}

                    {(message.answer.actions?.length || message.answer.followUps?.length) && (
                      <div className="flex flex-wrap gap-2">
                        {message.answer.actions?.map((action) => (
                          <button
                            key={action.label}
                            type="button"
                            onClick={() => go(action.page, { view: action.view, findingId: action.findingId })}
                            className="flex items-center gap-1.5 rounded-md bg-cyan-400 px-3 py-1.5 text-[12px] font-semibold text-[var(--on-brand)] transition hover:bg-cyan-300"
                          >
                            {action.label} <ArrowRight size={12} />
                          </button>
                        ))}
                        {message.answer.followUps?.map((question) => (
                          <button
                            key={question}
                            type="button"
                            onClick={() => ask(question)}
                            className="rounded-md border border-slate-800 bg-surface px-3 py-1.5 text-[12px] text-slate-400 transition hover:border-cyan-400/40 hover:text-cyan-300"
                          >
                            {question}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          ),
        )}
      </div>

      <form
        className="border-t border-slate-800 bg-surface p-4"
        onSubmit={(event) => {
          event.preventDefault();
          ask(input);
        }}
      >
        <div className="flex items-end gap-2 rounded-xl border border-slate-800 bg-field p-2 pl-3 transition focus-within:border-cyan-400/50 focus-within:shadow-[0_0_0_4px_color-mix(in_srgb,var(--color-cyan-400)_12%,transparent)]">
          <span className="py-1.5 font-mono text-sm font-semibold text-cyan-400">›</span>
          <textarea
            ref={inputRef}
            value={input}
            rows={1}
            onChange={(event) => setInput(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                ask(input);
              }
            }}
            placeholder="Query your risk, a CVE or an asset…"
            className="max-h-32 flex-1 resize-none bg-transparent py-1.5 text-[14px] text-slate-200 outline-none placeholder:text-slate-500 focus-visible:outline-none"
          />
          <button
            type="submit"
            disabled={!input.trim()}
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cyan-400 text-[var(--on-brand)] transition hover:bg-cyan-300 disabled:opacity-30"
            aria-label="Run query"
          >
            <CornerDownLeft size={15} />
          </button>
        </div>
        <div className="mt-2 text-center text-[10.5px] text-slate-500">
          Answers are computed from ASTRA's evidence, never generated. <kbd>Ctrl J</kbd> anywhere.
        </div>
      </form>
    </aside>
  );
}
