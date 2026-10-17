import { useEffect, useRef, useState } from "react";
import { ArrowRight, ArrowUp, RotateCcw, Sparkles, X } from "lucide-react";

import type { Finding } from "../api/findings";
import { effectivePriority } from "../api/findings";
import { STARTER_QUESTIONS, answer } from "../lib/ask";
import type { AskAnswer, AskContext } from "../lib/ask";
import type { Page } from "../lib/routes";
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

/** Reveals text quickly, like a reply being written. Respects reduced motion. */
function Typed({ text, onDone }: { text: string; onDone: () => void }) {
  const [shown, setShown] = useState(0);
  const done = useRef(onDone);
  useEffect(() => {
    done.current = onDone;
  });

  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      const frame = requestAnimationFrame(() => {
        setShown(text.length);
        done.current();
      });
      return () => cancelAnimationFrame(frame);
    }
    let count = 0;
    const timer = window.setInterval(() => {
      count = Math.min(count + 4, text.length);
      setShown(count);
      if (count >= text.length) {
        window.clearInterval(timer);
        done.current();
      }
    }, 14);
    return () => window.clearInterval(timer);
  }, [text]);

  return (
    <>
      {text.slice(0, shown)}
      {shown < text.length && <span className="ml-0.5 inline-block h-4 w-1.5 animate-pulse rounded-sm bg-cyan-400 align-middle" />}
    </>
  );
}

function FindingCard({ finding, onOpen }: { finding: Finding; onOpen: () => void }) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className="lift group flex w-full items-center gap-3 rounded-xl border border-slate-800 bg-surface px-3.5 py-3 text-left"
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
      <header className="flex items-center justify-between gap-3 border-b border-slate-800 bg-surface px-5 py-4">
        <div className="flex items-center gap-3">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-violet-400 text-white shadow-sm">
            <Sparkles size={16} className="text-[var(--on-brand)]" />
          </span>
          <div>
            <div className="font-display text-lg leading-tight text-white">Ask ASTRA</div>
            <div className="text-[11px] text-slate-500">Answers come only from your findings and decisions</div>
          </div>
        </div>
        <div className="flex items-center gap-1">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => setMessages([])}
              className="rounded-lg p-2 text-slate-500 transition hover:bg-slate-900 hover:text-slate-200"
              title="New conversation"
              aria-label="New conversation"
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
          <div className="animate-enter pt-6 text-center">
            <div className="font-display text-2xl text-white">What would you like to know?</div>
            <p className="mx-auto mt-2 max-w-xs text-[13px] leading-5 text-slate-500">
              Ask about priorities, exploited vulnerabilities, exposure, accepted risks, or any CVE or asset.
            </p>
            <div className="stagger mt-6 grid gap-2 text-left">
              {STARTER_QUESTIONS.map((question) => (
                <button
                  key={question}
                  type="button"
                  onClick={() => ask(question)}
                  className="lift rounded-xl border border-slate-800 bg-surface px-4 py-3 text-[13px] text-slate-300 hover:border-cyan-400/40 hover:text-cyan-300"
                >
                  {question}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((message) =>
          message.role === "user" ? (
            <div key={message.id} className="animate-enter flex justify-end">
              <div className="max-w-[85%] rounded-2xl rounded-br-md bg-cyan-400 px-4 py-2.5 text-[13.5px] leading-5 text-[var(--on-brand)]">
                {message.text}
              </div>
            </div>
          ) : (
            <div key={message.id} className="animate-enter flex gap-3">
              <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-400 to-violet-400">
                <Sparkles size={13} className="text-[var(--on-brand)]" />
              </span>
              <div className="min-w-0 flex-1 space-y-3">
                <p className="text-[14px] leading-6 text-slate-200">
                  {typing === message.id ? <Typed text={message.text} onDone={() => setTyping(null)} /> : message.text}
                </p>

                {typing !== message.id && message.answer && (
                  <div className="stagger space-y-3">
                    {message.answer.bullets && message.answer.bullets.length > 0 && (
                      <ul className="space-y-1.5 rounded-xl border border-slate-800 bg-surface p-3.5">
                        {message.answer.bullets.map((bullet) => (
                          <li key={bullet} className="flex gap-2 text-[12.5px] leading-5 text-slate-400">
                            <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-cyan-400" />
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
                            className="flex items-center gap-1.5 rounded-full bg-cyan-400/10 px-3 py-1.5 text-[12px] font-medium text-cyan-300 transition hover:bg-cyan-400/20"
                          >
                            {action.label} <ArrowRight size={12} />
                          </button>
                        ))}
                        {message.answer.followUps?.map((question) => (
                          <button
                            key={question}
                            type="button"
                            onClick={() => ask(question)}
                            className="rounded-full border border-slate-800 bg-surface px-3 py-1.5 text-[12px] text-slate-400 transition hover:border-cyan-400/40 hover:text-cyan-300"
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
        <div className="flex items-end gap-2 rounded-2xl border border-slate-800 bg-field p-2 pl-4 transition focus-within:border-cyan-400/50 focus-within:shadow-[0_0_0_4px_color-mix(in_srgb,var(--color-cyan-400)_12%,transparent)]">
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
            placeholder="Ask about your risk…"
            className="max-h-32 flex-1 resize-none bg-transparent py-1.5 text-[14px] text-slate-200 outline-none placeholder:text-slate-500 focus-visible:outline-none"
          />
          <button
            type="submit"
            disabled={!input.trim()}
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-cyan-400 text-[var(--on-brand)] transition hover:bg-cyan-300 disabled:opacity-30"
            aria-label="Ask"
          >
            <ArrowUp size={16} />
          </button>
        </div>
        <div className="mt-2 text-center text-[10.5px] text-slate-500">
          Computed from ASTRA's data, never generated. <kbd>Ctrl J</kbd> to open anywhere.
        </div>
      </form>
    </aside>
  );
}
