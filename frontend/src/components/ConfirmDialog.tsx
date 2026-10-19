import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { AlertTriangle, X } from "lucide-react";

export interface ConfirmChoice {
  label: string;
  /** Destructive choices are red. */
  danger?: boolean;
  onChoose: () => Promise<void> | void;
}

/**
 * A confirmation dialog for actions that cannot be undone. Optionally the
 * person must type a phrase (e.g. "DELETE ALL") before the danger choices
 * are enabled.
 */
export default function ConfirmDialog({
  title,
  children,
  choices,
  typeToConfirm,
  onClose,
}: {
  title: string;
  children: ReactNode;
  choices: ConfirmChoice[];
  typeToConfirm?: string;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    cancelRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  const unlocked = !typeToConfirm || typed.trim().toUpperCase() === typeToConfirm;

  const choose = async (choice: ConfirmChoice) => {
    setBusy(true);
    setError(null);
    try {
      await choice.onChoose();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="w-full max-w-md rounded-xl border border-slate-700 bg-surface shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <AlertTriangle size={16} className="text-red-400" />
            {title}
          </div>
          <button onClick={onClose} disabled={busy} className="text-slate-500 hover:text-slate-200" aria-label="Close">
            <X size={16} />
          </button>
        </div>
        <div className="space-y-3 px-5 py-4 text-xs leading-5 text-slate-400">
          {children}
          {typeToConfirm && (
            <label className="block">
              <span className="text-slate-300">
                Type <b className="font-mono text-red-300">{typeToConfirm}</b> to confirm
              </span>
              <input
                value={typed}
                onChange={(event) => setTyped(event.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-field px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-red-400/50"
                autoComplete="off"
              />
            </label>
          )}
          {error && <div className="rounded-lg border border-red-400/20 bg-red-400/[0.05] px-3 py-2 text-red-300">{error}</div>}
        </div>
        <div className="flex flex-col gap-2 border-t border-slate-800 px-5 py-4">
          {choices.map((choice) => (
            <button
              key={choice.label}
              onClick={() => void choose(choice)}
              disabled={busy || (choice.danger && !unlocked)}
              className={`rounded-lg border px-4 py-2.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 ${
                choice.danger
                  ? "border-red-400/30 bg-red-400/10 text-red-300 hover:bg-red-400/20"
                  : "border-slate-700 text-slate-200 hover:border-cyan-400/30 hover:text-cyan-300"
              }`}
            >
              {busy ? "Working…" : choice.label}
            </button>
          ))}
          <button ref={cancelRef} onClick={onClose} disabled={busy} className="rounded-lg px-4 py-2 text-xs text-slate-400 hover:text-slate-200">
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
}
