import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";

type ToastTone = "success" | "info" | "warning" | "error";

interface ToastInput {
  tone?: ToastTone;
  title: string;
  message?: ReactNode;
  action?: { label: string; onClick: () => void };
  duration?: number;
}

interface ToastItem extends ToastInput {
  id: number;
}

const ToastContext = createContext<(toast: ToastInput) => void>(() => {});

/** Show a short confirmation or warning: `const toast = useToast()`. */
// eslint-disable-next-line react-refresh/only-export-components
export function useToast() {
  return useContext(ToastContext);
}

const TONES: Record<ToastTone, { icon: ReactNode; bar: string }> = {
  success: { icon: <CheckCircle2 size={16} className="text-emerald-300" />, bar: "bg-emerald-400" },
  info: { icon: <Info size={16} className="text-cyan-300" />, bar: "bg-cyan-400" },
  warning: { icon: <AlertTriangle size={16} className="text-amber-300" />, bar: "bg-amber-400" },
  error: { icon: <XCircle size={16} className="text-red-300" />, bar: "bg-red-400" },
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const show = useCallback(
    (toast: ToastInput) => {
      const id = nextId.current++;
      setToasts((current) => [...current.slice(-3), { ...toast, id }]);
      window.setTimeout(() => dismiss(id), toast.duration ?? 5000);
    },
    [dismiss],
  );

  const value = useMemo(() => show, [show]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        className="pointer-events-none fixed bottom-4 right-4 z-[80] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2"
        aria-live="polite"
      >
        {toasts.map((toast) => {
          const tone = TONES[toast.tone ?? "info"];
          return (
            <div
              key={toast.id}
              role="status"
              className="animate-drawer pointer-events-auto relative overflow-hidden rounded-xl border border-slate-800 bg-surface/95 shadow-2xl shadow-black/30 backdrop-blur-xl"
            >
              <span className={`absolute inset-y-0 left-0 w-0.5 ${tone.bar}`} />
              <div className="flex items-start gap-3 p-4 pl-5">
                <span className="mt-0.5 shrink-0">{tone.icon}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium text-white">{toast.title}</div>
                  {toast.message && (
                    <div className="mt-1 text-xs leading-5 text-slate-400">{toast.message}</div>
                  )}
                  {toast.action && (
                    <button
                      type="button"
                      onClick={() => {
                        toast.action?.onClick();
                        dismiss(toast.id);
                      }}
                      className="mt-2 text-xs font-semibold text-cyan-300 hover:text-cyan-200"
                    >
                      {toast.action.label} →
                    </button>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismiss(toast.id)}
                  className="shrink-0 rounded p-1 text-slate-500 transition hover:text-slate-300"
                  aria-label="Dismiss"
                >
                  <X size={13} />
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}
