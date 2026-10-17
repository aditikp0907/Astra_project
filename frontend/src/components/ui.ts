/**
 * Shared class names for the ASTRA design system
 * (see ASTRA_UI_DESIGN_SYSTEM.md). Use these instead of
 * page-specific colours so every page looks the same.
 */
export const ui = {
  // Containers
  panel: "rounded-xl border border-slate-800 bg-[#0a1019]",
  panelHeader: "border-b border-slate-800 px-6 py-5",
  panelBody: "p-6",
  inset: "rounded-lg border border-slate-800 bg-[#080e17]",

  // Text
  eyebrow:
    "flex items-center gap-2 text-[9px] font-semibold uppercase tracking-[0.2em] text-cyan-400/80",
  sectionTitle: "mt-2 text-lg font-medium text-white",
  sectionDescription: "mt-1 text-[11px] leading-5 text-slate-600",
  label: "text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-600",
  muted: "text-[11px] leading-5 text-slate-500",

  // Form controls
  input:
    "w-full rounded-lg border border-slate-800 bg-[#070c13] px-3 py-2.5 text-xs text-slate-300 outline-none transition placeholder:text-slate-700 focus:border-cyan-400/30",

  // Buttons
  buttonPrimary:
    "inline-flex items-center justify-center gap-2 rounded-lg border border-cyan-400/20 bg-cyan-400/[0.06] px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-cyan-300 transition hover:bg-cyan-400/[0.1] disabled:cursor-not-allowed disabled:opacity-50",
  buttonSecondary:
    "inline-flex items-center justify-center gap-2 rounded-lg border border-slate-800 bg-[#0a1019] px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-400 transition hover:border-cyan-400/20 hover:text-cyan-300 disabled:cursor-not-allowed disabled:opacity-50",

  // Feedback
  error:
    "rounded-lg border border-red-400/20 bg-red-400/[0.04] px-4 py-3 text-xs text-red-300",
  success:
    "rounded-lg border border-emerald-400/20 bg-emerald-400/[0.04] px-4 py-3 text-xs text-emerald-300",
} as const;
