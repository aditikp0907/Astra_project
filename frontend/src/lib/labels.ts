import type { FindingStatus, Priority } from "../api/findings";

/** Colour and wording shared by badges, charts and lists. */

export const PRIORITY_DOT: Record<Priority, string> = {
  HIGH: "bg-red-400",
  MEDIUM: "bg-amber-400",
  LOW: "bg-emerald-400",
};

export const PRIORITY_TEXT: Record<Priority, string> = {
  HIGH: "text-red-300",
  MEDIUM: "text-amber-300",
  LOW: "text-emerald-300",
};

export const STATUS_LABELS: Record<FindingStatus, string> = {
  open: "Open",
  in_progress: "In remediation",
  remediated: "Remediated",
  false_positive: "False positive",
};

